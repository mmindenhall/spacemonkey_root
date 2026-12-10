#!/usr/bin/env python3
"""Harvest verify keys from a raw partition, image, or file.

The device's garbage collector kept a temporary LevelDB per pass whose keys are
section byte + verify key (32 bytes) + volume id (32 bytes). Those files were deleted after each pass, but
their blocks can survive in free space, and memory pages with the same layout survive in swap. A verify key
is enough to compute an object's id and decrypt an inode (not names; those are in the parent).

Scans DEVICE for the volume id and takes the 32 bytes before each occurrence as a candidate key. Inside
LevelDB table files keys are prefix-compressed, so if the 32 bytes do not name a stored object, the first
1-4 bytes are replaced with those of the previous valid key. A candidate is kept only if
HMAC(volume_id, key)[16:32] is the id of an object in the store.

  vkscan.py --sm SM --objects allobj.pkl --out vks.pkl DEVICE [--start BYTES] [--length BYTES]

Output: pickle {verify_key: object_id}. Read-only on DEVICE. Keys are secrets: keep the output private.
"""
import argparse, os, pickle, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs

CHUNK = 64 << 20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--objects", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("device")
    ap.add_argument("--start", type=int, default=0); ap.add_argument("--length", type=int, default=None)
    a = ap.parse_args()
    st = smfs.Store(a.sm)
    vol = st.root_volume_id
    allobj = pickle.load(open(a.objects, "rb"))
    fd = os.open(a.device, os.O_RDONLY)
    size = os.lseek(fd, 0, os.SEEK_END)
    pos = a.start
    end = size if a.length is None else min(size, pos + a.length)
    vks, tried, nhit, t0, start, n = {}, set(), 0, time.time(), pos, 0
    carry = b""
    last = None
    while pos < end:
        buf = os.pread(fd, min(CHUNK, end - pos), pos)
        if not buf:
            break
        data = carry + buf
        i = data.find(vol, 40)
        while i != -1:
            nhit += 1
            raw = data[i - 32:i]
            if raw in vks:
                last = raw
            elif raw not in tried:
                tried.add(raw)
                cands = [raw] + ([last[:s] + raw[s:] for s in (1, 2, 3, 4)] if last else [])
                for vk in cands:
                    if vk in vks:
                        last = vk
                        break
                    oid = smfs.hmac(vol, vk)[16:32]
                    if oid in allobj:
                        vks[vk] = oid
                        last = vk
                        break
            i = data.find(vol, i + 1)
        carry = data[-(len(vol) + 40):]
        pos += len(buf); n += 1
        if n % 32 == 0:
            el = time.time() - t0
            print("%.1f GB scanned, %d volume-id hits, %d valid keys, %.0f MB/s" % (
                (pos - start) / 1e9, nhit, len(vks), (pos - start) / 1e6 / el), file=sys.stderr, flush=True)
            if len(tried) > 20_000_000:
                tried.clear()
            pickle.dump(vks, open(a.out + ".tmp", "wb")); os.replace(a.out + ".tmp", a.out)
    pickle.dump(vks, open(a.out, "wb"))
    print("done: %.1f GB scanned, %d volume-id hits, %d valid keys" % ((pos - start) / 1e9, nhit, len(vks)), file=sys.stderr)


if __name__ == "__main__":
    main()
