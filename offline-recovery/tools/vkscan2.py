#!/usr/bin/env python3
"""Second-generation verify-key harvest: vkscan.py plus two cases it misses.

1. Snappy-compressed LevelDB table blocks (`*.ldb`). Inside a compressed block only the first key carries
   the volume id literally; later ones are back-references, so vkscan.py gets one key per block. Here, at
   every literal volume-id hit, the bytes around it are tried as the start of a Snappy block, decompressed
   as far as the data allows (deleted files may be cut off), and the result is parsed as LevelDB entries
   (shared / non-shared / value-length varints + key delta) and also searched with the plain marker rule.
2. Keys written as text. Every occurrence of the volume id in hex or base64 (standard, URL-safe and the
   device's `_+` alphabet, all three alignments) is logged with 300 bytes of context to OUT.text for
   manual analysis.

  vkscan2.py --sm SM --objects allobj.pkl --out vks2.pkl DEVICE [--start BYTES] [--length BYTES]

Output: pickle {verify_key: object_id}. Read-only on DEVICE. Keys are secrets: keep the output private.
"""
import argparse, base64, os, pickle, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs

CHUNK = 64 << 20
OVER = 1 << 17


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return r, i
        if s > 35:
            raise ValueError


def snappy_partial(b, i, limit=1 << 17):
    """Decompress a Snappy block starting at b[i]; return what could be decoded before any error."""
    out = bytearray()
    try:
        ulen, i = varint(b, i)
        if not 64 <= ulen <= limit:
            return b""
        n = len(b)
        while len(out) < ulen and i < n:
            t = b[i]; i += 1
            k = t & 3
            if k == 0:
                ln = t >> 2
                if ln >= 60:
                    nb = ln - 59
                    ln = int.from_bytes(b[i:i + nb], "little"); i += nb
                ln += 1
                if i + ln > n:
                    out += b[i:n]; break
                out += b[i:i + ln]; i += ln
                continue
            if k == 1:
                ln = ((t >> 2) & 7) + 4; off = ((t >> 5) << 8) | b[i]; i += 1
            elif k == 2:
                ln = (t >> 2) + 1; off = b[i] | (b[i + 1] << 8); i += 2
            else:
                ln = (t >> 2) + 1; off = int.from_bytes(b[i:i + 4], "little"); i += 4
            if off == 0 or off > len(out):
                break
            for _ in range(ln):
                out.append(out[-off])
    except (IndexError, ValueError):
        pass
    return bytes(out)


def block_keys(blk):
    """Keys of a LevelDB data block, as far as it parses."""
    keys, prev, i = [], b"", 0
    try:
        while i < len(blk):
            sh, i = varint(blk, i); ns, i = varint(blk, i); vl, i = varint(blk, i)
            if sh > len(prev) or ns > 4096 or vl > 65536 or i + ns > len(blk):
                break
            prev = prev[:sh] + blk[i:i + ns]
            keys.append(prev)
            i += ns + vl
    except (IndexError, ValueError):
        pass
    return keys


def text_patterns(vol):
    pats = {vol.hex().encode(): "hex", vol.hex().upper().encode(): "HEX"}
    for k in range(3):
        for pre in (b"", b"\0", b"\0\0")[k:k + 1]:
            enc = base64.b64encode(pre + vol)
            core = enc[(4 if k else 0):len(enc) - len(enc) % 4 - 4]
            core = core[:40]
            pats[core] = "b64/%d" % k
            pats[core.replace(b"+", b"-").replace(b"/", b"_")] = "b64url/%d" % k
            pats[core.replace(b"+", b"_").replace(b"/", b"+")] = "b64sm/%d" % k
    return pats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--objects", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("device")
    ap.add_argument("--start", type=int, default=0); ap.add_argument("--length", type=int, default=None)
    a = ap.parse_args()
    st = smfs.Store(a.sm)
    vol = st.root_volume_id
    allobj = pickle.load(open(a.objects, "rb"))
    pats = text_patterns(vol)
    fd = os.open(a.device, os.O_RDONLY)
    size = os.lseek(fd, 0, os.SEEK_END)
    pos = a.start
    end = size if a.length is None else min(size, pos + a.length)
    vks, tried, t0, start, n = {}, set(), time.time(), pos, 0
    cnt = dict(hits=0, blocks=0, snappy_keys=0, text=0)
    state = {"last": None}
    text = open(a.out + ".text", "ab")

    def offer(raw, via_snappy=False):
        last = state["last"]
        if raw in vks:
            state["last"] = raw
            return
        if raw in tried:
            return
        tried.add(raw)
        for vk in [raw] + ([last[:s] + raw[s:] for s in (1, 2, 3, 4)] if last else []):
            if vk in vks:
                state["last"] = vk
                return
            oid = smfs.hmac(vol, vk)[16:32]
            if oid in allobj:
                vks[vk] = oid
                state["last"] = vk
                if via_snappy:
                    cnt["snappy_keys"] += 1
                return

    def offer_plain(data):
        j = data.find(vol, 32)
        while j != -1:
            offer(data[j - 32:j], True)
            j = data.find(vol, j + 1)

    carry = b""
    while pos < end:
        buf = os.pread(fd, min(CHUNK, end - pos), pos)
        if not buf:
            break
        data = carry + buf
        base = pos - len(carry)
        lim = len(data) - OVER if pos + len(buf) < end else len(data)
        i = data.find(vol, 48)
        while i != -1 and i < lim:
            cnt["hits"] += 1
            offer(data[i - 32:i])
            best = b""
            for back in range(36, 48):
                blk = snappy_partial(data, i - back)
                if len(blk) > len(best) and vol in blk[:80]:
                    best = blk
            if len(best) > 200:
                cnt["blocks"] += 1
                for k in block_keys(best):
                    j = k.find(vol)
                    if j >= 32:
                        offer(k[j - 32:j], True)
                offer_plain(best)
            i = data.find(vol, i + 1)
        for p, kind in pats.items():
            j = data.find(p, 48)
            while j != -1 and j < lim:
                cnt["text"] += 1
                text.write(b"%d\t%s\t%s\n" % (base + j, kind.encode(), data[max(0, j - 150):j + 150].hex().encode()))
                j = data.find(p, j + 1)
        text.flush()
        carry = data[lim - 48:] if lim < len(data) else b""
        pos += len(buf); n += 1
        if n % 32 == 0:
            el = time.time() - t0
            print("%.1f GB scanned, %s, %d valid keys, %.0f MB/s" % (
                (pos - start) / 1e9, cnt, len(vks), (pos - start) / 1e6 / el), file=sys.stderr, flush=True)
            if len(tried) > 20_000_000:
                tried.clear()
            pickle.dump(vks, open(a.out + ".tmp", "wb")); os.replace(a.out + ".tmp", a.out)
    pickle.dump(vks, open(a.out, "wb"))
    print("done: %.1f GB scanned, %s, %d valid keys" % ((pos - start) / 1e9, cnt, len(vks)), file=sys.stderr)


if __name__ == "__main__":
    main()
