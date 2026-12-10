#!/usr/bin/env python3
"""Search a raw partition for surviving middle blocks of older versions of emptied directories.

Used when no file start of an older version survives (so carve.py + `smfs.py carved` find nothing) but the
directory's key is known. Each chunk of the device is decrypted as one AES-CBC stream with the directory's
inode key. Blocks that belonged to an older version of that directory (from its second filesystem block on)
decrypt to real entries; everything else gives random bytes. Every entry carries the 32-byte volume id, which
is used as the marker. An entry is accepted only if the inode it names exists in the store.

  salvage_scan.py --sm SM --ldb LDB.tsv --hits HITS --device DEV --targets FolderA,FolderB \
                  [--start BYTES] [--length BYTES] [--dest DIR] > salvage.tsv

Read-only on DEVICE. Progress goes to stderr.
"""
import argparse, collections, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs

CHUNK = 32 << 20
TAIL = 1100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--ldb", required=True)
    ap.add_argument("--hits", required=True); ap.add_argument("--device", required=True)
    ap.add_argument("--targets", required=True, help="comma-separated directory names (last path component)")
    ap.add_argument("--start", type=int, default=0); ap.add_argument("--length", type=int, default=None)
    ap.add_argument("--dest")
    a = ap.parse_args()
    st = smfs.Store(a.sm); st.load_ldb_dump(a.ldb)
    lost = smfs.carved(st, a.hits, lambda m: None, focus=smfs.FOCUS)
    names = set(a.targets.split(","))
    targets = []
    for coid, (cpath, cck, cvol, ctype, off) in lost.items():
        if ctype == smfs.DIR and cpath.rsplit("/", 1)[-1] in names:
            parent = smfs.INode.__new__(smfs.INode)
            parent.ck, parent.volume_id = cck, cvol
            targets.append((cpath, cck.enc_key(cvol, False), parent, b"\x12\x20" + cvol, {}, b"", b"\0" * 16))
            print("target %s %s" % (coid.hex(), cpath), file=sys.stderr)
    if not targets:
        sys.exit("no targets found")
    known = set(lost)
    fd = os.open(a.device, os.O_RDONLY)
    size = os.lseek(fd, 0, os.SEEK_END)
    pos = a.start - a.start % 4096
    end = size if a.length is None else min(size, pos + a.length)
    t0, start, nchunk = time.time(), pos, 0
    state = [[t[5], t[6]] for t in targets]
    while pos < end:
        buf = os.pread(fd, min(CHUNK, end - pos), pos)
        buf = buf[:len(buf) - len(buf) % 16]
        if not buf:
            break
        for ti, (cpath, key, parent, marker, found, _, _) in enumerate(targets):
            tail, iv = state[ti]
            data = tail + smfs.aes_cbc_dec(key, buf, iv)
            state[ti] = [data[-TAIL:], buf[-16:]]
            if marker not in data:
                continue
            base = pos - len(tail)
            i = data.find(b"\x12")
            while i != -1:
                try:
                    ln, j = smfs._varint(data, i + 1)
                    if 40 <= ln <= 1024 and j + ln <= len(data):
                        e = smfs.pb(data[j:j + ln])
                        fs = set(f for f, v in e)
                        if fs <= {1, 2, 3, 4, 5, 6, 7, 8} and fs & {3, 6, 7, 8} and fs & {1, 5}:
                            name, cvol, ctype, cck = parent.entry(e)
                            coid = cck.object_id(cvol)
                            if ctype in (smfs.DIR, smfs.FILE, smfs.SYMLINK) and coid not in found and (
                                    coid in st.small or os.path.exists(st.path(coid))):
                                found[coid] = (name, cvol, ctype, cck)
                                print("entry\t%s\t%d\t%s\t%s\t%s/%s" % (
                                    coid.hex(), base + i, "dfl"[ctype], "known" if coid in known else "new", cpath, name), flush=True)
                except Exception:
                    pass
                i = data.find(b"\x12", i + 1)
        pos += len(buf); nchunk += 1
        if nchunk % 64 == 0:
            el = time.time() - t0
            print("%.1f GB scanned (at %.1f GB), %s entries, %.0f MB/s" % (
                (pos - start) / 1e9, pos / 1e9, [len(t[4]) for t in targets], (pos - start) / 1e6 / el), file=sys.stderr, flush=True)
    print("done: %.1f GB scanned, entries per target %s" % ((pos - start) / 1e9, [(t[0], len(t[4])) for t in targets]), file=sys.stderr)
    if a.dest:
        stats = collections.Counter()
        for cpath, key, parent, marker, found, _, _ in targets:
            for coid, (name, cvol, ctype, cck) in sorted(found.items(), key=lambda kv: kv[1][0]):
                if ctype == smfs.FILE:
                    smfs.extract(st, cck, cvol, cpath + "/" + name, a.dest, "/", stats, lambda m: print("extract\t" + m, flush=True))
        print("# extracted: " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())), flush=True)


if __name__ == "__main__":
    main()
