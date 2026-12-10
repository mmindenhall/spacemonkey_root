#!/usr/bin/env python3
"""Extract unreferenced files whose inode can be decrypted with a harvested verify key (see vkscan.py).

A file inode holds the plain content keys of its data blocks, so the file's data is fully recoverable from
the inode's verify key alone. Its name is not (names live in the parent directory), so files are written as
DEST/<YYYY-MM>/<YYYYMMDD-HHMMSS>_<object id prefix>.<ext>, using the modification time stored in the inode
and an extension guessed from the first bytes. Directory inodes found the same way are walked with names.

  vkextract.py --sm SM --ldb LDB.tsv --ref ref.pkl --dest DEST [--skip-oids FILE] VKS.pkl [VKS.pkl ...]
"""
import argparse, collections, datetime, os, pickle, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs

MAGIC = [(b"\xff\xd8\xff", 0, "jpg"), (b"\x89PNG", 0, "png"), (b"ftyp", 4, "mov"), (b"GIF8", 0, "gif"),
         (b"%PDF", 0, "pdf"), (b"PK\x03\x04", 0, "zip"), (b"RIFF", 0, "avi"), (b"ID3", 0, "mp3"),
         (b"moov", 4, "mov"), (b"mdat", 4, "mov"), (b"wide", 4, "mov"), (b"II*\x00", 0, "tif"), (b"MM\x00*", 0, "tif")]


def ext_of(path):
    with open(path, "rb") as f:
        head = f.read(16)
    for sig, off, ext in MAGIC:
        if head[off:off + len(sig)] == sig:
            return ext
    return "bin"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--ldb", required=True)
    ap.add_argument("--ref", required=True, help="pickle: set of object ids already reachable")
    ap.add_argument("--dest", required=True); ap.add_argument("--skip-oids", help="text file, one hex object id per line")
    ap.add_argument("vks", nargs="+")
    a = ap.parse_args()
    st = smfs.Store(a.sm); st.load_ldb_dump(a.ldb)
    vol = st.root_volume_id
    ref = set(pickle.load(open(a.ref, "rb")))
    if a.skip_oids:
        ref |= {bytes.fromhex(l.strip()) for l in open(a.skip_oids) if l.strip()}
    vks = {}
    for f in a.vks:
        vks.update(pickle.load(open(f, "rb")))
    stats = collections.Counter()
    log = lambda m: print("extract\t" + m, flush=True)
    files, dirs = [], []
    for vk, oid in vks.items():
        if oid in ref:
            continue
        ck = smfs.CK(verify=vk)
        try:
            ino = smfs.try_inode(st.raw(oid), ck, vol)
        except Exception:
            ino = None
        if ino is None:
            continue
        (dirs if ino.type == smfs.DIR else files).append((oid, ck, ino))
    named = set()
    for oid, ck, ino in dirs:
        base = "/_folders_by_key/%s" % oid.hex()[:8]
        print("dir\t%s\t%d entries\t%s" % (oid.hex(), len(ino.dirents), base), flush=True)
        for e in ino.dirents:
            try:
                name, cvol, ctype, cck = ino.entry(e)
            except Exception:
                continue
            named.add(cck.object_id(cvol))
        smfs.extract(st, ck, vol, base, a.dest, "/", stats, log)
    for oid, ck, ino in files:
        if oid in named or ino.type != smfs.FILE:
            continue
        t = datetime.datetime.utcfromtimestamp(ino.mtime / 1e6) if ino.mtime else None
        rel = "/_files_by_key/%s/%s_%s" % (t.strftime("%Y-%m") if t else "undated",
                                           t.strftime("%Y%m%d-%H%M%S") if t else "undated", oid.hex()[:8])
        done = [x for x in os.listdir(os.path.dirname(a.dest + rel)) if x.startswith(os.path.basename(rel) + ".")] \
            if os.path.isdir(os.path.dirname(a.dest + rel)) else []
        if done:
            stats["skipped"] += 1
            continue
        smfs.extract(st, ck, vol, rel, a.dest, "/", stats, log)
        p = a.dest + rel
        if os.path.exists(p):
            size = os.path.getsize(p)
            q = p + "." + ext_of(p)
            os.rename(p, q)
            print("file\t%s\t%d\t%s" % (oid.hex(), size, q), flush=True)
    print("# " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())), flush=True)


if __name__ == "__main__":
    main()
