#!/usr/bin/env python3
"""Build the two index files the key-harvest tools need.

  mkindex.py --sm SM --ldb LDB.tsv [--hits HITS --device DEV] [--out-dir .]

allobj.pkl: set of the 16-byte ids of every object in the store (files under storage/dfs plus the small
            objects loaded from the LevelDB dump).
ref.pkl:    set of the ids of every object reachable from the live tree, plus (with --hits) everything
            reachable through older directory versions found by carve.py.
Also prints the unreferenced objects by month of file modification time.
"""
import argparse, base64, collections, datetime, os, pickle, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--ldb", required=True)
    ap.add_argument("--hits"); ap.add_argument("--device"); ap.add_argument("--out-dir", default=".")
    a = ap.parse_args()
    st = smfs.Store(a.sm); st.load_ldb_dump(a.ldb)
    rck, rvol = st.root()
    ref = set()

    def add_blocks(ino):
        for r in ino.refs:
            bck, bvol, _ = ino.ref(r); ref.add(bck.object_id(bvol))

    def walk(ck, vol):
        ref.add(ck.object_id(vol))
        ser = st.get(ck, vol, False)
        if ser is None:
            return
        ino = smfs.INode(ser, ck, vol)
        if ino.type == smfs.DIR:
            for e in ino.dirents:
                n, cvol, ct, cck = ino.entry(e); walk(cck, cvol)
        else:
            add_blocks(ino)

    walk(rck, rvol)
    print("referenced by the live tree:", len(ref))
    if a.hits:
        lost = smfs.carved(st, a.hits, lambda m: None, focus=smfs.FOCUS, device=a.device)
        for coid, (cpath, cck, cvol, ctype, off) in lost.items():
            ref.add(coid)
            ser = st.get(cck, cvol, False)
            if ser is not None:
                add_blocks(smfs.INode(ser, cck, cvol))
        print("live + recovered from older directory versions:", len(ref))
    allobj = set(st.small)
    n = collections.Counter(); size = collections.Counter()
    for d in os.listdir(st.dfs):
        for name in os.listdir(os.path.join(st.dfs, d)):
            try:
                oid = base64.b64decode(name + "=" * (-len(name) % 4), b"_+")
            except Exception:
                continue
            allobj.add(oid)
            if oid not in ref:
                s = os.stat(os.path.join(st.dfs, d, name))
                m = datetime.datetime.utcfromtimestamp(s.st_mtime).strftime("%Y-%m")
                n[m] += 1; size[m] += s.st_size
    pickle.dump(ref, open(os.path.join(a.out_dir, "ref.pkl"), "wb"))
    pickle.dump(allobj, open(os.path.join(a.out_dir, "allobj.pkl"), "wb"))
    print("objects in the store:", len(allobj), " unreferenced files:", sum(n.values()))
    for m in sorted(n):
        print(m, n[m], "files", round(size[m] / 1e6, 1), "MB")


if __name__ == "__main__":
    main()
