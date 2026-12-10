#!/usr/bin/env python3
"""Find older versions of folder records inside sync packs kept in storage/trash and storage/tmp.

Before upload the device serialized changed objects into pack files (flud/dfs/storage/sync.py):
  [4-byte BE length][PackHeader] then repeated [4-byte BE length][ObjectHeader][object bytes]
ObjectHeader: 1 length, 2 counter, 3 mutable, 4 object id (16 bytes). The object bytes are the same
ciphertext the local store holds, so a folder record in a pack decrypts with that folder's key and shows the
folder as it was when the pack was written. Interrupted syncs left such files (`pack*`,
`reusable-handle*`) in trash.

  packscan.py --sm SM --ldb LDB.tsv --hits HITS [--extra-vks VKS.pkl ...] [--dest DIR] DIR_TO_SCAN... > packscan.tsv

Prints one `entry` line per folder entry that is in neither the live tree nor the set recovered so far.
"""
import argparse, collections, os, pickle, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs


def index_pack(path, idx):
    n = 0
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        hl = f.read(4)
        if len(hl) < 4:
            return 0
        ln = int.from_bytes(hl, "big")
        if not 0 < ln < 200:
            return 0
        f.seek(4 + ln)
        while True:
            pos = f.tell()
            hl = f.read(4)
            if len(hl) < 4:
                break
            ln = int.from_bytes(hl, "big")
            if not 0 < ln < 200:
                break
            try:
                h = smfs.pb(f.read(ln))
            except Exception:
                break
            length, oid = smfs.first(h, 1, 0), smfs.first(h, 4)
            if oid is None or len(oid) != 16:
                break
            data_off = pos + 4 + ln
            if data_off + length > size:
                idx[oid].append((path, data_off, size - data_off, smfs.first(h, 2, 0), False))
                break
            idx[oid].append((path, data_off, length, smfs.first(h, 2, 0), True))
            n += 1
            f.seek(data_off + length)
    return n


def read_obj(rec):
    path, off, length = rec[:3]
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(length)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True); ap.add_argument("--ldb", required=True)
    ap.add_argument("--hits", required=True); ap.add_argument("--extra-vks", nargs="*", default=[])
    ap.add_argument("--dest"); ap.add_argument("dirs", nargs="+")
    a = ap.parse_args()
    st = smfs.Store(a.sm); st.load_ldb_dump(a.ldb)
    rck, rvol = st.root()
    live = {}
    smfs.collect_dirs(st, rck, rvol, "", live)
    lost = smfs.carved(st, a.hits, lambda m: None, focus=smfs.FOCUS)
    print("# live %d, lost known %d" % (len(live), len(lost)), file=sys.stderr, flush=True)

    idx = collections.defaultdict(list)
    nfiles = nobj = 0
    for d in a.dirs:
        for root, ds, fs in os.walk(d):
            for fn in fs:
                if fn.startswith(("pack", "reusable-handle")):
                    nobj += index_pack(os.path.join(root, fn), idx); nfiles += 1
    print("# pack files %d, complete objects %d, distinct ids %d" % (nfiles, nobj, len(idx)), file=sys.stderr, flush=True)
    kinds = collections.Counter()
    for oid in idx:
        kinds["live" if oid in live else "lost-known" if oid in lost else
              "in-store-unreferenced" if (oid in st.small or os.path.exists(st.path(oid))) else "not-in-store"] += 1
    print("# pack object ids: %s" % dict(kinds), file=sys.stderr, flush=True)
    pickle.dump({k: v for k, v in idx.items()}, open("packindex.pkl", "wb"))

    queue = [(oid, v[0], v[1], v[2]) for oid, v in live.items() if v[3] == smfs.DIR]
    queue += [(oid, v[0], v[1], v[2]) for oid, v in lost.items() if v[3] == smfs.DIR]
    for f in a.extra_vks:
        for vk, oid in pickle.load(open(f, "rb")).items():
            if oid not in live and oid not in lost:
                queue.append((oid, "/_by_key/" + oid.hex()[:8], smfs.CK(verify=vk), st.root_volume_id))
    seen, new, stats = set(), {}, collections.Counter()
    while queue:
        oid, path, ck, vol = queue.pop()
        if oid in seen:
            continue
        seen.add(oid)
        for rec in idx.get(oid, ()):
            stats["dir versions in packs"] += 1
            ino = smfs.try_inode(read_obj(rec), ck, vol)
            if ino is None or ino.type != smfs.DIR:
                stats["dir versions not decoded (complete=%s)" % rec[4]] += 1
                continue
            for e in ino.dirents:
                try:
                    name, cvol, ctype, cck = ino.entry(e)
                except Exception:
                    stats["bad entries"] += 1
                    continue
                coid = cck.object_id(cvol)
                if coid in live or coid in lost or coid in new:
                    continue
                cpath = path.rstrip("/") + "/" + name
                where = "store" if (coid in st.small or os.path.exists(st.path(coid))) else "pack" if coid in idx else "missing"
                new[coid] = (cpath, cck, cvol, ctype)
                print("entry\t%s\t%s\t%s\t%s\t%s" % (coid.hex(), "dfl"[ctype], where, os.path.basename(rec[0]), cpath), flush=True)
                if ctype == smfs.DIR:
                    queue.append((coid, cpath, cck, cvol))
    stats["new entries"] = len(new)
    print("# " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())), flush=True)
    pickle.dump(new, open("packnew.pkl", "wb"))
    if a.dest:
        xs = collections.Counter()
        for coid, (cpath, cck, cvol, ctype) in sorted(new.items(), key=lambda kv: kv[1][0]):
            if ctype == smfs.FILE:
                smfs.extract(st, cck, cvol, cpath, a.dest, "/", xs, lambda m: print("extract\t" + m, flush=True))
        print("# extracted: " + ", ".join("%s=%d" % kv for kv in sorted(xs.items())), flush=True)


if __name__ == "__main__":
    main()
