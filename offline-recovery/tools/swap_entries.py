import sys, os, collections, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs
st = smfs.Store(os.environ["SM_DIR"]); st.load_ldb_dump("ldb-dfs.tsv")
lost = smfs.carved(st, os.environ["SM_HITS"], lambda m: None, focus=smfs.FOCUS, device=os.environ["SM_DEVICE"])
rck, rvol = st.root(); live = {}; smfs.collect_dirs(st, rck, rvol, "", live)
known = set(live) | set(lost)
def varint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: return out
dirs = {}
for coid, (cpath, cck, cvol, ctype, off) in list(lost.items()) + [(o, v + (0,)) for o, v in live.items()]:
    if ctype != smfs.DIR: continue
    try:
        ino = smfs.INode(st.get(cck, cvol, False), cck, cvol)
        ct = smfs.first(ino.header, 2)
        if ct: dirs[b"\x10" + varint(ct)] = cpath
    except Exception: pass
data = open(os.environ["SM_SWAP"], "rb").read()
found = {}
i = data.find(b"\x12")
while i != -1:
    try:
        ln, j = smfs._varint(data, i + 1)
        if 40 <= ln <= 1024 and data[j] == 0x0a:
            e = smfs.pb(data[j:j + ln])
            fs = set(f for f, v in e)
            if fs <= {1, 2, 3, 4, 5, 6, 7, 8} and 1 in fs and 3 in fs:
                name = smfs.first(e, 1).decode("utf8", "replace"); vol = smfs.first(e, 2) or st.root_volume_id
                ck = smfs.CK(write=smfs.first(e, 3)); oid = ck.object_id(vol)
                if oid not in known and (oid in st.small or os.path.exists(st.path(oid))):
                    found.setdefault(oid, (name, smfs.first(e, 4, 0), ck, vol, []))[4].append(i)
    except Exception: pass
    i = data.find(b"\x12", i + 1)
# parent: nearest directory-header ctime marker within 64 KB before any occurrence
par = collections.Counter(); assign = {}
for oid, (name, typ, ck, vol, offs) in found.items():
    best = None
    for o in offs:
        seg = data[max(0, o - 70000):o]
        for mk, p in dirs.items():
            k = seg.rfind(mk)
            if k != -1 and (best is None or len(seg) - k < best[0]): best = (len(seg) - k, p)
    assign[oid] = best[1] if best else "?"
    par[assign[oid]] += 1
print("new entries:", len(found)); print("parents:", dict(par))
dest = os.environ["SM_DEST"]
stats = collections.Counter(); tot = 0; miss = 0
for oid, (name, typ, ck, vol, offs) in sorted(found.items(), key=lambda kv: kv[1][0]):
    ino = smfs.INode(st.get(ck, vol, False), ck, vol)
    size = sum(smfs.first(r, 3, 0) for r in ino.refs); tot += size
    have = sum(st.raw(ino.ref(r)[0].object_id(ino.ref(r)[1])) is not None for r in ino.refs)
    miss += have != len(ino.refs)
    parent = assign[oid] if assign[oid] != "?" else "/_from_swap_parent_unknown"
    print("swap\t%s\t%s\t%d bytes %d/%d blocks\tmtime %s\t%s/%s" % ("dfl"[typ], oid.hex(), size, have, len(ino.refs), datetime.datetime.utcfromtimestamp(ino.mtime / 1e6).strftime("%Y-%m-%d") if ino.mtime else "-", parent, name))
    if typ == smfs.FILE and "--extract" in sys.argv:
        smfs.extract(st, ck, vol, parent + "/" + name, dest, "/", stats, lambda m: print("extract\t" + m))
print("total bytes", tot, "files with missing blocks", miss, dict(stats))
