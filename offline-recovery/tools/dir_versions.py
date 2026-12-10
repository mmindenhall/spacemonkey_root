import sys, os, pickle, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs
st = smfs.Store(os.environ["SM_DIR"]); st.load_ldb_dump("ldb-dfs.tsv")
vol = st.root_volume_id
ref = pickle.load(open("ref.pkl", "rb"))
vks = {}
for f in sys.argv[2:]: vks.update(pickle.load(open(f, "rb")))
fd = os.open(sys.argv[1], os.O_RDONLY)
dirs = []
for vk, oid in vks.items():
    if oid in ref: continue
    try: ino = smfs.try_inode(st.raw(oid), smfs.CK(verify=vk), vol)
    except Exception: ino = None
    if ino is not None and ino.type == smfs.DIR: dirs.append((oid, vk, ino))
by_c1 = {}
with open(os.environ["SM_HITS"], "rb") as f:
    while True:
        rec = f.read(8 + 16384)
        if len(rec) < 8 + 16384: break
        by_c1.setdefault(rec[24:40], []).append((int.from_bytes(rec[:8], "big"), rec[8:]))
def ts(us): return datetime.datetime.utcfromtimestamp(us / 1e6).strftime("%Y-%m-%d %H:%M") if us else "-"
for oid, vk, cur in dirs:
    ck = smfs.CK(verify=vk); key = ck.enc_key(vol, False); n = 0; seen = set()
    for c1, lst in by_c1.items():
        p = smfs.aes_cbc_dec(key, c1)
        if not (p[:3] == b"\0\0\0" and p[4] in (0x08, 0x10)): continue
        for off, blob in lst:
            if blob in seen: continue
            seen.add(blob)
            if int.from_bytes(blob[13:16], "big") + 20 > len(blob): blob = os.pread(fd, 1 << 20, off)
            try: ino, complete = smfs.decode_version(blob, ck, vol)
            except Exception as e: print("ERR", oid.hex()[:8], off, e); continue
            if ino is None: continue
            n += 1
            names = []; exist = 0
            for e in ino.dirents:
                try:
                    name, cvol, ctype, cck = ino.entry(e); names.append(name)
                    coid = cck.object_id(cvol)
                    if coid in st.small or os.path.exists(st.path(coid)): exist += 1
                except Exception: pass
            print("%s off=%d complete=%s type=%s entries=%d exist=%d mtime=%s created=%s %s" % (oid.hex()[:8], off, complete, ino.type, len(ino.dirents), exist, ts(ino.mtime), ts(smfs.first(ino.header, 2, 0)), names[:8]))
    print("# %s versions found: %d" % (oid.hex()[:8], n))
