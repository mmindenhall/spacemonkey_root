import sys, os, pickle, collections, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smfs
st = smfs.Store(os.environ["SM_DIR"]); st.load_ldb_dump("ldb-dfs.tsv")
vol = st.root_volume_id
ref = pickle.load(open("ref.pkl", "rb"))
vks = {}
for f in sys.argv[1:]:
    try: vks.update(pickle.load(open(f, "rb")))
    except Exception as e: print("skip", f, e)
orph = {vk: oid for vk, oid in vks.items() if oid not in ref}
print("valid keys", len(vks), "for unreferenced objects", len(orph))
def ts(us): return datetime.datetime.utcfromtimestamp(us / 1e6).strftime("%Y-%m-%d") if us else "-"
dirs, files, other = [], [], 0
for vk, oid in orph.items():
    try: ino = smfs.try_inode(st.raw(oid), smfs.CK(verify=vk), vol)
    except Exception: ino = None
    if ino is None: other += 1
    elif ino.type == smfs.DIR: dirs.append((oid, ino))
    else: files.append((oid, ino))
print("dir inodes", len(dirs), "file inodes", len(files), "not inodes", other)
for oid, ino in sorted(dirs, key=lambda x: -len(x[1].dirents))[:30]:
    names = []
    for e in ino.dirents[:6]:
        try: names.append(ino.entry(e)[0])
        except Exception as ex: names.append("<%s>" % type(ex).__name__)
    print("DIR %s entries=%d mtime=%s created=%s %s" % (oid.hex()[:8], len(ino.dirents), ts(ino.mtime), ts(smfs.first(ino.header, 2, 0)), names))
m = collections.Counter(); b = collections.Counter(); blocks_ok = 0
for oid, ino in files:
    size = sum(smfs.first(r, 3, 0) for r in ino.refs)
    k = ts(ino.mtime)[:7]; m[k] += 1; b[k] += size
print("files by modification month (count, MB):", [(k, m[k], round(b[k] / 1e6)) for k in sorted(m)])
print("total MB", round(sum(b.values()) / 1e6))
