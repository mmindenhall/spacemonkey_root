import sys, os, pickle, collections, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import smfs
st = smfs.Store(os.environ["SM_DIR"])
ref = pickle.load(open("ref.pkl", "rb")); allobj = pickle.load(open("allobj.pkl", "rb"))
day = collections.defaultdict(lambda: [0, 0, 0, 0, 0, 0])  # orphan small n, orphan big n/bytes, ref small n, ref big n/bytes
hours = collections.Counter()
for oid in allobj:
    try: s = os.stat(st.path(oid))
    except OSError: continue
    d = datetime.datetime.utcfromtimestamp(s.st_mtime)
    if not (datetime.datetime(2014, 4, 1) <= d < datetime.datetime(2014, 9, 1)): continue
    k = d.strftime("%Y-%m-%d"); small = s.st_size < 4000; r = oid in ref
    row = day[k]
    if not r and small: row[0] += 1; hours[d.strftime("%Y-%m-%d %H")] += 1
    elif not r: row[1] += 1; row[2] += s.st_size
    elif small: row[3] += 1
    else: row[4] += 1; row[5] += s.st_size
print("day orphan_small orphan_big(MB) ref_small ref_big(MB)")
for k in sorted(day):
    r = day[k]; print(k, r[0], r[1], r[2] >> 20, r[3], r[4], r[5] >> 20)
print(sorted(hours.items()))
