"""Read the first 256 bytes of every file under csl/ on the remote partition. Parse the share header
(zooko.py layout). For share index 0 of a 20-of-40 set, the content starts with the plain start of the
stored object; if that is a sync pack, test whether its first object id is an object of the owner."""
import sys, os, pickle, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import smfs, fecjoin_lib
allobj = pickle.load(open("allobj.pkl", "rb"))
res = collections.Counter(); own = []; n = 0
for root, ds, fs in os.walk(os.environ["SM_CSL"]):
    for f in fs:
        p = os.path.join(root, f); n += 1
        try:
            with open(p, "rb") as h: d = h.read(256)
        except Exception: res["unreadable"] += 1; continue
        for skip in (0,):
            try: total, req, pad, idx, hl = fecjoin_lib.parse_header(d[skip:skip + 8])
            except Exception: res["bad header"] += 1; break
            res["k=%d n=%d" % (req, total)] += 1
            if idx != 0: break
            res["index 0"] += 1
            body = d[skip + hl:]
            if body[:6] != b"\0\0\0\x22\x0a\x20": res["index 0: not a pack (first bytes %s)" % body[:3].hex()] += 1; break
            res["index 0: pack"] += 1
            try:
                k = 4 + 0x22; ln = int.from_bytes(body[k:k + 4], "big"); oid = smfs.first(smfs.pb(body[k + 4:k + 4 + ln]), 4)
                if oid in allobj: res["index 0: pack whose first object IS the owner s"] += 1; own.append(p)
                else: res["index 0: pack of another customer"] += 1
            except Exception: res["index 0: object header parse failed"] += 1
        if n % 20000 == 0: print(n, dict(res), flush=True)
print("TOTAL", n); [print(v, k) for k, v in sorted(res.items())]
pickle.dump(own, open("csl-own-index0.pkl", "wb"))
