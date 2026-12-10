#!/usr/bin/env python3
"""Rebuild sync packs from erasure-coded share files (`rsl*/chunkN.fec`) left in storage/trash and tmp.

Share header per flud/dfs/storage/zooko.py (_build_header): total-1 (8 bits), required-1, padding, share
index, bit-packed. The code is systematic: shares 0..required-1 are plain slices of the input, 4,096 bytes
per share per round. Only folders that still hold all of shares 0..required-1 are rebuilt.

  fecjoin.py OUTDIR DIR_TO_SCAN...
"""
import os, sys, io, collections

def log_ceil(n):
    p, k = 1, 0
    while p < n: p *= 2; k += 1
    return k

def parse_header(b):
    pos = [0]
    def read():
        c = b[pos[0]]; pos[0] += 1; return c
    def pull(val, width, rem):
        rem -= width
        if rem < 0:
            val = val << 8 | read(); rem += 8
        return val >> rem, val & ((1 << rem) - 1), rem
    total = read() + 1; tb = log_ceil(total)
    req, val, rem = pull(0, tb, 0); req += 1; rb = log_ceil(req)
    pad, val, rem = pull(val, rb, rem)
    idx, val, rem = pull(val, tb, rem)
    return total, req, pad, idx, pos[0]

out = sys.argv[1]; os.makedirs(out, exist_ok=True); st = collections.Counter()
for d in sys.argv[2:]:
    for root, ds, fs in os.walk(d):
        fec = [f for f in fs if f.endswith(".fec")]
        if not fec: continue
        st["folders"] += 1
        shares = {}
        try:
            for f in fec:
                p = os.path.join(root, f)
                with open(p, "rb") as h: head = h.read(8)
                if len(head) < 4: continue
                total, req, pad, idx, hl = parse_header(head)
                shares[idx] = (p, hl, req, pad, total)
        except Exception as e:
            st["header error"] += 1; continue
        if not shares: st["empty"] += 1; continue
        req, pad, total = next(iter(shares.values()))[2:]
        st["k=%d n=%d" % (req, total)] += 1
        if any(i not in shares for i in range(req)):
            st["missing primary shares"] += 1; continue
        hs = [open(shares[i][0], "rb") for i in range(req)]
        for i, h in enumerate(hs): h.seek(shares[i][1])
        first = hs[0].read(4096); hs[0].seek(shares[0][1])
        kind = "pack" if first[:6] == b"\0\0\0\x22\x0a\x20" else "other"
        st["kind " + kind] += 1
        name = os.path.join(out, "%s-%s-%s" % (kind, root.split("/")[-2], root.split("/")[-1]))
        size = 0
        with open(name, "wb") as o:
            while True:
                blocks = [h.read(4096) for h in hs]
                if not blocks[0]: break
                for b in blocks: o.write(b); size += len(b)
            if pad: o.truncate(size - pad)
        os.utime(name, (os.path.getmtime(shares[0][0]),) * 2)
        st["bytes " + kind] += size - pad
print(dict(st))
