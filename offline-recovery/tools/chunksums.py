#!/usr/bin/env python3
"""Read-only. Print sha256 of every 4 MiB chunk of a file or raw device: chunksums.py PATH [MAXBYTES]"""
import sys, os, hashlib
fd = os.open(sys.argv[1], os.O_RDONLY); lim = int(sys.argv[2]) if len(sys.argv) > 2 else None
i = 0; C = 4 << 20; done = 0
while True:
    n = C if lim is None else min(C, lim - done)
    if n <= 0: break
    b = os.read(fd, n)
    if not b: break
    print(i, len(b), hashlib.sha256(b).hexdigest(), flush=True); i += 1; done += len(b)
