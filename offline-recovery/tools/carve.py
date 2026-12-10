#!/usr/bin/env python3
"""Find block-store file starts (live or deleted) on a raw ext3 partition or image.

Every file under storage/dfs starts, at a 4,096-byte filesystem block boundary, with the
checksum header frame: 01 00 00 04 | 00 01 00 00 | crc32. This scans for that signature
and appends each hit to an output file as: 8-byte big-endian byte offset + SAVE bytes.

  carve.py DEVICE OUT [--start BYTES] [--length BYTES]

Read-only on DEVICE.
"""
import argparse, os, struct, sys, time, zlib

SIG = b"\x01\x00\x00\x04\x00\x01\x00\x00" + struct.pack("!I", zlib.crc32(b"\x00\x01\x00\x00") & 0xFFFFFFFF)
BLK = 4096
SAVE = 16384
CHUNK = 64 << 20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("device"); ap.add_argument("out")
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--length", type=int, default=None)
    a = ap.parse_args()
    fd = os.open(a.device, os.O_RDONLY)
    size = os.lseek(fd, 0, os.SEEK_END)
    start = a.start - a.start % BLK
    end = size if a.length is None else min(size, start + a.length)
    hits, pos, t0 = 0, start, time.time()
    with open(a.out, "ab") as out:
        while pos < end:
            buf = os.pread(fd, min(CHUNK, end - pos), pos)
            if not buf:
                break
            i = buf.find(SIG)
            while i != -1:
                if i % BLK == 0:
                    blob = buf[i:i + SAVE]
                    if len(blob) < SAVE:
                        blob = os.pread(fd, SAVE, pos + i)
                    out.write(struct.pack("!Q", pos + i) + blob.ljust(SAVE, b"\0"))
                    hits += 1
                i = buf.find(SIG, i + 1)
            pos += len(buf)
            if (pos - start) % (CHUNK * 64) == 0:
                el = time.time() - t0
                print("%.1f GB scanned, %d hits, %.0f MB/s" % ((pos - start) / 1e9, hits, (pos - start) / 1e6 / el), file=sys.stderr, flush=True)
    print("done: %.1f GB scanned, %d hits" % ((pos - start) / 1e9, hits), file=sys.stderr)


if __name__ == "__main__":
    main()
