#!/usr/bin/env python3
"""Offline reader for a Space Monkey V1 `sm` partition (flud dfs block store).

Derived from the device's own Python code (space/common/keys.py, crypto.py, io.py,
flud/dfs/storage_shim.py, flud/dfs/storage/lsl.py, space/common/filesystem.proto).

Needs: python3, `cryptography`. Reads only. Never prints key material.

  smfs.py --sm /path/to/sm ls [-R] [--depth N]      list the tree from the root inode
  smfs.py --sm /path/to/sm stat                     root inode summary
"""
import argparse, base64, binascii, hashlib, hmac as _hmac, os, re, struct, sys, zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DIR, FILE, SYMLINK = 0, 1, 2


def H(b):
    return hashlib.sha256(b).digest()


def hmac(secret, msg):
    return _hmac.new(secret, msg, hashlib.sha256).digest()


def aes_cbc_dec(key, data, iv=b"\0" * 16):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(data) + d.finalize()


def unpad(data):
    n = int(data[-1:].decode("ascii"), 16) or 16
    if data[-n:] != data[-1:] * n:
        raise ValueError("bad padding")
    return data[:-n]


class CK:
    """Content key: write -> read = sha256(write) -> verify = sha256(read)."""

    def __init__(self, write=None, read=None, verify=None):
        self.write = write
        self.read = read if read is not None else (H(write) if write else None)
        self.verify = verify if verify is not None else (H(self.read) if self.read else None)

    def object_id(self, volume_id):
        return hmac(volume_id, self.verify)[16:32]

    def enc_key(self, volume_id, is_block):
        return self.read[:16] if is_block else hmac(volume_id, self.verify)[:16]


# ---- protobuf wire parsing (no dependency on generated classes) ----
def pb(buf):
    out, i, n = [], 0, len(buf)
    while i < n:
        key, i = _varint(buf, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(buf, i)
        elif wt == 2:
            ln, i = _varint(buf, i)
            v = buf[i:i + ln]
            if len(v) != ln:
                raise ValueError("truncated")
            i += ln
        elif wt == 1:
            v = buf[i:i + 8]; i += 8
        elif wt == 5:
            v = buf[i:i + 4]; i += 4
        else:
            raise ValueError("wire type %d" % wt)
        out.append((f, v))
    return out


def _varint(buf, i):
    v = s = 0
    while True:
        b = buf[i]; i += 1
        v |= (b & 0x7F) << s
        if not b & 0x80:
            return v, i
        s += 7


def first(fields, num, default=None):
    for f, v in fields:
        if f == num:
            return v
    return default


def frames(buf, i=0):
    """Frames: options byte (0 plain, 1 = crc32 trailer), 3-byte BE length, content."""
    while i < len(buf):
        opt = buf[i]
        ln = int.from_bytes(buf[i + 1:i + 4], "big")
        c = buf[i + 4:i + 4 + ln]
        i += 4 + ln
        if opt == 1:
            i += 4
        elif opt != 0:
            raise ValueError("frame options %d" % opt)
        yield c


class Store:
    def __init__(self, sm):
        self.sm = sm
        self.dfs = os.path.join(sm, "storage", "dfs")
        conf = open(os.path.join(sm, "volume.conf")).read()
        self.fs_secret = self._val(conf, "fs_secret")
        self.root_volume_id = self._val(conf, "root_volume_id")
        self.missing = 0
        self.small = {}

    def load_ldb_dump(self, tsv):
        """Load objects <= 4,096 bytes from an `ldbdump` dump of storage/dbs1/dfs (key prefix 0001)."""
        best = {}
        for line in open(tsv):
            f, seq, typ, k, v = line.rstrip("\n").split("\t")
            if k.startswith("0001") and len(k) == 36 and typ == "1":
                if k not in best or int(seq) > best[k][0]:
                    best[k] = (int(seq), v)
        self.small = {bytes.fromhex(k[4:]): bytes.fromhex(v) for k, (q, v) in best.items()}

    @staticmethod
    def _val(conf, name):
        m = re.search(r"^\s*%s\s*=\s*(\S+)" % name, conf, re.M)
        v = m.group(1).strip("\"'")
        if re.fullmatch(r"[0-9a-fA-F]{64}", v):
            return binascii.unhexlify(v)
        return base64.b64decode(v + "=" * (-len(v) % 4))

    def root(self):
        return CK(write=hmac(self.fs_secret, self.root_volume_id)), self.root_volume_id

    def path(self, object_id):
        name = base64.b64encode(object_id, b"_+").decode().rstrip("=")
        return os.path.join(self.dfs, name[-3:-1], name)

    def raw(self, object_id):
        """Logical stored object (ciphertext + trailing options byte), or None."""
        if object_id in self.small:
            return self.small[object_id]
        p = self.path(object_id)
        try:
            buf = open(p, "rb").read()
        except FileNotFoundError:
            return None
        fr = frames(buf)
        next(fr)  # first frame: 4-byte checksum block size
        return b"".join(fr)

    def get(self, ck, volume_id, is_block):
        obj = self.raw(ck.object_id(volume_id))
        if obj is None:
            return None
        if obj[-1:] != b"\0":
            raise ValueError("options byte")
        return unpad(aes_cbc_dec(ck.enc_key(volume_id, is_block), obj[:-1]))


class INode:
    def __init__(self, ser, ck, volume_id):
        self.ck, self.volume_id = ck, volume_id
        fr = list(frames(ser))
        self.header = pb(fr[0])
        cur = pb(fr[1])
        self.old_versions_frame = fr[2] if len(fr) > 2 else b""
        self.meta = pb(first(cur, 1, b""))
        self.type = first(self.meta, 1, 0)
        self.mtime = first(self.meta, 4, 0)
        self.dirents = [pb(v) for f, v in cur if f == 2]
        self.refs = [pb(v) for f, v in cur if f == 3]
        self.version_timestamps = [v for f, v in self.header if f == 5]

    def child_key(self, e):
        """DirEnt / StorageRef -> CK. Plain content_key, or keys encrypted with the owner's."""
        num = {"ck": 3, "ew": 6, "er": 7, "vk": 8} if self._is_dirent(e) else {"ck": 2, "ew": 4, "er": 5, "vk": 6}
        w = first(e, num["ck"])
        if w is None and first(e, num["ew"]) is not None and self.ck.write:
            w = aes_cbc_dec(self.ck.write[:16], first(e, num["ew"]))
        if w is not None:
            return CK(write=w)
        r = first(e, num["er"])
        if r is not None and self.ck.read:
            return CK(read=aes_cbc_dec(self.ck.read[:16], r))
        return CK(verify=first(e, num["vk"]))

    _is_dirent = staticmethod(lambda e: True)

    def entry(self, e):
        name = first(e, 1)
        if name is None and first(e, 5) is not None:
            name = unpad(aes_cbc_dec(self.ck.read[:16], first(e, 5)))
        vol = first(e, 2) or self.volume_id
        return name.decode("utf8", "replace"), vol, first(e, 4, 0), self.child_key(e)

    def ref(self, r):
        w = first(r, 2)
        if w is None and first(r, 4) is not None:
            w = aes_cbc_dec(self.ck.write[:16], first(r, 4))
        if w is not None:
            ck = CK(write=w)
        else:
            ck = CK(read=aes_cbc_dec(self.ck.read[:16], first(r, 5)))
        return ck, first(r, 1) or self.volume_id, first(r, 3, 0)


def walk(store, ck, vol, path, depth, maxdepth, out):
    ser = store.get(ck, vol, is_block=False)
    oid = ck.object_id(vol).hex()
    if ser is None:
        store.missing += 1
        out("?\t%s\t-\t%s\t(inode not in storage/dfs)" % (oid, path))
        return
    ino = INode(ser, ck, vol)
    if ino.type == DIR:
        out("d\t%s\t%d entries\t%s/" % (oid, len(ino.dirents), path))
        if depth >= maxdepth:
            return
        for e in ino.dirents:
            name, cvol, ctype, cck = ino.entry(e)
            walk(store, cck, cvol, path + "/" + name, depth + 1, maxdepth, out)
    else:
        size = sum(first(r, 3, 0) for r in ino.refs)
        out("%s\t%s\t%d bytes, %d blocks\t%s" % ("f" if ino.type == FILE else "l", oid, size, len(ino.refs), path))


def collect_dirs(store, ck, vol, path, acc):
    """Walk the live tree; acc[object_id] = (path, ck, vol, type)."""
    ser = store.get(ck, vol, is_block=False)
    oid = ck.object_id(vol)
    if ser is None:
        return
    ino = INode(ser, ck, vol)
    acc[oid] = (path or "/", ck, vol, ino.type)
    if ino.type == DIR:
        for e in ino.dirents:
            name, cvol, ctype, cck = ino.entry(e)
            if ctype == DIR:
                collect_dirs(store, cck, cvol, path + "/" + name, acc)
            else:
                acc[cck.object_id(cvol)] = (path + "/" + name, cck, cvol, ctype)


def parse_hit(blob):
    """Carved 16 KB blob -> logical object (ciphertext + options byte) or None. CRC-checked."""
    i, parts, n = 12, [], len(blob)
    while i + 4 <= n and blob[i] == 1:
        ln = int.from_bytes(blob[i + 1:i + 4], "big")
        c = blob[i + 4:i + 4 + ln]
        crc = blob[i + 4 + ln:i + 8 + ln]
        if len(crc) < 4 or zlib.crc32(c) & 0xFFFFFFFF != int.from_bytes(crc, "big"):
            break
        parts.append(c)
        i += 8 + ln
    obj = b"".join(parts)
    if len(obj) < 17 or (len(obj) - 1) % 16 or obj[-1:] != b"\0":
        return None
    return obj


def try_inode(obj, ck, vol):
    try:
        ser = unpad(aes_cbc_dec(ck.enc_key(vol, False), obj[:-1]))
        if ser[:3] != b"\0\0\0":
            return None
        return INode(ser, ck, vol)
    except Exception:
        return None


def pb_lenient(buf):
    """Like pb() but returns the fields parsed before a truncation."""
    out, i, n = [], 0, len(buf)
    try:
        while i < n:
            key, j = _varint(buf, i)
            f, wt = key >> 3, key & 7
            if wt == 0:
                v, j = _varint(buf, j)
            elif wt == 2:
                ln, j = _varint(buf, j)
                v = buf[j:j + ln]
                if len(v) != ln:
                    break
                j += ln
            else:
                break
            out.append((f, v)); i = j
    except IndexError:
        pass
    return out


def decode_version(blob, ck, vol):
    """Carved blob -> (INode, complete?) or (None, False).
    Complete objects are CRC-checked. Otherwise only the first filesystem block is trusted:
    CBC lets its ciphertext be decrypted alone, and whole directory entries inside it are kept."""
    obj = parse_hit(blob)
    key = ck.enc_key(vol, False)
    try:
        if obj is not None:
            ser = unpad(aes_cbc_dec(key, obj[:-1]))
            if ser[:3] == b"\0\0\0":
                return INode(ser, ck, vol), True
        ln = int.from_bytes(blob[13:16], "big")
        ct = blob[16:min(4096, 16 + ln)]
        ct = ct[:len(ct) - len(ct) % 16]
        ser = aes_cbc_dec(key, ct)
        if ser[:3] != b"\0\0\0" or ser[4] not in (0x08, 0x10):
            return None, False
        hl = int.from_bytes(ser[1:4], "big")
        hdr = ser[4:4 + hl]
        rest = ser[4 + hl:]
        if rest[:1] != b"\0":
            return None, False
        body = rest[4:4 + int.from_bytes(rest[1:4], "big")]
        ino = INode.__new__(INode)
        ino.ck, ino.volume_id = ck, vol
        ino.header = pb_lenient(hdr)
        cur = pb_lenient(body)
        ino.old_versions_frame = b""
        ino.meta = pb_lenient(first(cur, 1, b""))
        ino.type = first(ino.meta, 1, 0)
        ino.mtime = first(ino.meta, 4, 0)
        ino.dirents = [pb(v) for f, v in cur if f == 2]
        ino.refs = [pb(v) for f, v in cur if f == 3]
        ino.version_timestamps = [v for f, v in ino.header if f == 5]
        return ino, False
    except Exception:
        return None, False


def salvage(store, fd, center, ck, vol, span=256 << 20):
    """Find directory entries of one directory in raw blocks around byte offset `center` of the device.
    Decrypts the region as one CBC stream with the directory's key (contiguous file blocks of any older
    version decrypt correctly from their second block on; everything else gives random bytes), then tests
    every position that could start an entry. An entry is accepted only if the inode it names exists in
    the store. Returns {object_id: (name, vol, type, ck)}."""
    key = ck.enc_key(vol, False)
    parent = INode.__new__(INode)
    parent.ck, parent.volume_id = ck, vol
    pos = max(0, center - span) // 4096 * 4096
    end = center + span
    found, tail, iv = {}, b"", b"\0" * 16
    while pos < end:
        buf = os.pread(fd, 32 << 20, pos)
        buf = buf[:len(buf) - len(buf) % 16]
        if not buf:
            break
        data = tail + aes_cbc_dec(key, buf, iv)
        iv = buf[-16:]
        limit = len(data) - 1100
        i = data.find(b"\x12")
        while i != -1 and i < limit:
            try:
                ln, j = _varint(data, i + 1)
                if 40 <= ln <= 1024:
                    e = pb(data[j:j + ln])
                    fs = set(f for f, v in e)
                    if fs <= {1, 2, 3, 4, 5, 6, 7, 8} and fs & {3, 6, 7, 8} and fs & {1, 5}:
                        name, cvol, ctype, cck = parent.entry(e)
                        coid = cck.object_id(cvol)
                        if ctype in (DIR, FILE, SYMLINK) and coid not in found and (
                                coid in store.small or os.path.exists(store.path(coid))):
                            found[coid] = (name, cvol, ctype, cck)
            except Exception:
                pass
            i = data.find(b"\x12", i + 1)
        tail = data[-1100:]
        pos += len(buf)
    return found


def carved(store, hits_file, out, focus=(), device=None, dest=None):
    """device: raw partition/image the hits came from; enables re-reading records longer than the 16 KiB
    saved per hit, and `salvage` for emptied directories with no complete older version.
    dest: extract the recovered files that are not in the live tree into this directory."""
    fd = os.open(device, os.O_RDONLY) if device else None
    rck, rvol = store.root()
    live = {}
    collect_dirs(store, rck, rvol, "", live)
    out("# live objects with known keys: %d" % len(live))
    by_c1, nhits = {}, 0
    with open(hits_file, "rb") as f:
        while True:
            rec = f.read(8 + 16384)
            if len(rec) < 8 + 16384:
                break
            nhits += 1
            by_c1.setdefault(rec[24:40], []).append((int.from_bytes(rec[:8], "big"), rec[8:]))
    out("# carved file starts: %d (%d distinct first ciphertext blocks)" % (nhits, len(by_c1)))
    known = {oid: v for oid, v in live.items() if v[3] == DIR}
    done, lost, queue = set(), {}, list(known.items())
    focus = set(focus)

    def add_children(ino, path, off):
        newc = 0
        for e in ino.dirents:
            try:
                name, cvol, ctype, cck = ino.entry(e)
            except Exception:
                continue
            coid = cck.object_id(cvol)
            if coid in live or coid in lost:
                continue
            newc += 1
            cpath = path.rstrip("/") + "/" + name
            lost[coid] = (cpath, cck, cvol, ctype, off)
            if ctype == DIR:
                queue.append((coid, (cpath, cck, cvol, DIR)))
        return newc

    while queue:
        oid, (path, ck, vol, typ) = queue.pop()
        if oid in done:
            continue
        done.add(oid)
        cur = store.raw(oid)
        orphan = oid not in live
        if orphan and cur is not None:
            ino = try_inode(cur, ck, vol)
            if ino is not None and ino.type == DIR:
                add_children(ino, path, -1)
        cands = list(by_c1.get(cur[:16], [])) if cur else []
        if orphan or oid in focus or oid.hex() in focus:
            # header layout may have changed between versions: try this key on every hit
            key = ck.enc_key(vol, False)
            for c1, lst in by_c1.items():
                p = aes_cbc_dec(key, c1)
                if p[:3] == b"\0\0\0" and p[4] in (0x08, 0x10) and (cur is None or c1 != cur[:16]):
                    cands.extend(lst)
        seen = set()
        cur_off, best = None, 0
        for off, blob in cands:
            if blob in seen:
                continue
            seen.add(blob)
            if fd is not None and int.from_bytes(blob[13:16], "big") + 20 > len(blob):
                blob = os.pread(fd, 1 << 20, off)
            ino, complete = decode_version(blob, ck, vol)
            if ino is None or ino.type != DIR:
                continue
            if complete and cur is not None and parse_hit(blob) == cur:
                cur_off = off
                continue
            if complete:
                best = max(best, len(ino.dirents))
            newc = add_children(ino, path, off)
            out("old\t%s\toffset %d\t%s\tmtime %d\t%d entries\t%d not in live tree\t%s" % (
                oid.hex(), off, "complete" if complete else "first-block-only", ino.mtime, len(ino.dirents), newc, path))
        if fd is not None and (orphan or oid.hex() in focus) and cur is not None and cur_off is not None and best == 0:
            cino = try_inode(cur, ck, vol)
            if cino is not None and cino.type == DIR and not cino.dirents:
                newc = 0
                found = salvage(store, fd, cur_off, ck, vol)
                for coid, (name, cvol, ctype, cck) in found.items():
                    if coid in live or coid in lost:
                        continue
                    newc += 1
                    cpath = path.rstrip("/") + "/" + name
                    lost[coid] = (cpath, cck, cvol, ctype, -2)
                    if ctype == DIR:
                        queue.append((coid, (cpath, cck, cvol, DIR)))
                out("salvaged\t%s\taround offset %d\t%d entries\t%d not in live tree\t%s" % (
                    oid.hex(), cur_off, len(found), newc, path))
    out("# entries recovered that are not in the live tree: %d" % len(lost))
    nfile = nbytes = nmiss = 0
    for coid, (cpath, cck, cvol, ctype, off) in sorted(lost.items(), key=lambda kv: kv[1][0]):
        try:
            ser = store.get(cck, cvol, False)
        except Exception:
            ser = None
        if ser is None:
            nmiss += 1
            out("lost\t%s\t%s\tINODE MISSING\t%s" % ("dfl"[ctype], coid.hex(), cpath))
            continue
        ino = INode(ser, cck, cvol)
        if ino.type == DIR:
            out("lost\td\t%s\t%d entries\t%s/" % (coid.hex(), len(ino.dirents), cpath))
        else:
            size = sum(first(r, 3, 0) for r in ino.refs)
            have = 0
            for r in ino.refs:
                bck, bvol, _ = ino.ref(r)
                have += store.raw(bck.object_id(bvol)) is not None
            nfile += 1; nbytes += size
            out("lost\tf\t%s\t%d bytes, %d/%d blocks present\t%s" % (coid.hex(), size, have, len(ino.refs), cpath))
    out("# lost files recovered: %d, %.2f GB; inodes missing: %d" % (nfile, nbytes / 1e9, nmiss))
    if dest:
        import collections
        stats = collections.Counter()
        used = {}
        for coid, (cpath, cck, cvol, ctype, off) in sorted(lost.items(), key=lambda kv: kv[1][0]):
            if ctype == DIR:
                os.makedirs(os.path.join(dest, cpath.lstrip("/")), exist_ok=True)
                continue
            if used.setdefault(cpath, coid) != coid:
                root, ext = os.path.splitext(cpath)
                cpath = "%s.~%s%s" % (root, coid.hex()[:8], ext)
            extract(store, cck, cvol, cpath, dest, "/", stats, lambda m: out("extract\t" + m))
        out("# extracted: " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())))
    return lost


def extract(store, ck, vol, path, dest, prefix, stats, log):
    """Write the subtree under `prefix` into `dest`, preserving structure and mtimes.
    Each block is checked: its write key must equal HMAC(fs_secret, sha256(plaintext))."""
    ser = store.get(ck, vol, is_block=False)
    if ser is None:
        log("MISSING-INODE\t%s" % path); stats["missing_inode"] += 1
        return
    ino = INode(ser, ck, vol)
    inside = path.startswith(prefix) or path == prefix.rstrip("/")
    target = os.path.join(dest, path.lstrip("/"))
    if ino.type == DIR:
        if inside:
            os.makedirs(target, exist_ok=True)
        for e in ino.dirents:
            name, cvol, ctype, cck = ino.entry(e)
            cpath = path + "/" + name
            if cpath.startswith(prefix) or prefix.startswith(cpath + "/"):
                extract(store, cck, cvol, cpath, dest, prefix, stats, log)
        if inside and ino.mtime:
            os.utime(target, (ino.mtime / 1e6, ino.mtime / 1e6))
        return
    if not inside:
        return
    if ino.type == SYMLINK:
        log("SYMLINK-SKIPPED\t%s" % path); stats["symlink"] += 1
        return
    want = sum(first(r, 3, 0) for r in ino.refs)
    if os.path.exists(target) and os.path.getsize(target) == want and not stats["force"]:
        stats["skipped"] += 1
        return
    os.makedirs(os.path.dirname(target), exist_ok=True)
    ok = True
    with open(target + ".part", "wb") as f:
        for r in ino.refs:
            bck, bvol, bsize = ino.ref(r)
            try:
                data = store.get(bck, bvol, is_block=True)
            except Exception as ex:
                data = None
                log("BLOCK-ERROR\t%s\t%s" % (path, ex))
            if data is None:
                log("MISSING-BLOCK\t%s\t%s" % (path, bck.object_id(bvol).hex())); ok = False
                f.seek(bsize, os.SEEK_CUR)
                continue
            if len(data) != bsize:
                log("SIZE-MISMATCH\t%s" % path); ok = False
            if bck.write is not None and hmac(store.fs_secret, H(data)) != bck.write:
                log("HASH-MISMATCH\t%s" % path); ok = False
            elif bck.write is None:
                stats["unverifiable_blocks"] += 1
            f.write(data)
            stats["bytes"] += len(data)
        f.truncate(want)
    os.replace(target + ".part", target)
    if ino.mtime:
        os.utime(target, (ino.mtime / 1e6, ino.mtime / 1e6))
    stats["files_ok" if ok else "files_bad"] += 1


# Object ids (32 hex characters each, comma-separated in the environment variable SMFS_FOCUS) of live directories
# whose key is tried against every carved file start, to find their older versions. Use the directories
# that were rewritten when the data was lost (the folder that lost entries and its parents).
FOCUS = tuple(x for x in os.environ.get("SMFS_FOCUS", "").split(",") if x)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sm", required=True)
    ap.add_argument("cmd", choices=["stat", "ls", "carved", "extract"])
    ap.add_argument("--depth", type=int, default=1)
    ap.add_argument("--ldb", help="ldbdump TSV of storage/dbs1/dfs")
    ap.add_argument("--hits", help="output file of carve.py")
    ap.add_argument("--dest", help="extract: destination directory (must be on a case-sensitive filesystem)")
    ap.add_argument("--prefix", default="/", help="extract: only this path and below, e.g. /user_data/Music")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--device", help="carved: raw partition or image that carve.py scanned (read-only)")
    a = ap.parse_args()
    st = Store(a.sm)
    if a.ldb:
        st.load_ldb_dump(a.ldb)
    ck, vol = st.root()
    oid = ck.object_id(vol)
    if a.cmd == "extract":
        import collections
        stats = collections.Counter(); stats["force"] = int(a.force)
        extract(st, ck, vol, "", a.dest, a.prefix, stats, lambda m: print(m, flush=True))
        print("# " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())), file=sys.stderr)
        return
    if a.cmd == "carved":
        carved(st, a.hits, print, focus=FOCUS, device=a.device, dest=a.dest)
        return
    if a.cmd == "stat":
        print("root object id:", oid.hex())
        print("root path     :", os.path.relpath(st.path(oid), a.sm), "file" if os.path.exists(st.path(oid)) else ("in LevelDB" if oid in st.small else "NOT FOUND"))
        ser = st.get(ck, vol, False)
        if ser is not None:
            ino = INode(ser, ck, vol)
            print("type %d, %d dir entries, %d version timestamps, old-versions frame %d bytes"
                  % (ino.type, len(ino.dirents), len(ino.version_timestamps), len(ino.old_versions_frame)))
    else:
        walk(st, ck, vol, "", 0, a.depth, print)
        print("# inodes not found as files: %d" % st.missing, file=sys.stderr)


if __name__ == "__main__":
    main()
