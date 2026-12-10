# Offline recovery of your own files from a Space Monkey V1 drive

This guide describes how the owner's files on a Space Monkey V1 data drive can be read without the device,
without Space Monkey's servers, and without running any Space Monkey software. It also describes how files
were recovered that the device's own file tree no longer listed.

## Prerequisite: unlock the drive first

The data drive of a Space Monkey V1 is locked with an ATA password that is stored in the chassis. A locked
drive returns read errors on every sector when connected to another computer, so nothing in this guide works
until the lock is removed.

Before starting the steps in this guide, we followed the main [README](../README.md) of this repository:
booted the chassis from a spare disk with a Debian root file system, read `hdd_password` from the U-Boot
environment, and removed the password from the drive with `hdparm --security-disable`. Only after that was
the drive connected to an ordinary Linux computer (read-only) for everything described below. This guide
starts at that point and does not repeat those steps.

## How this was produced

This is the record of one recovery, done in late 2026 on one drive that had been offline since 2016.
The work was an extended, interactive collaboration between the drive's owner and an AI model (Claude
Fable 5.2 by Anthropic, used through Claude Code). The owner supplied the hardware, ran the steps that
needed physical access or a password, remembered what the lost folders had contained, and repeatedly
suggested further places to look for keys (the swap partition, the partition holding other customers' data,
leftover upload files). The model read the device's software, worked out the on-disk format, wrote the tools
in `tools/`, and ran the scans. Several of the key sources listed in section 6 were found only because one
side proposed a place and the other tested it. Nothing here comes from Space Monkey or Vivint
documentation; the format description is derived from the software on the drive itself.

Limits you should know about:

- Tested on one V1 device, software packages dated up to July 2016. Other software versions may differ.
- The drive had never been online after August 2016, so the vendor's later data-wiping update (see issue #3
  of the upstream repository) never ran on it. If that update ran on your device, the data directories were
  deleted and this guide probably does not help.
- The tools are research code written during the recovery. Five of them are kept as they were run and need
  small adjustments (noted in section 8).

## 1. Summary

- Your files are stored encrypted in a block store on the fourth partition. Every key needed to read the
  current file tree derives from two values in one file on that same partition, `volume.conf`. No server,
  account password, or hardware id is involved.
- `tools/smfs.py` lists the tree and extracts all files with their folder structure, and checks every data
  block against a hash built into the format.
- Deleting or losing a folder on the device removes its entry from the parent folder. The data blocks stay
  on disk: on this device the garbage collector was configured not to delete local blocks. What is lost is
  the random key of the removed folder, which was stored only in the parent's entry.
- Such keys can still be found in several places on the drive (section 6). In this recovery the current
  tree gave about 36,000 files (152 GB), and the additional sources gave about 2,100 further files (9.6 GB)
  that the tree no longer listed. About 370 files stayed unreadable because no key for them survived.

## 2. Safety rules

- Never write to the original drive. Set the kernel read-only flag (`blockdev --setro /dev/sdX` and each
  partition) and mount with `-o ro,noload` so the ext3 journal is not replayed.
- Never put the drive back in the chassis, and never let the device's software reach the internet.
- macOS cannot read ext3 and offers to initialize the disk. Choose Ignore.
- `volume.conf` holds the secrets for all your data. Harvested key files (section 6) are secrets too. Do not
  publish them.
- Block-store file names are case-sensitive base64. Copy the block store only to a case-sensitive file
  system (ext4, case-sensitive APFS). On exFAT or default APFS, names collide.
- Verify every copy with checksums. In this recovery one USB SSD returned different bytes on repeated reads
  of the same file without reporting an error.

## 3. Drive layout

| Partition | Content |
|---|---|
| 1 | Root file system (Debian armel) with the Space Monkey software as `.deb` packages |
| 2 | Logs |
| 3 | Swap, 1 GB |
| 4 | `sm`, mounted on the device at `/var/spacemonkey`: your data, 1,024 GiB |
| 5 | `remote`: erasure-coded pieces of other customers' data |

On partition 4:

- `volume.conf`: `fs_secret` and `root_volume_id`.
- `storage/dfs/XX/<name>`: the block store, one file per object, in 4,096 subdirectories.
- `storage/dbs1/dfs`: LevelDB holding objects of 4,096 bytes or less, and per-object metadata.
- `storage/dfs-gc-work/`: working files of the garbage collector.
- `storage/trash`, `storage/tmp`: leftover upload files (packs and erasure-coded shares).
- `flud-gc.log`: the garbage collector's log. One line per referenced object per pass, plus puts and deletes.

## 4. Order of work

1. Copy first. Make a file-level copy of partition 4 (`rsync -aH` as root) and images of partitions 1 to 3
   (`dd`). Work on the copies. A full image of partition 4 (`ddrescue`) is needed for the free-space scans
   in section 6 unless you run those directly on the read-only drive.
2. Dump the LevelDB: `cd tools/ldbdump && go build && ./ldbdump SM/storage/dbs1/dfs > ldb-dfs.tsv`.
   This reads the table and log files directly and does not open (and so does not modify) the database.
3. List and extract the current tree (section 5 has the format):

   ```
   pip install cryptography
   tools/smfs.py --sm SM --ldb ldb-dfs.tsv stat
   tools/smfs.py --sm SM --ldb ldb-dfs.tsv ls --depth 99 > tree.tsv
   tools/smfs.py --sm SM --ldb ldb-dfs.tsv extract --dest OUT
   ```

   `SM` is the copy of partition 4. The extraction log marks any block that is missing or fails its check.
   If this gives you everything, you are done.
4. Only if files are missing from the tree: sections 6 and 7.

## 5. On-disk format

Derived from the device's Python packages `spacemonkey-space` and `spacemonkey-fludlib` on partition 1.
They are Python 2.7 bytecode; `uncompyle6` decompiled all of them. The storage daemon itself is a Go binary
(`goflud`), but the Python code contains the complete storage stack and uses the same format.

**Keys**

- A content key is a chain: `read = SHA-256(write)`, `verify = SHA-256(read)`, 32 bytes each.
- Root folder: `write = HMAC-SHA256(key = fs_secret, msg = root_volume_id)`.
- `mixed = HMAC-SHA256(key = volume_id, msg = verify)`. The object id is `mixed[16:32]`. The encryption key
  of a folder or file record (an "inode") is `mixed[0:16]`. The encryption key of a data block is
  `read[0:16]`.
- Cipher: AES-128-CBC with an all-zero IV. Padding: 1 to 16 copies of the ASCII hex digit of the padding
  length, `'0'` meaning 16.
- The key of a new folder or file record is random. The key of a data block is
  `write = HMAC-SHA256(fs_secret, SHA-256(plaintext))`, which gives a check for every decrypted block.
- A child's key is stored in its parent: a folder entry holds the child's plain write key (or write and read
  keys encrypted with the parent's keys, or only the verify key). A file record holds the keys of its data
  blocks the same way.

Two consequences matter for recovery. A verify key alone is enough to compute an object's id and decrypt
its record. And a record, once decrypted, contains the full keys of everything directly below it.

**Stored objects**

- Stored object = ciphertext plus one trailing options byte `0x00`.
- File name in `storage/dfs`: base64 of the 16-byte object id, with `+` written as `_` and `/` written as
  `+`, padding removed. Subdirectory = the two characters before the last character of the name.
- File content is framed. Each frame: options byte `0x01`, 3-byte big-endian length, content, 4-byte CRC32.
  The first frame holds a 4-byte block size (65,536). The remaining frames concatenated are the stored
  object. So every block-store file begins with the same 12 bytes:
  `01 00 00 04 00 01 00 00 20 86 b5 2b`.
- Objects of 4,096 bytes or less that never change are in LevelDB under key `0001` + object id. Folder
  records that change are files even when small.

**Records**

- A decrypted record is a sequence of frames (options `0x00`, 3-byte length): a header, the current record,
  and optionally older versions (zlib-compressed; versioning was disabled on this device).
- Records are protocol buffers. Record: metadata (field 1), folder entries (2), data block references (3),
  extended attributes (4). Folder entry: name (1), volume id (2), content key (3), type (4), encrypted name
  (5), encrypted write and read keys (6, 7), verify key (8).
- Data blocks are up to 4 MiB of plaintext.

## 6. Where keys for removed folders and files can still be found

Start by measuring what is unreferenced: `tools/mkindex.py` writes `allobj.pkl` (all object ids) and
`ref.pkl` (ids reachable from the tree) and prints the unreferenced objects by month. The garbage collector
log tells you when references disappeared: compare the number of `lsl: mark` lines per pass before and after
the event, and read the `lsl put` lines of that day to see which folder records were rewritten and at what
sizes. On this drive the log showed no local deletion after the first weeks of use.

Sources are listed in the order of what they yielded here.

### 6.1 Older versions of folder records in free space (about 1,500 files)

Each rewrite of a folder record writes a new file and renames it over the old one. The old file's blocks
stay in ext3 free space until reused. ext3 undelete tools did not help (the journal covered only the last
17 minutes of operation), but the content can be found directly:

```
tools/carve.py /dev/sdX4 hits.bin
SMFS_FOCUS=<object ids> tools/smfs.py --sm SM --ldb ldb-dfs.tsv --hits hits.bin --device /dev/sdX4 carved > carved.tsv
```

`carve.py` scans the raw partition for the 12-byte file signature at 4,096-byte boundaries. `smfs.py carved`
tries known folder keys on every hit, decodes older versions, and follows entries that are not in the
current tree. A folder's key does not change when the folder is emptied or rewritten, so if the folder (or
any ancestor that listed it) is still in the tree, its older versions decrypt. `SMFS_FOCUS` names the
folders whose key should be tried on every hit: the folder that lost entries and its parents (ids from
`smfs.py ls` or the garbage collector log). Pass `--dest` to extract.

Observations: older versions usually lie near the current file, but not always. Seven versions of one folder
were found next to each other, including two from months before the event. Records longer than 16 KiB need
`--device` so the rest can be read from the partition.

### 6.2 Folder entries in the swap partition (285 files)

The swap image contained plaintext folder entries (device memory that had been paged out), including the
plain content key of each entry. `tools/swap_entries.py` finds entries that name objects present in the
store but not in the tree, and assigns each to a parent folder by the nearest folder header before it. Swap
holds only recent activity; here it gave files uploaded on the day of the event.

### 6.3 Verify keys in garbage-collector working files and swap (about 310 files, most without names)

For every object it reaches, the garbage collector writes `section byte + verify key + volume id` into a
temporary LevelDB under `storage/dfs-gc-work/`. Those files are deleted after each pass, but their blocks
survive in free space, and the same layout appears in swap.

```
tools/vkscan.py  --sm SM --objects allobj.pkl --out vks.pkl  /dev/sdX4
tools/vkscan2.py --sm SM --objects allobj.pkl --out vks2.pkl /dev/sdX4      # also Snappy-compressed tables, text
tools/vkextract.py --sm SM --ldb ldb-dfs.tsv --ref ref.pkl --dest OUT vks.pkl vks2.pkl
```

The scan searches for the 32-byte volume id and tests the 32 bytes before it: a candidate is kept only if
the object id computed from it exists in the store, so there are no false positives. Run it on the swap
image and on partitions 1 and 2 as well. Nearly all useful keys were in the first 34 GB of partition 4 and
in swap.

A verify key of a file record gives the file's whole content but not its name (the name is in the parent).
`vkextract.py` names such files by the date in the record and a type guessed from the first bytes. A verify
key of a folder record gives names and keys of everything below it.

### 6.4 Middle blocks of older folder records (names for about 270 of the nameless files)

When the first block of an older folder record has been reused, `carve.py` cannot find it, but later blocks
may survive. `tools/salvage_scan.py --targets <folder names>` decrypts the whole partition as a CBC stream
with a known folder key and accepts an entry only if the record it names exists in the store. This restored
the names of most files that 6.3 had recovered without names.

### 6.5 Leftover upload files (2 files)

`storage/trash` and `storage/tmp` held pack files from interrupted uploads (`pack*`, `reusable-handle*`) and
erasure-coded shares (`rsl*/chunkN.fec`, 20 of 40 required, systematic, so shares 0 to 19 are plain slices).
Packs contain objects exactly as stored locally, so an older folder record inside a pack decrypts with that
folder's key. `tools/fecjoin.py` rebuilds packs from complete sets of shares 0 to 19;
`tools/packscan.py` decodes the folder records in packs. Low yield here, but the packs dated back two years.

### 6.6 Places that gave nothing

- LevelDB `storage/dbs1/dfs`: no superseded records, no keys in the per-object metadata.
- ext3 journal: only the last minutes before power-off.
- Logs on partition 2: the Go daemon prints verify keys in garbage-collector error lines, but only for
  objects that are missing from the disk. The storage daemon's log is kept for 7 days.
- Partition 5: only other customers' pieces (checked with `tools/cslscan.py`); no key and no pack of the
  owner's.
- Keys in text form (hex or base64) anywhere on the drive: only copies of `volume.conf` and certificates.
- Not tried: the chassis NAND (the key derivation does not use the hardware id); Reed-Solomon decoding of
  share sets that lack some of shares 0 to 19.

## 7. What stays unrecoverable, and why

A removed folder is readable only if some copy of a key leading to it survives: an older version of a parent
record, a memory page in swap, or a garbage-collector working file. Folders that had been unreachable for a
long time before the drive was unplugged had no such copy left. Their data blocks are on the disk, each
encrypted with a key derived from its own content, and their file records are encrypted with random keys
that are stored nowhere else.

Also expect unreferenced objects that are not lost data. On this drive about 20,000 small unreferenced
records were earlier file records of content that is still in the tree (an upload that the device repeated
the next day with new records over the same data blocks). `tools/duptest.py` compares the write times of
unreferenced and referenced objects to show this.

## 8. Tools

Python 3 with the `cryptography` package; Go for `ldbdump`. All tools open the drive or image read-only.

| Tool | Purpose |
|---|---|
| `smfs.py` | Format library; `stat`, `ls`, `extract`, `carved` |
| `ldbdump/` | Dump every record of a LevelDB directory without opening it |
| `mkindex.py` | Build `allobj.pkl` and `ref.pkl`; report unreferenced objects |
| `carve.py` | Find block-store file starts, current or deleted, on a raw partition |
| `salvage_scan.py` | Find folder entries in surviving middle blocks of older folder records |
| `vkscan.py`, `vkscan2.py` | Harvest verify keys from raw partitions and images |
| `vkextract.py` | Extract files and folders reachable from harvested verify keys |
| `packscan.py`, `fecjoin.py`, `fecjoin_lib.py` | Decode upload packs; rebuild packs from share files |
| `chunksums.py` | SHA-256 per 4 MiB of an image or device, to compare an image with the drive |
| `swap_entries.py`, `dir_versions.py`, `vkreport.py`, `duptest.py`, `cslscan.py` | Kept as run. They read paths from environment variables (`SM_DIR`, `SM_HITS`, `SM_SWAP`, `SM_DEST`, `SM_DEVICE`, `SM_CSL`) and expect `ldb-dfs.tsv`, `ref.pkl`, `allobj.pkl` in the current directory. Read each before use |

`mkindex.py` was rewritten for this guide from a helper used during the recovery and has not been re-run
against the drive in its new form.

## 9. License

The files in this `offline-recovery` directory are released under the MIT license (see `LICENSE` here). That
license does not apply to the rest of the repository, which belongs to its original author.
