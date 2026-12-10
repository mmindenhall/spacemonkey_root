# Offline recovery of your own files from a Space Monkey V1 drive

This guide explains how to read your files from a Space Monkey V1 data drive using an ordinary computer. The
Space Monkey device, the Space Monkey servers, and a running copy of the Space Monkey software are not
needed. It also explains how we recovered files that the device itself no longer listed.

To be exact about the software: we did use it, as a source of information. The storage format described here
was learned by decompiling the Python code that is installed on the drive's first partition. The tools in
this repository are new programs written from that knowledge. They contain no Space Monkey code, and you do
not have to decompile anything to use them.

**Contents**

1. [Prerequisite: unlock the drive first](#1-prerequisite-unlock-the-drive-first)
2. [How this guide was produced, and its limits](#2-how-this-guide-was-produced-and-its-limits)
3. [The short version](#3-the-short-version)
4. [How the device stores your files](#4-how-the-device-stores-your-files)
5. [Safety rules](#5-safety-rules)
6. [Part A: recover everything the device still listed](#6-part-a-recover-everything-the-device-still-listed)
7. [Why removed folders are harder](#7-why-removed-folders-are-harder)
8. [Part B: recover files the device no longer listed](#8-part-b-recover-files-the-device-no-longer-listed)
9. [What stays unrecoverable](#9-what-stays-unrecoverable)
10. [Reference: exact on-disk format](#10-reference-exact-on-disk-format)
11. [Reference: tools](#11-reference-tools)
12. [License](#12-license)

## 1. Prerequisite: unlock the drive first

The data drive of a Space Monkey V1 is locked with an ATA password that is stored in the chassis. A locked
drive returns read errors on every sector when connected to another computer, so nothing in this guide works
until the lock is removed.

Before starting the steps in this guide, we followed the main [README](../README.md) of this repository:

1. Booted the chassis from a spare disk with a Debian root file system.
2. Read `hdd_password` from the U-Boot environment.
3. Removed the password from the drive with `hdparm --security-disable`.

Only after that was the drive connected to an ordinary Linux computer, read-only, for everything described
below. This guide starts at that point and does not repeat those steps.

## 2. How this guide was produced, and its limits

This is the record of one recovery, done in late 2026 on one drive that had been offline since 2016.

The work was an extended, interactive collaboration between the drive's owner and an AI model (Claude
Fable 5.2 by Anthropic, used through Claude Code):

- The owner supplied the hardware, ran the steps that needed physical access or a password, remembered what
  the lost folders had contained, and repeatedly suggested further places to look for keys: the swap
  partition, the partition holding other customers' data, and leftover upload files.
- The model read the device's software, worked out the on-disk format, wrote the tools in `tools/`, and ran
  the scans.

Several of the key sources in Part B were found only because one side proposed a place and the other tested
it. Nothing here comes from Space Monkey or Vivint documentation. The format description is derived from
decompiling the device's Python code, found on the drive itself (details in
[section 10](#10-reference-exact-on-disk-format)).

Limits:

- **One device.** Tested on one V1 device with software packages dated up to July 2016. Other software
  versions may differ.
- **The wiping update.** This drive was never online after August 2016, so the vendor's later data-wiping
  update (see issue #3 of the upstream repository) never ran on it. If that update ran on your device, the
  data directories were deleted and this guide probably does not help.
- **Research code.** The tools were written during the recovery. Five of them are published as they were
  run and need small adjustments (see [section 11](#11-reference-tools)).

## 3. The short version

- Your files are on the fourth partition of the drive, encrypted.
- Everything needed to decrypt them is on that same partition, in a small file named `volume.conf`. No
  server, account password, or hardware id takes part.
- `tools/smfs.py` reads `volume.conf`, lists your folders, and writes all files out with their original
  names and folder structure. For most people this is the whole job ([Part A](#6-part-a-recover-everything-the-device-still-listed)).
- If a folder was removed on the device (deleted, or lost through a software bug as in our case), its data
  is very likely still on the disk, but the key to it was thrown away with the folder's entry.
  [Part B](#8-part-b-recover-files-the-device-no-longer-listed) lists the places where copies of such keys
  survive.

Our result: the current file tree gave about 36,000 files (152 GB). The methods in Part B gave about 2,100
further files (9.6 GB) that the tree no longer listed. About 370 files stayed unreadable.

## 4. How the device stores your files

You need this model to follow the rest of the guide. Exact byte layouts are in
[section 10](#10-reference-exact-on-disk-format); this section only explains the idea.

### 4.1 Three kinds of objects

The device does not store your files as files. It stores **objects**. Each object is one encrypted file on
the drive, with a name that looks random. There are three kinds:

| Object | What it contains when decrypted |
|---|---|
| **Folder record** | The list of entries in one folder. Each entry has a name and **the key of the child it points to**. |
| **File record** | Size and dates of one file, and a list of its data blocks, **with the key of each block**. |
| **Data block** | Up to 4 MiB of the file's actual content. |

A file of 10 MB is therefore one file record plus three data blocks. A folder with 300 photos is one folder
record plus 300 file records plus their data blocks.

### 4.2 Every key is stored in the parent

Each object is encrypted with its own key. The key of an object is stored inside the object one level
above it:

```mermaid
flowchart TD
    conf["volume.conf<br/>fs_secret and root_volume_id"]
    root["Folder record: top-level folder"]
    photos["Folder record: Pictures"]
    trip["Folder record: Trip"]
    file["File record: IMG_0001.JPG"]
    b1["Data block 1"]
    b2["Data block 2"]

    conf -- "key is computed from the two values" --> root
    root -- "entry 'Pictures' holds its key" --> photos
    photos -- "entry 'Trip' holds its key" --> trip
    trip -- "entry 'IMG_0001.JPG' holds its key" --> file
    file -- "holds key of block 1" --> b1
    file -- "holds key of block 2" --> b2
```

Reading a file therefore means walking down from the top:

1. Compute the key of the top-level folder from the two values in `volume.conf`.
2. Decrypt the top-level folder record. It lists the entries of that folder and the key of each.
3. Pick an entry, decrypt that folder record with the key from the entry, and repeat until you reach the
   file record.
4. Decrypt the file record. It lists the data blocks and the key of each.
5. Decrypt the data blocks and join them. That is the file.

The key of the top-level folder is the only key that is computed. The keys of all other folder records and
file records are random numbers that the device made up when the folder or file was created. **A random key
exists only where it was written down: in the parent's entry.** This fact is the reason removed folders are
hard to recover ([section 7](#7-why-removed-folders-are-harder)).

### 4.3 From a key to a file on the drive

Nothing on the drive says "this file is the record of folder X". Instead, the name of an object's file is
computed from the object's key. If you have the key, you can compute where the object is; if you do not, the
object is one of about 100,000 files with random-looking names.

Each key comes in three strengths. Each one is the SHA-256 hash of the one before, so a stronger key gives
you the weaker ones but not the other way round:

```mermaid
flowchart LR
    w["write key"] -- "SHA-256" --> r["read key"]
    r -- "SHA-256" --> v["verify key"]
    v -- "HMAC-SHA256 with the volume id" --> m["32 mixed bytes"]
    m --> rk["first 16 bytes:<br/>AES key that decrypts a<br/>folder record or file record"]
    m --> oid["last 16 bytes:<br/>object id = the file name<br/>in the block store"]
    r --> bk["first 16 bytes of the read key:<br/>AES key that decrypts a data block"]
```

What each strength lets you do:

| You have | Folder record or file record | Data block |
|---|---|---|
| **verify key** | Find it and decrypt it | Find it, but not decrypt it |
| **read key** (or write key) | Find it and decrypt it | Find it and decrypt it |

The **volume id** is a 32-byte value that identifies your account's storage. It is the `root_volume_id` in
`volume.conf`, it is the same for all of your objects, and it is stored in the clear in many places.

Two consequences are used throughout Part B:

- **A verify key alone opens a record.** If you find the verify key of a file record anywhere, you can
  decrypt that record, and the record contains the full keys of its data blocks, so you get the whole file.
  If you find the verify key of a folder record, you get the names and keys of everything below it.
- **A candidate key can be tested.** Take any 32 bytes, treat them as a verify key, and compute the object
  id. If a file with that name exists in the block store, the 32 bytes are a real key. Random bytes
  practically never pass this test, so a scan for keys produces no false results.

### 4.4 Where these things are on the drive

| Partition | Content |
|---|---|
| 1 | Root file system (Debian armel) with the Space Monkey software as `.deb` packages |
| 2 | Logs |
| 3 | Swap, 1 GB |
| 4 | `sm`, mounted on the device at `/var/spacemonkey`: your data, 1,024 GiB |
| 5 | `remote`: pieces of other customers' data that your device stored for them |

On partition 4:

| Path | Content |
|---|---|
| `volume.conf` | `fs_secret` and `root_volume_id`: the two values everything starts from |
| `storage/dfs/XX/<name>` | The block store: one file per object, spread over 4,096 subdirectories |
| `storage/dbs1/dfs` | A LevelDB database holding the objects of 4,096 bytes or less |
| `storage/dfs-gc-work/` | Working files of the garbage collector (important in Part B) |
| `storage/trash`, `storage/tmp` | Leftover files from uploads |
| `flud-gc.log` | The garbage collector's log: one line for every object it found referenced, on every pass |

The **garbage collector** is a background job on the device. It repeatedly walks the whole tree from the top
and marks every object it reaches. Objects it does not reach are unreferenced. On our device it was
configured not to delete unreferenced objects from the local drive, which is why removed data was still
there years later.

## 5. Safety rules

- **Never write to the original drive.** On Linux, set the kernel read-only flag
  (`blockdev --setro /dev/sdX` and the same for each partition) and mount with `-o ro,noload`. The `noload`
  option stops ext3 from replaying its journal, which would be a write.
- **Never put the drive back in the chassis,** and never let the device's software reach the internet.
- **On macOS, choose Ignore.** macOS cannot read ext3 and offers to initialize the disk. Initializing
  destroys the data.
- **Keep `volume.conf` private.** It opens all of your data. Key files produced in Part B are equally
  sensitive.
- **Use a case-sensitive file system for the copy.** Block-store file names differ only by upper and lower
  case in many instances. ext4 and case-sensitive APFS work. exFAT and default APFS make names collide.
- **Verify every copy with checksums.** One of our USB drives returned different bytes on repeated reads of
  the same file without reporting any error.

## 6. Part A: recover everything the device still listed

Five steps, each described below: copy, dump the small-object database, check that decryption works, list,
extract.

**Step 1: copy.** Make a file-level copy of partition 4 as root (`rsync -aH`), and images of partitions 1 to
3 (`dd`). All later steps work on the copies. In the commands below, `SM` is the directory holding the copy
of partition 4, so `SM/volume.conf` exists.

**Step 2: dump the LevelDB.** Small objects, including the top-level folder record, are in a database
instead of the block store. `ldbdump` reads the database files directly and does not open the database, so
it cannot modify it.

```
cd tools/ldbdump && go build
./ldbdump SM/storage/dbs1/dfs > ldb-dfs.tsv
```

**Step 3: check that decryption works.**

```
pip install cryptography
tools/smfs.py --sm SM --ldb ldb-dfs.tsv stat
```

This computes the top-level folder's key from `volume.conf`, finds the folder record, and decrypts it. If it
prints a number of directory entries, the method works for your drive.

**Step 4: list everything.**

```
tools/smfs.py --sm SM --ldb ldb-dfs.tsv ls --depth 99 > tree.tsv
```

The last line on the error output counts records that were listed in a folder but not found on disk. Ours
was 0.

**Step 5: extract.**

```
tools/smfs.py --sm SM --ldb ldb-dfs.tsv extract --dest OUT
```

`OUT` receives your folders and files with their original names and modification times. Every data block is
checked while it is written: the format lets the tool recompute each block's key from the decrypted content
and compare. The log marks any block that is missing or fails this check. Use `--prefix /some/folder` to
extract one folder only.

If `tree.tsv` contains everything you expect, you are done.

## 7. Why removed folders are harder

When a folder is removed on the device, the device rewrites the parent folder's record without that entry.
Nothing else changes:

```mermaid
flowchart LR
    subgraph before["Before"]
        direction TB
        p1["Folder record: Pictures<br/>entries: Trip, Party"]
        t1["Folder record: Trip"]
        y1["Folder record: Party"]
        f1["File records and data blocks"]
        p1 -- "holds key" --> t1
        p1 -- "holds key" --> y1
        t1 -- "holds keys" --> f1
    end
    subgraph after["After 'Trip' is removed"]
        direction TB
        p2["Folder record: Pictures<br/>entries: Party"]
        t2["Folder record: Trip<br/>still on disk, encrypted"]
        y2["Folder record: Party"]
        f2["File records and data blocks<br/>still on disk, encrypted"]
        p2 -. "entry and key are gone" .-x t2
        p2 -- "holds key" --> y2
        t2 -- "holds keys" --> f2
    end
    before ~~~ after
```

After the removal:

- The folder record of `Trip`, all file records below it, and all their data blocks are still files in the
  block store.
- The key of `Trip` was a random number stored in one place, the entry in `Pictures`, and that entry no
  longer exists in the current version of `Pictures`.
- Without the key you cannot compute which of the 100,000 files is the record of `Trip`, and you could not
  decrypt it if you knew.

So recovering a removed folder means finding **a surviving copy of a key**: the key of the removed folder
itself, or of any file record below it. The drive keeps more such copies than one would expect, because the
device wrote keys into temporary files and memory that were later discarded but not overwritten.

In our case a bug in the desktop client removed several picture folders during a folder move in 2016. The
garbage collector's log showed it: the number of objects reached per pass dropped on that day, while no
block-store file was deleted.

## 8. Part B: recover files the device no longer listed

### 8.1 Preparation

1. **Get raw access to partition 4.** The scans below read the whole partition including free space, so they
   need either the original drive (connected read-only) or a full image made with `ddrescue`. A file-level
   copy is not enough, because free space is not copied. Below, `DEV` is that device or image.
2. **Measure what is unreferenced.**

   ```
   tools/mkindex.py --sm SM --ldb ldb-dfs.tsv
   ```

   This writes `allobj.pkl` (the ids of all objects in the store) and `ref.pkl` (the ids reachable from the
   current tree), and prints the unreferenced objects by month of their file date. The months tell you
   which unreferenced data is the data you are looking for.
3. **Read the garbage collector log for the day of the loss.** Lines containing `lsl put` list each object
   written, with its id and size. Folder records that shrink sharply on that day are the folders that lost
   entries. Note their object ids; section 8.2 uses them.

### 8.2 The sources, in the order to try them

| # | Where a key copy survives | What it gives | Our yield |
|---|---|---|---|
| 1 | Older versions of folder records in free space | Names and full content | about 1,500 files |
| 2 | Folder entries in the swap partition | Names and full content | 285 files |
| 3 | Verify keys in garbage-collector working files and swap | Full content, usually without names | about 310 files |
| 4 | Later blocks of older folder records | Names for files from source 3 | names for about 270 files |
| 5 | Leftover upload files | Names and full content | 2 files |

#### Source 1: older versions of folder records in free space

**Why it works.** The device never modifies a folder record in place. It writes a new file and renames it
over the old one. The old file's content stays in the free space of the partition until something else is
written there. An old version of `Pictures` from before the removal still contains the entry for `Trip`,
with its key. And the key of `Pictures` itself has not changed, so the old version decrypts with the key
you already have from the current tree.

**How.**

```
tools/carve.py DEV hits.bin
SMFS_FOCUS=<object ids> tools/smfs.py --sm SM --ldb ldb-dfs.tsv --hits hits.bin --device DEV carved > carved.tsv
```

- `carve.py` reads the whole partition and records every place where a block-store file starts. This is
  possible because every block-store file begins with the same 12 bytes.
- `smfs.py carved` tries the keys of known folders on each of those places. When one decrypts, it is an
  older version of that folder. Entries in it that are missing from the current tree are followed downward
  and listed. Add `--dest OUT` to extract them.
- `SMFS_FOCUS` is a comma-separated list of object ids (32 hex characters each) of the folders that lost
  entries and of their parent folders, from step 3 of the preparation.

**What we saw.** Seven versions of one folder lay next to each other on the disk, two of them from months
before the loss. Older versions are usually near the current file, but one was 1,000 GB away, so scan the
whole partition. This source recovered three removed folders completely. ext3 undelete tools were of no use:
the ext3 journal covered only the last 17 minutes before the device was unplugged.

#### Source 2: folder entries in the swap partition

**Why it works.** While the device ran, it held decrypted folder records in memory. When memory was short,
Linux wrote memory pages to the swap partition, and they are still there, unencrypted. A decrypted folder
entry contains the child's name and key.

**How.** `tools/swap_entries.py` searches the swap image for byte patterns shaped like folder entries, keeps
those whose key leads to an object that exists in the store but is not in the tree, and extracts the files.
It guesses the parent folder from the nearest folder header found shortly before the entry in the image.

**What we saw.** Swap holds only recent activity. It gave us files that had been uploaded on the day of the
loss.

#### Source 3: verify keys in garbage-collector working files and swap

**Why it works.** On every pass, the garbage collector wrote a temporary database listing each object it
reached, as `verify key` followed by `volume id`. It deleted that database after the pass, but deleting a
file does not erase its content. Our log recorded about 1,100 passes, so free space held many such lists.
Passes made before the loss listed the objects that were removed later.

Because the volume id is a fixed, known 32-byte value, it acts as a marker: search the raw partition for it,
and the 32 bytes in front of each occurrence are a candidate verify key. The test from section 4.3 then
confirms or rejects each candidate.

```mermaid
flowchart LR
    a["Scan raw bytes for<br/>the volume id"] --> b["Take the 32 bytes<br/>before each occurrence"]
    b --> c["Compute the object id<br/>from those 32 bytes"]
    c --> d{"Does an object<br/>with that id exist?"}
    d -- "No" --> e["Discard"]
    d -- "Yes" --> f["Valid verify key:<br/>decrypt the record"]
    f --> g{"Kind of record"}
    g -- "File record" --> h["Extract the file.<br/>Its name is unknown"]
    g -- "Folder record" --> i["Names and keys of<br/>everything below it"]
```

**How.**

```
tools/vkscan.py  --sm SM --objects allobj.pkl --out vks.pkl  DEV
tools/vkscan2.py --sm SM --objects allobj.pkl --out vks2.pkl DEV
tools/vkextract.py --sm SM --ldb ldb-dfs.tsv --ref ref.pkl --dest OUT vks.pkl vks2.pkl
```

- Run the scans on partition 4, on the swap image, and on the images of partitions 1 and 2.
- `vkscan2.py` does what `vkscan.py` does and also handles database files that were stored compressed
  (Snappy), where most keys are not preceded by a literal copy of the volume id.
- `vkextract.py` extracts every unreferenced file whose record decrypts with a harvested key.

**What we saw.** A file record opened this way gives the complete file but not its name, because the name
was in the parent folder's entry. `vkextract.py` names such files by the date stored in the record and a
type guessed from the first bytes. Nearly all useful keys were in the first 34 GB of partition 4 and in
swap.

#### Source 4: later blocks of older folder records

**Why it works.** Source 1 needs the first block of an old folder record, because that is where the
12-byte start pattern is. If the first block has been overwritten, later blocks of the same old record may
still exist, and they contain entries too.

**How.** `tools/salvage_scan.py --targets <folder names>` decrypts the entire partition with the key of one
known folder. Almost everything comes out as random bytes. Blocks that once belonged to an old version of
that folder come out as readable entries. Each entry contains the volume id, which serves as the marker, and
an entry is accepted only if the object it names exists in the store.

**What we saw.** This did not find new files, but it found the entries for most of the files that source 3
had recovered without names, so they could be renamed and put back in their folders.

#### Source 5: leftover upload files

**Why it works.** Before uploading, the device packed changed objects into pack files, then split each pack
into 40 erasure-coded shares, any 20 of which rebuild the pack. Interrupted uploads left packs and shares
in `storage/trash` and `storage/tmp`. Objects inside a pack are byte-for-byte the same as in the block
store, so an old folder record inside a pack decrypts with that folder's key, like in source 1.

**How.** `tools/fecjoin.py` rebuilds packs from share folders (`rsl*/chunkN.fec`) that still have shares 0
to 19, which are plain slices of the pack and need no decoding. `tools/packscan.py` then decrypts the
folder records found in packs and lists entries that are missing from the tree.

**What we saw.** Packs dated back two years, but only two files were new.

### 8.3 Places that gave nothing

| Place | Why it did not help |
|---|---|
| LevelDB `storage/dbs1/dfs` | Holds no older versions of any object and no keys in its per-object metadata |
| ext3 journal, undelete tools | The journal covered only the last 17 minutes before power-off |
| Logs on partition 2 | Error lines print verify keys, but only for objects that are missing from the disk; the storage log is kept for 7 days |
| Partition 5 | Holds only other customers' pieces (checked with `tools/cslscan.py`) |
| Keys written as text (hex, base64) | Only copies of `volume.conf` and certificates were found |

Not tried: reading the chassis flash memory (the key derivation does not use the hardware id), and full
Reed-Solomon decoding of share folders that lack some of shares 0 to 19.

## 9. What stays unrecoverable

A removed folder can be read only if some copy of a key leading to it survives in one of the sources above.
Two of our folders had no surviving key anywhere. Their data blocks are on the disk, but:

- each data block is encrypted with a key derived from its own content, which you cannot know without
  already having the content;
- each file record is encrypted with a random key that is written nowhere else.

About 370 files stayed unreadable for this reason.

**Not every unreferenced object is lost data.** About 20,000 small unreferenced records on our drive turned
out to be earlier file records for content that is still in the tree: the device had repeated an upload the
next day and written new records over the same data blocks. `tools/duptest.py` compares the write dates of
unreferenced and referenced objects to show such cases. Check this before concluding that a large amount of
data is missing.

## 10. Reference: exact on-disk format

Derived from the device's Python packages `spacemonkey-space` and `spacemonkey-fludlib` on partition 1. They
are Python 2.7 bytecode files, all of which `uncompyle6` decompiled. The storage daemon that actually ran is
a Go program (`goflud`), but the Python code contains the complete storage stack and uses the same format.
The word "inode" in the device's code means what this guide calls a folder record or file record.

**Keys**

| Item | Definition |
|---|---|
| read key | `SHA-256(write key)`, 32 bytes |
| verify key | `SHA-256(read key)`, 32 bytes |
| write key of the top-level folder | `HMAC-SHA256(key = fs_secret, msg = root_volume_id)` |
| mixed | `HMAC-SHA256(key = volume_id, msg = verify key)`, 32 bytes |
| object id | `mixed[16:32]` |
| AES key of a folder or file record | `mixed[0:16]` |
| AES key of a data block | `read key[0:16]` |
| write key of a new folder or file record | random |
| write key of a data block | `HMAC-SHA256(fs_secret, SHA-256(plaintext))` |

The last row is what makes the per-block check in `smfs.py extract` possible.

**Cipher.** AES-128-CBC with an all-zero IV. Padding: 1 to 16 copies of the ASCII hex digit of the padding
length, with `'0'` meaning 16.

**Stored object.** Ciphertext followed by one options byte `0x00`.

**Block-store file.**

- Name: base64 of the 16-byte object id, with `+` written as `_` and `/` written as `+`, padding removed.
- Subdirectory: the two characters before the last character of the name.
- Content: a sequence of frames. Each frame is an options byte `0x01`, a 3-byte big-endian length, the
  content, and a 4-byte CRC32. The first frame holds a 4-byte block size (65,536). The remaining frames
  joined together are the stored object.
- As a result every block-store file starts with the 12 bytes `01 00 00 04 00 01 00 00 20 86 b5 2b`.

**LevelDB `storage/dbs1/dfs`.** Objects of 4,096 bytes or less that never change are stored under the key
`0001` followed by the object id. Folder records that change are block-store files even when small.

**Decrypted record.** A sequence of frames (options byte `0x00`, 3-byte length): a header, the current
record, and optionally older versions (zlib-compressed; versioning was switched off on our device).

**Record fields (protocol buffers).**

| Message | Fields |
|---|---|
| Record | 1 metadata, 2 folder entries, 3 data block references, 4 extended attributes |
| Folder entry | 1 name, 2 volume id, 3 content key (write key in the clear), 4 type, 5 encrypted name, 6 and 7 write and read key encrypted with the parent's keys, 8 verify key |
| Data block reference | Same key fields as a folder entry, plus the block length |

**Upload pack.** 4-byte big-endian length, pack header, then repeated: 4-byte length, object header
(1 length, 2 counter, 3 mutable, 4 object id), object bytes as in the block store.

**Share file (`chunkN.fec`).** A bit-packed header (total shares minus 1, required shares minus 1, padding,
share index), then data. 20 of 40 required. Shares 0 to 19 are plain 4,096-byte slices of the pack taken in
turn.

## 11. Reference: tools

Requirements: Python 3 with the `cryptography` package; Go for `ldbdump`. All tools open the drive or image
read-only.

| Tool | Purpose |
|---|---|
| `smfs.py` | The format library, and the commands `stat`, `ls`, `extract`, `carved` |
| `ldbdump/` | Dumps every record of a LevelDB directory without opening the database |
| `mkindex.py` | Builds `allobj.pkl` and `ref.pkl`; reports unreferenced objects by month |
| `carve.py` | Finds the starts of block-store files, current or deleted, on a raw partition |
| `salvage_scan.py` | Finds folder entries in surviving later blocks of older folder records |
| `vkscan.py`, `vkscan2.py` | Harvest verify keys from raw partitions and images |
| `vkextract.py` | Extracts files and folders reachable from harvested verify keys |
| `packscan.py` | Decodes folder records inside upload packs |
| `fecjoin.py`, `fecjoin_lib.py` | Rebuild packs from share files |
| `chunksums.py` | SHA-256 per 4 MiB of an image or device, to compare an image with the drive |

Published as they were run, not cleaned up: `swap_entries.py`, `dir_versions.py`, `vkreport.py`,
`duptest.py`, `cslscan.py`. They take paths from environment variables (`SM_DIR`, `SM_HITS`, `SM_SWAP`,
`SM_DEST`, `SM_DEVICE`, `SM_CSL`) and expect `ldb-dfs.tsv`, `ref.pkl` and `allobj.pkl` in the current
directory. Read each one before using it.

`mkindex.py` was rewritten for this guide from a helper used during the recovery. It has not been run
against the drive in its new form.

## 12. License

The files in this `offline-recovery` directory are released under the MIT license (see `LICENSE` in this
directory). That license does not apply to the rest of the repository, which belongs to its original author.
