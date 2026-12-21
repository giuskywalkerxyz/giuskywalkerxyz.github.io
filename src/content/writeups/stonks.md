---
title: "HackTheBox — Stonks (Sherlock)"
machine: "Stonks"
image: /machines/stonks.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Insane"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "windows", "data-deduplication", "ntfs", "mft", "reparse-point", "chunkstore", "file-recovery", "finance-fraud"]
summary: "An Insane Windows Server 2012 R2 Data Deduplication forensic challenge: trace dedup enable/disable events and schedules, parse the deduplicated report's MFT record and $REPARSE_POINT, follow the Ckhr stream map into the ChunkStore, and rebuild the deleted Internal Consolidated Financial Statements 2024.docx from two chunks to expose a $4.32M profit overstatement."
---

## Overview

**Stonks** is an Insane Windows DFIR Sherlock. Investigators seized a corporate file server belonging to a real-estate developer suspected of inflating revenue and hiding debt. The original financial statements were deleted, but the volume had been optimized by **Windows Data Deduplication**. The evidence is a 175 MB AccessData AD1 logical image containing selected files from the 40 GB system volume `C:` and the 512 MB data volume `D:`.

The investigation has three layers:

1. **Dedup administration on `C:`** — registry hives, event logs, Task Scheduler files and the Dedup configuration on `D:` reveal when the feature was installed, how many bytes the first job saved, when `D:` was last re-enabled, which extensions are excluded, how many files were optimized and when the next Throughput Optimization job runs.
2. **NTFS metadata on `D:`** — the deleted report survives in `D:\$MFT` as record **46**, flagged sparse + reparse point, with an `IO_REPARSE_TAG_DEDUP` `$REPARSE_POINT` attribute.
3. **ChunkStore recovery** — the reparse point points at a `Ckhr` stream header in the Stream container. Its `Smap`/chunk entries give the Data container offsets and lengths. Both chunks are stored raw, so concatenating them yields a valid DOCX whose financial figures differ dramatically from the audited copy.

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | When was the Windows Data Deduplication feature first installed? | `2025-09-18 09:56:40` |
| 2 | Bytes saved after the first optimization job completed | `6805707` |
| 3 | When was Data Deduplication most recently re-enabled on volume D:? | `2025-09-20 03:34:35` |
| 4 | File extensions not optimized, alphabetical | `avi, bak, edb, iso, jrs, mp4, tif` |
| 5 | How many files have been optimized? | `168` |
| 6 | When is the next Throughput Optimization job scheduled? | `2025-09-25 06:50:00` |
| 7 | Name of the deleted financial report | `Internal Consolidated Financial Statements 2024.docx` |
| 8 | MFT entry number of the report | `46` |
| 9 | FILE_ATTRIBUTE flags set on the report, ascending hex value | `FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT` |
| 10 | Offset in `$MFT` where the report's `$REPARSE_POINT` begins | `0x0000B9B0` |
| 11 | Number of deduplicated chunks for the report | `2` |
| 12 | Data length in bytes of the first deduplicated chunk | `61095` |
| 13 | SHA-256 of the recovered financial report | `e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513` |
| 14 | Full name of the person who drafted the report | `Elaine Chua` |
| 15 | Amount by which profit for the year was overstated | `4319751` |

## Artifact, integrity, and extraction

`Stonks.zip` (166 MB) uses the standard Sherlock password `hacktheblue` and extracts to a single `evidence.ad1`:

```text
89e0e96f42dedc374d8aeef8ae88b6f5f5d31c228cb667d721ab0eee3212bc88  Stonks.zip
942e8a3b668e31d9aab94c0a0ae7294af94f85011670179a1150cebd00f40243  evidence.ad1
```

`evidence.ad1` is a version-4 AccessData logical image (`Custom Content Image([Multi])`). Its root chain contains two NTFS volumes:

```text
\\.\PHYSICALDRIVEn:Partition 2 [40095MB]:NONAME [NTFS]   -> [root]\C   (system volume)
\\.\PHYSICALDRIVEn:Partition 3 [512MB]:Data [NTFS]       -> [root]\D   (deduplicated data volume)
```

FTK Imager can export the logical files directly. For scripted extraction I used `dissect.evidence` 3.13. Its multi-image AD1 helper only follows the first root child (and asserts that there is exactly one), so enumerate the partition `FileEntry` chain manually. With that single assertion relaxed in `dissect/evidence/ad1/ad1.py`, both volumes are accessible:

```python
import os, shutil
from dissect.evidence.ad1 import AD1
from dissect.evidence.ad1.ad1 import EntryType, FileEntry

ad1 = AD1("evidence.ad1")
part2 = FileEntry(ad1, 0x79)        # Partition 2 [40095MB] -> C:
part3 = FileEntry(ad1, 0x4184840)   # Partition 3 [512MB]   -> D:
print(part2.name, "|", part3.name)

def extract(entry, out):
    """Walk an AD1 directory tree; skip Deleted placeholders and 0-byte bogus records."""
    if entry.is_dir():
        for child in entry.children:
            extract(child, os.path.join(out, child.name))
        return
    if entry.type in (EntryType.Deleted, EntryType.Unknown_File) or entry.size == 0:
        return
    dest = os.path.join(out, entry.name)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        with entry.open() as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst)
    except Exception as exc:              # a few 0-byte NTFS metafiles have invalid chunk lists
        print("skip", dest, exc)

os.makedirs("extracted_c", exist_ok=True)
os.makedirs("extracted_d", exist_ok=True)
extract(part2, "extracted_c")
extract(part3, "extracted_d")
```

(`FileEntry.open()` returns zeros for optimized files, which is expected: their original bytes are only in the ChunkStore.)

Only selected files were captured from `C:` (registry hives, winevt logs, Tasks, `$MFT`, `$LogFile`, `$J`, user profiles) and the complete `D:` tree including `Finance\`, `$MFT` and `System Volume Information\Dedup\ChunkStore`. Important observation: reading deduplicated files through the logical image returns **all zeroes** for their data, because their real content lives only in the ChunkStore.

## 1. Deduplication administration (Tasks 1–6)

### Task 1 — Feature installation: `2025-09-18 09:56:40`

`Setup.evtx` shows the CBS servicing changes for `Dedup-Core` / `Microsoft-Windows-Dedup-Package` beginning at 09:56:34 UTC and completing at 09:56:41 UTC. `System.evtx` records the actual service installation through Service Control Manager event **7045**:

```text
EventID 7045  ServiceName: Data Deduplication Service
              ImagePath:   %SystemRoot%\system32\svchost -k ddpsvc
              StartType:   demand start
Timestamp: 2025-09-18T09:56:40.9727705Z UTC
```

Seconds are truncated, giving the accepted answer **`2025-09-18 09:56:40`**. The driver `Dedup` (`system32\drivers\dedup.sys`) and the dedup VSS writer were installed milliseconds later in the same event burst.

### Task 2 — Bytes saved by the first optimization job: `6805707`

`Microsoft-Windows-Deduplication%4Operational.evtx` opens with service start event 4101 at 10:01:59 UTC, then the first job events 6158/6148/4119. The first completion event **6153** is record 5 at `2025-09-18T10:11:07.2875517Z`:

```json
{"JobType":1,"VolumeDisplayName":"D:","SavingsRate":5,"SavedSpace":6805707,
 "OptimizedFileCount":166,"InPolicyFileCount":166,"JobElapsedTime":3,"FinalJobStage":7}
```

The `SavedSpace` field is **`6805707` bytes** (~6.49 MiB). Later jobs report 6,618,438 bytes; using the first job's event is what the question asks.

### Task 3 — Most recent re-enable on D:: `2025-09-20 03:34:35`

The Diagnostic channel shows `D:` being disabled and re-enabled repeatedly. The last cycle starts with event **8243** at `2025-09-20T03:31:38Z`: `The specified volume is not enabled for deduplication.` The volume is then re-enabled and the next optimization job starts at `03:34:49Z`.

The authoritative on-disk timestamp is in `D:\System Volume Information\Dedup\Settings\dedupConfig.01.xml` (and duplicated as `.02.xml`):

```xml
<property name='changeTime' type='VT_UI8' value='134028128759740533' />
```

`134028128759740533` is a Windows FILETIME (100 ns ticks since 1601-01-01):

```text
2025-09-20T03:34:35.974053Z UTC
```

The MFT record timestamps for `dedupConfig.01.xml` and `.02.xml` agree exactly (`created = modified = mft_modified = 2025-09-20 03:34:35.974053`). Truncated to whole seconds, the answer is **`2025-09-20 03:34:35`**. `Dedup.00.cfg` was last written a few seconds earlier at 03:34:24 while the configuration was being applied.

### Task 4 — Extensions not optimized: `avi, bak, edb, iso, jrs, mp4, tif`

The decoded `dedupConfig.01.xml` in `D:\System Volume Information\Dedup\Settings\` contains:

```text
excludeFileExtensions        = mp4|avi|iso|bak|tif
excludeFileExtensionsDefault = edb|jrs
```

Both lists exclude a file from deduplication. Splitting on `|` and sorting alphabetically gives seven three-letter extensions:

```text
avi, bak, edb, iso, jrs, mp4, tif
```

Do not confuse these with `noCompressionFileExtensions` (`asf|mov|wma|wmv|ace|arj|bhx|bz2|cab|gz|gzip|hpk|lha|lzh|lzx|pak|pit|rar|sea|sit|tgz|z|zip|zoo`): those files are still optimized and chunked, just stored uncompressed.

### Task 5 — Files optimized: `168`

Every late Operational event 6153 reports `OptimizedFileCount: 168` and `InPolicyFileCount: 168` (the count rose from 166 to 167 to 168 across early jobs). The live state file `D:\System Volume Information\Dedup\State\dedupStatistics.xml` confirms the final counters:

```text
optimizedFileCount      = 168
inPolicyFileCount       = 168
optimizedLogicalFileSize = 108666867
totalStoreSize          = 102048429
savingsSize             = 6618438
```

Answer: **`168`** files.

### Task 6 — Next Throughput Optimization run: `2025-09-25 06:50:00`

`C:\Windows\System32\Tasks\Microsoft\Windows\Deduplication\ThroughputOptimization` is a Task Scheduler 1.2 XML task running `ddpcli.exe enqueue /opt /scheduled /vol * /priority normal /throttle none /memory 50`. Its trigger is:

```xml
<CalendarTrigger>
  <StartBoundary>2025-09-20T06:50:00</StartBoundary>
  <Enabled>true</Enabled>
  <ScheduleByWeek>
    <DaysOfWeek><Thursday /></DaysOfWeek>
    <WeeksInterval>1</WeeksInterval>
  </ScheduleByWeek>
</CalendarTrigger>
```

Task Scheduler stores wall-clock times in the server's local time zone. The `SYSTEM` hive reports `TimeZoneKeyName = SE Asia Standard Time` (UTC+7) and `ActiveTimeBias = -420` minutes, so local time is UTC+7. The task was registered/modified at `2025-09-19T20:03:24Z` (also visible in WinRM Operational as a `ModifyInstance` on `MSFT_DedupJobSchedule`, and in the SOFTWARE TaskCache `DynamicInfo`), and evidence was collected on Saturday 2025-09-20. The weekly trigger fires on **Thursday** at **06:50:00 local**, so the next occurrence is Thursday **2025-09-25 06:50:00** local (which is 2025-09-24 23:50:00 UTC). HTB expects the Task Scheduler wall-clock value: **`2025-09-25 06:50:00`**.

Supporting schedules in the same folder: `BackgroundOptimization` runs hourly from 01:45 local, `WeeklyGarbageCollection` Saturday 02:45, `WeeklyScrubbing` Saturday 03:45. The scrubbing job's observed start at `2025-09-19T20:45Z` equals Saturday 03:45 at UTC+7, confirming the offset used by the scheduler.

## 2. NTFS metadata: locating the deleted report (Tasks 7–10)

`D:\$MFT` is only 524,288 bytes (512 records) and preserves both allocated and deleted records. Parsing it with `mft` (`PyMftParser`) and searching for finance/report names gives the target:

```text
entry 44  allocated=1  size=78323   Finance\Reports\Annual\2024\Audited Consolidated Financial Statements 2024.docx
entry 45  allocated=1  size=346625  Finance\Reports\Annual\2024\Audited Consolidated Financial Statements 2024.pdf
entry 46  allocated=0  size=90593   Finance\Reports\Annual\2024\Internal Consolidated Financial Statements 2024.docx
```

Logically, every allocated file under `D:\Finance` is still visible by name but its data reads as zeros. The AD1 directory tree lists `Internal Consolidated Financial Statements 2024.docx` as a `Deleted` entry under `Finance\Reports\Annual\2024`, while the audited DOCX/PDF are allocated. Record 46's `$STANDARD_INFORMATION` still holds its original size (`90593`), timestamps, and flags.

### Task 7 — Report name: `Internal Consolidated Financial Statements 2024.docx`

The deleted file is **`Internal Consolidated Financial Statements 2024.docx`** — the internal, actual set of accounts that was removed to conceal the loss.

### Task 8 — MFT entry number: `46`

The deleted record is MFT entry **`46`** (record number 46, decimal). Its header sequence number is 3 and its in-use flag is cleared (`flags = 0x0`), but its attribute list and resident reparse data are intact.

### Task 9 — FILE_ATTRIBUTE flags: `FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT`

Record 46's `$STANDARD_INFORMATION` resident value begins with the classic 8-byte timestamps; `file_attributes` at offset 0x20 is `0x00000620`:

```text
0x00000620 = 0x00000020  FILE_ATTRIBUTE_ARCHIVE
           + 0x00000200  FILE_ATTRIBUTE_SPARSE_FILE
           + 0x00000400  FILE_ATTRIBUTE_REPARSE_POINT
```

Ascending by hex value the flags are **`FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_REPARSE_POINT`**. These are attributes from `$STANDARD_INFORMATION`, not the MFT record header's in-use/directory bits. A deduplicated file is a sparse reparse point: NTFS keeps the logical length but replaces the data stream with a dedup tag.

### Task 10 — `$REPARSE_POINT` offset in `$MFT`: `0x0000B9B0`

Record 46 starts at file offset `46 × 1024 = 0xB800`. The raw record header gives `first_attr = 0x38`; walking attributes by their 4-byte lengths:

| Attribute | Type | Record offset | `$MFT` file offset |
|---|---|---|---|
| `$STANDARD_INFORMATION` | 0x10 | 0x038 | 0x0000B838 |
| `$FILE_NAME` | 0x30 | 0x098 | 0x0000B898 |
| `$DATA` (non-resident) | 0x80 | 0x160 | 0x0000B960 |
| `$REPARSE_POINT` | 0xC0 | 0x1B0 | **0x0000B9B0** |

The `$REPARSE_POINT` attribute header (type, length 160, resident flag, name, value length 132, value offset 24) begins at `$MFT` offset **`0x0000B9B0`**; its resident value starts at 0xB9C8. The answer is the attribute start, not the data start.

```text
Record 46 + 0x1B0 = 0x0000B900 + 0xB0 = 0x0000B9B0
```

## 3. Data Deduplication internals and recovery (Tasks 11–13)

### Reading the dedup reparse buffer

The 132-byte resident `$REPARSE_POINT` value begins with the generic `REPARSE_DATA_BUFFER` header (`ReparseTag = 0x80000013` = `IO_REPARSE_TAG_DEDUP`, `ReparseDataLength = 0x7C`, `Reserved = 0`) followed by the dedup payload. Offsets below are from the start of the MFT attribute value:

| Offset | Size | Meaning | Record 46 value |
|---|---|---|---|
| 0x00 | 4 | Reparse tag | `0x80000013` |
| 0x04 | 4 | Reparse data length / reserved | `0x0000007C` |
| 0x10 | 8 | Original logical file size | `0x161E1` = 90593 |
| 0x20 | 16 | ChunkStore GUID (mixed-endian) | `{6F89FF76-AE45-4802-BD0E-4075177C075F}` |
| 0x48 | 4 | Offset of the `Ckhr` stream header in Stream `.ccc` | `0x5260` |
| 0x60 | 32 | Stream Header Identifier hash | `f0973cbb3c2b95864ee8409f58687917c2b1865e0175731e6895f7808c867d19` |

The Stream container is `D:\System Volume Information\Dedup\ChunkStore\{6F89FF76-AE45-4802-BD0E-4075177C075F}.ddp\Stream\00010000.00000001.ccc` (10.5 MB). At offset `0x5260` it contains `Ckhr` whose embedded 32-byte hash equals the reparse point's Stream Header Identifier, confirming the match.

### Ckhr stream map layout

```text
0x00  Ckhr magic (43 6b 68 72), version/flags
0x08  uint32 stream id
0x0C  uint32 chunkDataLen:  (numChunks * 0x40) + 8
0x10  ... header fields, chunk size hints
0x38  32-byte Stream Header Identifier hash
0x68  "Smap" block marker
0x70  first chunk entry (64 bytes each)
```

Chunk entry layout (64 bytes):

| Offset | Size | Meaning |
|---|---|---|
| 0x00 | 4 | chunk index |
| 0x04 | 4 | flags / chunk kind |
| 0x08 | 8 | location in Data container (low 32 bits = byte offset) |
| 0x10 | 8 | cumulative logical end offset after this chunk |
| 0x18 | 32 | chunk hash |
| 0x38 | 8 | stored chunk payload length |

For record 46 at `0x5260`: `chunkDataLen = 0x00000088 = 136`, so `numChunks = (136 - 8) / 0x40 = 2`.

| Chunk | Entry offset | Data container offset | Stored length | Cumulative end | Chunk hash (prefix) |
|---|---|---|---|---|---|
| 0 | `0x52D0` | `0x0006CE20` | `0xEEA7` = 61095 | 61095 | `68e568e2f0f41373...` |
| 1 | `0x5310` | `0x0007BD20` | `0x733A` = 29498 | 90593 | `5ffbe14ef8342bb7...` |

The entries also carry an upper dword of `1` in the 64-bit location (`0x1_0006CE20`), identifying the container generation; the physical byte offset in the Data `.ccc` is the low 32 bits.

### Task 11 — Number of chunks: `2`

The report was split into **2** content-defined chunks of 61,095 and 29,498 bytes. Sum = 90,593 bytes, exactly the logical file size in both the reparse point and MFT record.

### Task 12 — First chunk data length: `61095`

The first chunk entry's stored length is `0xEEA7` = **`61095`** bytes. Because it is the first chunk its cumulative logical end offset is also 61095. The second chunk is `0x733A` = 29498 bytes. Both chunks are stored uncompressed: each Data container chunk header at the target offset is a 0x58-byte `Ckhr` header whose payload starts immediately after it and begins with raw file bytes.

### Task 13 — SHA-256 of the recovered report

The Data container is `D:\System Volume Information\Dedup\ChunkStore\{6F89FF76-AE45-4802-BD0E-4075177C075F}.ddp\Data\00000001.00000001.ccc` (102,140,416 bytes). Each stored chunk at `offset` has a 0x58-byte header; its payload is `data[offset + 0x58 : offset + 0x58 + length]`.

```python
import hashlib

data = open(".../Data/00000001.00000001.ccc", "rb").read()
out = b""
for loc, length in [(0x6CE20, 0xEEA7), (0x7BD20, 0x733A)]:
    hdr = data[loc:loc + 0x58]
    assert hdr[:4] == b"Ckhr"
    out  += data[loc + 0x58 : loc + 0x58 + length]

assert len(out) == 90593
open("Internal Consolidated Financial Statements 2024.docx", "wb").write(out)
print(hashlib.sha256(out).hexdigest())
# e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513
```

The result is a valid Microsoft OOXML archive (`zipfile.testzip()` returns `None`, 30 parts including `word/document.xml`, 1,326,733 bytes uncompressed). The recovered DOCX SHA-256 is:

```text
e51e773e5404f29cc2816cff3fbdcc8b2c28f9e8040a6e7fe926b21336b66513
```

For comparison, the allocated **Audited** DOCX (record 44, stream header at 0x5000, one 78,323-byte chunk at Data offset 0x5000) reconstructs to SHA-256 `b2db23c3b4c09467ed465cc6ffe7ba841412d03a3ad2444310f9e730c0eb6702`, and the Audited PDF (record 45, stream header at 0x50B0, five chunks at 0x18250/0x325A0/0x42540/0x4C1B0/0x6B158) reconstructs to a valid 17-page PDF with SHA-256 `bd240fcd14494277b990e69692639c9543c4345527bd658a302c9d7f652c7341`. Both verify the same parse-and-concatenate procedure; the deleted internal DOCX hash above is the answer to Task 13.

## 4. What the hidden statements reveal (Tasks 14–15)

The recovered DOCX opens normally in Word or `python-docx`. Its subject is **AURORA LAND DEVELOPMENT LIMITED AND ITS SUBSIDIARIES**, financial year ended 31 December 2024, audited by Helios Assurance LLP.

### Task 14 — Drafter: `Elaine Chua`

`docProps/core.xml` inside the recovered internal DOCX is self-describing:

```xml
<dc:creator>Elaine Chua - Senior Accountant</dc:creator>
<cp:lastModifiedBy>Elaine Chua - Senior Accountant</cp:lastModifiedBy>
<cp:revision>1</cp:revision>
<dcterms:created>2025-09-16T15:59:00Z</dcterms:created>
<dcterms:modified>2025-09-16T16:02:00Z</dcterms:modified>
```

The person who drafted the report is **`Elaine Chua`** (the metadata adds her job title “Senior Accountant”). The same creator metadata appears on the audited copy.

### Task 15 — Profit overstatement: `4319751`

Both reports contain a Consolidated Profit and Loss Account table. Comparing the 2024 column of the recovered internal DOCX against the audited DOCX recovered from record 44:

| Line (2024) | Internal (actual) | Audited |
|---|---:|---:|
| Revenue | 6,083,427 | 10,082,467 |
| Operating profit | −1,269,933 | 1,897,307 |
| Profit before taxation | −1,432,882 | 3,312,702 |
| **Profit for the year** | **−1,647,555** | **2,672,196** |
| Investment income | 24,589 | 24,589 |
| Interest income | 113,982 | 113,982 |
| Exceptional items | 1,135,282 | 1,135,282 |

The audited statements turn a real loss of **1,647,555** into a reported profit of **2,672,196**. The overstatement is:

```text
2,672,196 − (−1,647,555) = 4,319,751
```

Answer: **`4319751`** (same reported units as the statement figures).

## Timeline

| Time (UTC) | Event |
|---|---|
| 2025-09-16 07:55–07:56 | Data volume GUID `{ebbe37a3-…}` mounted as E: then D: |
| 2025-09-18 09:56:34–09:56:41 | Server Manager/CBS installs `FS-Data-Deduplication` (`Dedup-Core`); SCM 7045 at 09:56:40.972 |
| 2025-09-18 10:01:59 | Dedup service starts and Operational log begins |
| 2025-09-18 10:11:04–07 | First optimization job completes: 166 files, 108,518,136 bytes processed, 6,805,707 bytes saved |
| 2025-09-18 14:42:22–30 | Unoptimization job runs after D: is disabled |
| 2025-09-18 14:43:22–50 | D: re-enabled, new cfg written, optimization job restarts |
| 2025-09-19 20:03:24 | `ThroughputOptimization` schedule modified via WMI (WinRM Operational / TaskCache) |
| 2025-09-19 20:45:00 | Weekly scrubbing starts (Saturday 03:45 local, UTC+7) |
| 2025-09-20 03:31:38 | Diagnostic 8243: D: “not enabled for deduplication” |
| 2025-09-20 03:34:24 | `Dedup.00.cfg` / `Dedup.01.cfg` modified |
| **2025-09-20 03:34:35.974** | **`dedupConfig.01.xml` written: most recent re-enable** |
| 2025-09-20 03:34:49–55 | Optimization job runs on 168 files; dedupStatistics updated |
| 2025-09-20 05:45:05 | Last recorded hourly optimization; counters still 168 files |
| 2025-09-20 ~06:33 | Evidence captured into `evidence.ad1` |
| 2025-09-25 06:50:00 local | Next weekly Throughput Optimization trigger (Thursday) |

## Lessons learned

- **Deduplicated data is not gone when it is optimized.** The MFT record survives with its original size and a reparse tag; the actual bytes sit in shared `.ccc` containers under `System Volume Information\Dedup\ChunkStore\{GUID}.ddp`.
- **Deleted deduplicated files are still recoverable from `$MFT` + ChunkStore.** Chunk references are not scrubbed on file deletion, and the chunk entries in the Stream container remain readable. Only the directory entry and MFT in-use flag change.
- **The reparse point is a map, not the data.** The 32-byte Stream Header Identifier at 0x60 matched the `Ckhr` header at Stream offset 0x5260, and the chunk hashes linked each logical range to a physical Data container location.
- **Context matters for timestamps.** Event logs are UTC; Task Scheduler triggers use the server's local wall clock (here UTC+7). Task 6 expects the Task Scheduler value `2025-09-25 06:50:00`.
- **Metadata can betray the insider.** The deleted internal DOCX still carried `dc:creator = Elaine Chua - Senior Accountant`, and its true loss of 1,647,555 contrasted with the audited profit of 2,672,196 — a 4,319,751 swing.
