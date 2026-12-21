---
title: "HackTheBox — RomCom (Sherlock)"
machine: "RomCom"
image: /machines/romcom.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Easy"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "windows", "winrar", "cve-2025-8088", "romcom", "mft", "usn-journal", "path-traversal", "persistence", "mitre-attack"]
summary: "A Very Easy Windows DFIR Sherlock on a KAPE MFT + USN Journal triage: RomCom's CVE-2025-8088 WinRAR path traversal writes a decoy PDF plus a backdoor in AppData and a masquerading Startup shortcut (Display Settings.lnk) from a malicious RAR dragged in through VMware."
---

## Overview

**RomCom** is a Very Easy Windows DFIR/incident-response Sherlock. Susan, a researcher at Forela International Hospital's Research Lab, triggered a Microsoft Defender alert after extracting a document from a received archive and seeing "tons of errors" while the document still opened fine. The provided `RomCom.zip` (password `hacktheblue`) is not a full disk image — it is a 507 MiB VHDX containing a KAPE triage of just three NTFS metadata artifacts: `$MFT`, `$UsnJrnl:$J` and `$UsnJrnl:$Max`, plus the KAPE `CopyLog.csv`.

The case is the **RomCom threat group's 2025 abuse of CVE-2025-8088**, a path traversal in WinRAR for Windows (fixed in WinRAR 7.13). A crafted RAR can write files outside the chosen extraction directory; publicly documented exploitation used NTFS alternate data streams and traversal sequences to drop a shortcut into the victim's Startup folder. On Susan's machine the archive `Pathology-Department-Research-Records.rar` was dragged in through VMware, opened with WinRAR at `08:14:04` UTC, and at `08:14:18` UTC produced three files: a benign-looking decoy PDF, the backdoor `ApbxHelper.exe` under `AppData\Local`, and `Display Settings.lnk` in the user's Startup folder. The decoy was opened at `08:15:05` UTC.

Everything below comes from the Master File Table (`$MFT`) and the USN change journal (`$J`) recovered from the triage VHDX. All timestamps are raw **UTC** as stored on disk / accepted by the challenge.

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | CVE assigned to the WinRAR vulnerability exploited by RomCom in 2025 | `CVE-2025-8088` |
| 2 | Nature of the vulnerability | `Path Traversal` |
| 3 | Archive under Susan's Documents folder | `Pathology-Department-Research-Records.rar` |
| 4 | When the archive was created on disk | `2025-09-02 08:13:50` |
| 5 | When the archive was opened | `2025-09-02 08:14:04` |
| 6 | Decoy document extracted from the archive | `Genotyping_Results_B57_Positive.pdf` |
| 7 | Backdoor executable dropped by the archive | `C:\Users\susan\AppData\Local\ApbxHelper.exe` |
| 8 | File dropped to persist and execute the backdoor | `C:\Users\susan\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Display Settings.lnk` |
| 9 | MITRE ATT&CK technique ID for the Startup shortcut | `T1547.009` |
| 10 | When the decoy document was opened by the user | `2025-09-02 08:15:05` |

## Artifact and extraction

The download is `RomCom.zip` (17 MB compressed). It expands to a single VHDX of 306,184,192 bytes / 507 MiB virtual size:

```text
2025-09-02T083211_pathology_department_incidentalert.vhdx
  Microsoft Disk Image eXtended, by .NET DiscUtils
```

Extract and convert the VHDX to a raw disk with `qemu-img` (7-Zip reads the password-protected ZIP):

```bash
mkdir romcom && cd romcom
7z x -p'hacktheblue' ~/Downloads/RomCom.zip
qemu-img convert -O raw *.vhdx disk.raw
mmls disk.raw
```

```text
DOS Partition Table
Units are in 512-byte sectors
000:  Meta      0000000000  0000000000  0000000001  Primary Table (#0)
001:  -------   0000000000  0000000062  0000000063  Unallocated
002:  000:000   0000000063  0001038239  0001038177  NTFS / exFAT (0x07)
003:  -------   0001038240  0001038335  0000000096  Unallocated
```

The NTFS partition starts at sector 63. The image's NTFS boot sector had its `EB 52 90` jump and `55 AA` signature zeroed (a sanitisation artifact of the rebuilt VHDX), so The Sleuth Kit at first refused the volume. Carving the partition and restoring only those bytes on an analysis copy makes it parse normally:

```bash
dd if=disk.raw of=part.raw bs=512 skip=63 count=1038177
cp part.raw ntfs.raw
printf '\xeb\x52\x90' | dd of=ntfs.raw bs=1 seek=0   conv=notrunc
printf '\x55\xaa'    | dd of=ntfs.raw bs=1 seek=510 conv=notrunc
fsstat ntfs.raw | head -12
fls -rp ntfs.raw
```

```text
File System Type: NTFS
Volume Serial Number: 428DFFC1DE087C9B
OEM Name: NTFS
Volume Name: KAPE (2025-09-02T08:32:11)
MFT Entry Size: 1024 bytes
```

The volume root is minimal — `C`, `System Volume Information`, and one KAPE copy log. `C` itself only holds `$Extend` and a 143,130,624-byte `$MFT`. That is the whole point: the triage preserved raw metadata, not user files.

### What the triage actually collected

`CopyLog.csv` (MFT entry 34) is the KAPE copy ledger. It has just three rows, all copied on `2025-09-02 08:32:16–22`:

| Source on Susan's host | Copied destination | Logical size |
|---|---|---|
| `C:\$Extend\$UsnJrnl:$J` | `C:\Windows\Temp\triage\C\$Extend\$J` | 60,146,904 |
| `C:\$Extend\$UsnJrnl:$Max` | `C:\Windows\Temp\triage\C\$Extend\$Max` | 32 |
| `C:\$MFT` | `C:\Windows\Temp\triage\C\$MFT` | 143,130,624 |

Extract both metadata files from the triaged volume. The `$MFT` at `C:\$MFT` is MFT record 33 (`$MFT`); the journal `$J` is record 31:

```bash
icat ntfs.raw 33 > MFT.bin        # C:\$MFT  -> 143,130,624 bytes, 139,776 records
icat ntfs.raw 31 > UsnJrnl.J      # C:\$Extend\$J -> 34,981,080 bytes in this bundle
```

`$MFT` is parsed with the Python `mft` crate (`pip install mft`), which exposes every `$STANDARD_INFORMATION` (SI) and `$FILE_NAME` (FN) timestamp, parent record, sizes, namespace and alternate streams:

```python
from mft import PyMftParser
p = PyMftParser("MFT.bin")
e = p.get_entry(117119)
print(e.full_path, e.file_size)
for a in e.attributes():
    c = a.attribute_content
    if a.type_name == "StandardInformation":
        print("SI  created", c.created, "modified", c.modified,
              "mft_modified", c.mft_modified, "accessed", c.accessed)
    elif a.type_name == "FileName":
        print("FN", c.namespace, c.name, c.parent_entry_id,
              "created", c.created)
```

For the USN journal, walk the `USN_RECORD_V2` structures (8-byte aligned: `RecordLength`, major/minor version, 64-bit file reference, parent reference, USN, FILETIME, reason flags, attributes, name length/offset, UTF-16LE name):

```python
import struct, datetime
data = open("UsnJrnl.J", "rb").read()
i = 0
while i < len(data) - 60:
    rec_len, major, minor = struct.unpack_from("<IHH", data, i)
    if major == 2 and 60 <= rec_len <= 1024 and data[i+4:i+6] == b"\x02\x00":
        fr, par, usn, ts, reason, src, sec, attrs, fnlen, fnoff = \
            struct.unpack_from("<QQqqIIIIHH", data, i + 8)
        if fnoff + fnlen == rec_len and fnlen:
            name = data[i+fnoff:i+fnoff+fnlen].decode("utf-16-le", "replace")
            when = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) \
                   + datetime.timedelta(microseconds=ts // 10)
            print(when, usn, fr & 0xffffffffffff, hex(reason), name)
            i += rec_len
            continue
    i += 8
```

That yields 60,397 usable records covering `2025-09-01 08:47:31` to `2025-09-02 08:32:14` UTC, including the WinRAR execution and the backdoor file creation at the incident time. The `$MFT` remains the authoritative source for every file's four SI timestamps and its filename timestamps.

## 1. CVE and vulnerability class (Tasks 1–2)

The scenario says WinRAR was being exploited in the wild for initial access in 2025 and that Susan received errors while extracting but the document opened fine. That is the public description of **CVE-2025-8088**, the WinRAR path-traversal vulnerability exploited by RomCom (and other groups) as a zero-day in 2025. It affects WinRAR for Windows before version 7.13.

The weakness is a **Path Traversal**: a crafted archive contains entries whose paths escape the extraction directory (including NTFS alternate-data-stream and `..` components). When the victim extracts the RAR, WinRAR writes attacker-chosen files to locations such as the user's Startup folder instead of keeping everything inside the destination directory. That is exactly what the MFT shows: one archive open at `08:14:04`, followed 14 seconds later by writes to three different directories outside any single extraction folder.

- **Task 1:** `CVE-2025-8088`
- **Task 2:** `Path Traversal`

## 2. The archive: delivery and creation time (Tasks 3–4)

Two `$MFT` records hold `Pathology-Department-Research-Records.rar` (the same 8,746,363-byte file):

| MFT# | Full path | SI created | SI modified | SI MFT modified | SI accessed | FN created |
|---|---|---|---|---|---|---|
| 117118 | `Users\susan\AppData\Local\Temp\vmware-susan\VMwareDnD\9775f068\Pathology-Department-Research-Records.rar` | `08:13:41.753` | `14:54:54.000` | `14:54:54.000` | `08:13:50.534` | `08:13:50.440` |
| 117119 | `Users\susan\Documents\Pathology-Department-Research-Records.rar` | `08:13:50.519` | `14:54:54.000` | `08:14:04.980` | `08:14:18.873` | `08:13:50.519` |

MFT 117117 is the directory `Users\susan\AppData\Local\Temp\vmware-susan\VMwareDnD\9775f068`, created `08:13:50.425`. Its name and the two records above show the archive arrived through **VMware drag-and-drop** from the host into Susan's guest: it first lands in the per-session `VMwareDnD\<id>` staging directory (file created around `08:13:41–50`) and is then written into `Users\susan\Documents\` at `08:13:50.519`.

For the copy in Documents (MFT entry **117119**, sequence 2, allocated, 8,746,363 bytes, parent record 104964 = Documents):

```text
SI  created      2025-09-02 08:13:50.519082 UTC
SI  modified     2025-09-02 14:54:54.000000 UTC   <-- anomalous, future-dated
SI  mft_modified 2025-09-02 08:14:04.980743 UTC
SI  accessed     2025-09-02 08:14:18.873029 UTC
FN  created      2025-09-02 08:13:50.519082 UTC   ($FILE_NAME agrees)
```

- **Task 3 — archive filename:** `Pathology-Department-Research-Records.rar` (it lives in `C:\Users\susan\Documents\`, with 8.3 alias `PATHOL~1.RAR`).
- **Task 4 — created on disk:** `2025-09-02 08:13:50` (SI/FN created `08:13:50.519082`, truncated to seconds).

The `modified` value `14:54:54.000` is suspicious: it is hours in the future relative to the acquisition at `08:32` UTC and does not match the `$FILE_NAME` timestamps. It is a timestomping artefact and must not be used for the creation answer. Use the SI/FN `Created` timestamp that agrees across both attributes.

## 3. Opening the archive (Task 5)

Four independent artefacts put the archive open at **`08:14:04` UTC**:

1. **MFT 117119's SI MFT-modified timestamp** changes from the creation value to `2025-09-02 08:14:04.980743 UTC` — the archive's own MFT record was last altered at that moment.
2. **Recent shortcut for the archive:** `Users\susan\AppData\Roaming\Microsoft\Windows\Recent\Pathology-Department-Research-Records.lnk` (MFT 117123, 784 bytes) was created `08:14:04.996`.
3. **Jump list for the archive handler:** `Recent\AutomaticDestinations\46f433176bc0b3d2.automaticDestinations-ms` (MFT 117122, 3,584 bytes) was created `08:14:04.980`, updated `08:14:04.980`, and accessed `08:14:50.813`.
4. **USN journal:** `WinRAR.exe` (file reference 109565) logs `CLOSE` at `08:14:04.964`, and `Users\susan\AppData\Roaming\WinRAR\version.dat` (MFT 117125, 12 bytes) is created at `08:14:05.027`. The first-run WinRAR profile directory `Roaming\WinRAR` was created at `08:14:05.011`.

```text
USN  08:14:04.964  CLOSE                          WinRAR.exe
MFT  08:14:04.980  AutomaticDestinations\46f4...  created
MFT  08:14:04.980  Documents\...Records.rar       SI MFT modified
MFT  08:14:04.996  Recent\...Records.lnk          created
USN  08:14:05.011  FILE_CREATE|CLOSE              WinRAR  (profile dir)
USN  08:14:05.027  FILE_CREATE                    version.dat
```

A later WinRAR prefetch record confirms execution: `Windows\Prefetch\WINRAR.EXE-BA8CDB31.pf` (MFT 117402, 20,947 bytes) was created `2025-09-02 08:14:15.048` UTC.

**Trap:** `08:14:18` (SI accessed `.873`) is *not* the open time. That timestamp was updated while WinRAR was extracting the archive. The platform confirms `2025-09-02 08:14:04` is the expected answer for Task 5.

- **Task 5:** `2025-09-02 08:14:04`

## 4. What the archive dropped (Tasks 6–8)

WinRAR was launched from the archive at `08:14:04`; the extraction writes cluster at **`08:14:18.793–.873` UTC** and lands in three different locations. The MFT records are consecutive entries created within 80 ms of each other, which is the signature of a single archive operation:

| MFT# | Path | Size | SI created | SI modified | SI accessed |
|---|---|---|---|---|---|
| 117403 | `Users\susan\Documents\Genotyping_Results_B57_Positive.pdf` | 91,441 | `08:14:18.793` | `08:14:18.793` | `08:15:05.406` |
| 117405 | `Users\susan\AppData\Local\ApbxHelper.exe` | 1,728,496 | `08:14:18.856` | `08:14:18.873` | `08:14:18.873` |
| 117404 | `Users\susan\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Display Settings.lnk` | 2,018 | `08:14:18.856` | `08:14:18.856` | `08:32:10.723` |

The USN journal independently corroborates the executable creation:

```text
08:14:18.856  usn=57025336 fr=117405 FILE_CREATE                                ApbxHelper.exe
08:14:18.873  usn=57025424 fr=117405 DATA_EXTEND|FILE_CREATE                   ApbxHelper.exe
08:14:18.873  usn=57025512 fr=117405 DATA_EXTEND|FILE_CREATE|CLOSE            ApbxHelper.exe
08:14:28.784  usn=57028136 fr=117405 OBJECT_ID_CHANGE                          ApbxHelper.exe
08:14:28.784  usn=57028224 fr=117405 OBJECT_ID_CHANGE|CLOSE                    ApbxHelper.exe
```

The three payloads have distinct roles:

- **Decoy document (Task 6):** `Genotyping_Results_B57_Positive.pdf`, written to `C:\Users\susan\Documents\`. Its name looks like routine lab results for a researcher, so the user opens it and notices nothing while the backdoor and persistence are installed. In the story, this is the document Susan said opened "just fine" despite the extraction errors. **Answer:** `Genotyping_Results_B57_Positive.pdf`.
- **Backdoor executable (Task 7):** `ApbxHelper.exe`, written to `C:\Users\susan\AppData\Local\`. It is a 1.73 MB PE (archive dropped as non-resident `$DATA`; the triaged image kept metadata only). The name masquerades as a helper component and the location blends into per-user application data. MFT shows a later record touch at `08:14:28.784`, matching the USN `OBJECT_ID_CHANGE` event. **Answer:** `C:\Users\susan\AppData\Local\ApbxHelper.exe`.
- **Persistence/execution launcher (Task 8):** `Display Settings.lnk`, written to `C:\Users\susan\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\`. A `.lnk` named after a harmless Windows setting in Startup runs every time Susan logs on, launching the backdoor. Its SI accessed timestamp `08:32:10.723` corresponds to the triage collection window, not user execution. **Answer:** `C:\Users\susan\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Display Settings.lnk`.

CVE-2025-8088 is what makes this possible: the RAR is opened from Documents, yet its entries write a PDF to Documents, an EXE into `AppData\Local`, and a `.lnk` into the deeply nested Startup directory. The archive also uses an alternate-data-stream path to place the shortcut, which is consistent with the publicly reported exploitation of this CVE and explains why Explorer/WinRAR surfaced "tons of errors" during extraction while the decoy still appeared.

### Extraction → execution timeline (UTC)

```text
08:13:41.753  VMwareDnD staging file SI created (arrival from host)
08:13:50.425  VMwareDnD\9775f068 directory created
08:13:50.519  Pathology-Department-Research-Records.rar created in Documents   [Task 4]
08:14:04.964  WinRAR.exe CLOSE (USN)
08:14:04.980  Archive MFT record modified; jump list 46f433... created
08:14:04.996  Recent\Pathology-Department-Research-Records.lnk created         [Task 5]
08:14:05.011  Roaming\WinRAR profile directory created
08:14:15.048  WINRAR.EXE-BA8CDB31.pf prefetch file created
08:14:18.793  DECOY  Documents\Genotyping_Results_B57_Positive.pdf created     [Task 6]
08:14:18.856  BACKDOOR AppData\Local\ApbxHelper.exe created                   [Task 7]
08:14:18.856  PERSIST  Startup\Display Settings.lnk created                    [Task 8]
08:14:18.873  ApbxHelper.exe data extend complete; archive SI accessed updated
08:14:28.784  ApbxHelper.exe OBJECT_ID_CHANGE (USN)
08:15:05.341  Jump list ccba5a59... updated for the PDF viewer
08:15:05.406  Genotyping_Results_B57_Positive.pdf SI accessed                 [Task 10]
08:15:05.612  Recent\Genotyping_Results_B57_Positive.lnk created
08:32:10.723  Startup\Display Settings.lnk SI accessed (during triage)
08:32:11–22  KAPE writes CopyLog.csv, copies $J, $Max, $MFT
```

## 5. MITRE ATT&CK technique (Task 9)

The previous question asks about the dropped file that provides **persistence and execution** of the backdoor: `Display Settings.lnk` in the Startup folder. The technique associated with a malicious shortcut (`.lnk`) is:

**T1547.009 — Boot or Logon Autostart Execution: Shortcut Modification**

Shortcut Modification covers adversaries creating or modifying `.lnk` files that launch programs when a user logs on (for example, a shortcut placed in the Startup folder). The shortcut masquerades as "Display Settings" and points at the dropped backdoor.

**Answer-format traps:** `T1547.001` (Registry Run Keys / Startup Folder) and `T1204.002` (User Execution: Malicious File) are plausible neighbouring techniques but are not what this Sherlock expects; the platform accepts **`T1547.009`**.

- **Task 9:** `T1547.009`

## 6. Decoy opened by the user (Task 10)

The PDF's own MFT record shows when Susan opened it:

```text
MFT 117403  Users\susan\Documents\Genotyping_Results_B57_Positive.pdf
  SI created      2025-09-02 08:14:18.793385 UTC
  SI modified     2025-09-02 08:14:18.793385 UTC
  SI mft_modified 2025-09-02 08:15:05.356000 UTC
  SI accessed     2025-09-02 08:15:05.406000 UTC
```

Three more artifacts line up to the same second:

- `Recent\Genotyping_Results_B57_Positive.lnk` (MFT 117410, 754 bytes) created `08:15:05.612`, modified/accessed `.613`.
- `Recent\AutomaticDestinations\ccba5a5986c77e43.automaticDestinations-ms` (MFT 117114, 3,584 bytes) created `08:15:05.341`, modified `08:15:05.356`, accessed `08:15:05.617` — the PDF handler's jump list was written when the document opened.
- The PDF's SI MFT-modified time `.356` matches the jump-list modification `.356`.

The user double-clicked the decoy at **`2025-09-02 08:15:05` UTC** (about 46 seconds after extraction). The MFT record was updated at `.406` and the Recent/jump-list bookkeeping completed by `.612`.

- **Task 10:** `2025-09-02 08:15:05`

## Defensive takeaways

- **Patch WinRAR for Windows to 7.13 or later** and inventory archive utilities on research/clinical workstations. CVE-2025-8088 was actively exploited as a zero-day by RomCom before disclosure.
- **Inspect RAR contents before extraction.** Path traversal and NTFS alternate-data-stream entries are the mechanism; extraction errors followed by an apparently normal document are a red flag, not a harmless glitch.
- **Watch Startup for new `.lnk` files** and alert on shortcuts named after system settings that point to `AppData\Local\*.exe`. `T1547.009` activity is high-signal on endpoints where users do not normally install software.
- **Treat VMware drag-and-drop as an ingress path.** The archive arrived from the host into `AppData\Local\Temp\vmware-susan\VMwareDnD\...` at `08:13:41`. Restrict or audit VMware Tools drag-and-drop/DnD on sensitive desktops.
- **Preserve and parse `$MFT` and `$UsnJrnl:$J` early.** Even this minimal KAPE triage — three files, no payload bytes — answered every question. Note also that `$FILE_NAME` and `$STANDARD_INFORMATION` disagreed on the archive's modified time (`14:54:54` future-dated), an easy timestomping indicator; prefer the corroborated `Created` value.
- **Correlate USN reason flags with MFT records.** `FILE_CREATE` and `DATA_EXTEND` at `08:14:18` for record 117405 independently confirm `ApbxHelper.exe` was written immediately after WinRAR was opened, while the decoy's accessed time and jump lists pin the user's click to `08:15:05`.

## References

- NVD — CVE-2025-8088: <https://nvd.nist.gov/vuln/detail/CVE-2025-8088>
- MITRE ATT&CK — T1547.009 Shortcut Modification: <https://attack.mitre.org/techniques/T1547/009/>
- Ars Technica — High-severity WinRAR 0-day exploited for weeks by 2 groups: <https://arstechnica.com/security/2025/08/high-severity-winrar-0-day-exploited-for-weeks-by-2-groups/>
- HackTheBox — RomCom Sherlock: <https://app.hackthebox.com/sherlocks/RomCom>
