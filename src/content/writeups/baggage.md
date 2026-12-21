---
title: "HackTheBox — Baggage (Sherlock)"
machine: "Baggage"
image: /machines/baggage.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Easy"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "windows", "shellbags", "bagmru", "registry", "usrclass", "ntuser", "everything", "exfiltration", "staging"]
summary: "A Very Easy Windows Shellbag Sherlock: Steve's profile shows 1.zip and Everything 1.4.1.1028, access to OnePassword MasterPass and OT Station VPN folders, a DFS share \\\\Prod-ns-2\\prodshare with Construction 2027 plans, and staging in C:\\Users\\steve\\Pictures\\a before a.zip is created."
---

## Overview

**Baggage** is a Very Easy Windows DFIR Sherlock focused entirely on **Shellbags** (`BagMRU`) from Windows 11 user hives. KAPE collected `NTUSER.DAT` and `UsrClass.dat` for two profiles, `admin` and `steve`, plus the machine `DEFAULT` hive and KAPE logs. The attacker's hands-on-keyboard trail lives in the **`steve`** profile: it records a downloaded archive and the Everything search utility, browsing of the victim's password/VPN folders, access to the network share `\\Prod-ns-2\prodshare`, and a staging folder under `Pictures` that was compressed into `a.zip`.

Windows 11 Explorer treats ZIP files as folders, so Shellbags also preserve navigation **inside** archives. That is why the nested archive `Everything-1.4.1.1028.x64.zip` and `Dam Construction Engineer Plans.zip` are visible even though no file contents were collected.

A crucial interpretation point: the challenge's "accessed" timestamps are the **Last Interacted / Shellbag key LastWriteTime** values, not the `$MFT` Accessed timestamps embedded in `0xBEEF0004` shell-item extension blocks and not the registry key's MAC timestamps. Raw registry key timestamps here are UTC; KAPE's console log is local UTC−7 (`00:53` local vs `07:53` UTC in the copy log).

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | Archive downloaded by the compromised account | `1.zip` |
| 2 | Utility brought in to search for sensitive data | `Everything 1.4.1.1028` |
| 3 | When the VPN folder was accessed by the attacker | `2025-09-03 07:31:05` |
| 4 | Directory containing the victim's passwords | `OnePassword MasterPass` |
| 5 | UNC path of the network share | `\\Prod-ns-2\prodshare` |
| 6 | Planned year of the dam construction | `2027` |
| 7 | Archive file present on the network share | `Dam Construction Engineer Plans.zip` |
| 8 | When the network-share archive was accessed | `2025-09-03 07:34:04` |
| 9 | Full path of the staging folder | `C:\Users\steve\Pictures\a` |
| 10 | When the exfiltration archive was accessed | `2025-09-03 07:34:30` |

## Artifact, hashes, and extraction

`Baggage.zip` is password-protected with `hacktheblue`. It expands to registry hives and KAPE logs:

```bash
mkdir baggage && cd baggage
7z x -p'hacktheblue' ~/Downloads/Baggage.zip
find Baggage -type f -printf '%p\t%s bytes\n' | sort
```

Key artifacts:

```text
Baggage/2025-09-03T07_52_57_9138085_ConsoleLog.txt
Baggage/2025-09-03T07_52_57_9138085_CopyLog.csv
Baggage/C/Users/steve/NTUSER.DAT
Baggage/C/Users/steve/AppData/Local/Microsoft/Windows/UsrClass.dat
Baggage/C/Users/admin/NTUSER.DAT
Baggage/C/Users/admin/AppData/Local/Microsoft/Windows/UsrClass.dat
Baggage/C/Users/Default/NTUSER.DAT
Baggage/C/Windows/System32/config/DEFAULT
```

Hashes from the live artifact:

```text
ea17d421320af944e4ecfacba552bc8294afeacd749c54d09e427a660f53579c  Baggage.zip
85932415583099b4c3bb8a2bd2af5fd3067e0e329d1edad2804e0725b97be852  C/Users/steve/NTUSER.DAT
7c917fccd086aa793e50dc8bf5e58056e6a25ca1a8f218193597bbb28943a57e  C/Users/steve/AppData/Local/Microsoft/Windows/UsrClass.dat
56e749db52df7fcc9270b5f00667158a333b5a348483a98cd3f5cb8bd977a620  C/Users/admin/NTUSER.DAT
750ef4aac79d6abab6350408f10f392d2af181542f48e1ec1149a7d994b74b3e  C/Users/admin/AppData/Local/Microsoft/Windows/UsrClass.dat
cf0d1f97e2190a1cbb916862243e3b18c87ed25591057600a8b44b6fe9ed88a4  C/Windows/System32/config/DEFAULT
4238d7930265630f77fb196fd1cb3bc00380b2678bef0a213e7d04da6679cf55  2025-09-03T07_52_57_9138085_CopyLog.csv
1934fb88bdede2e9a5c77f162080417dacb9b1f8fb653bd2ac0b62915d35c6ff  2025-09-03T07_52_57_9138085_ConsoleLog.txt
```

KAPE's `ConsoleLog.txt` shows acquisition as user `admin` on host `PROD-WORKSTATIO` (Windows 10.0.22621):

```text
Command line: --tsource C: --tdest C:\Windows\Temp\artifacts --tflush --target RegistryHivesUser --gui
System info: Machine name: PROD-WORKSTATIO, 64-bit: true, User: admin OS: "Windows10" (10.0.22621)
```

The copy log records all four user hives as being collected around `2025-09-03 07:53 UTC` (KAPE local clock `00:53`, UTC−7). Shellbag activity ends well before acquisition, around `07:37:42 UTC`.

## Parsing Shellbags reproducibly

Install `regipy[full]` (which builds the `libfwsi` / `libfwps` Python extensions) and `python-registry`:

```bash
python3 -m venv venv
./venv/bin/pip install 'regipy[full]' python-registry
```

The relevant locations are:

```text
UsrClass.dat (file/archive Explorer activity):
  Local Settings\Software\Microsoft\Windows\Shell\BagMRU
  Local Settings\Software\Microsoft\Windows\Shell\Bags

NTUSER.DAT (Desktop / Network locations):
  Software\Microsoft\Windows\Shell\BagMRU
  Software\Microsoft\Windows\Shell\Bags
```

Run regipy's shellbag plugins on each user hive:

```python
from regipy.registry import RegistryHive
from regipy.plugins.usrclass.shellbags_usrclass import ShellBagUsrclassPlugin
from regipy.plugins.ntuser.shellbags_ntuser import ShellBagNtuserPlugin

jobs = [
    ("Baggage/C/Users/steve/NTUSER.DAT", ShellBagNtuserPlugin),
    ("Baggage/C/Users/steve/AppData/Local/Microsoft/Windows/UsrClass.dat", ShellBagUsrclassPlugin),
    ("Baggage/C/Users/admin/NTUSER.DAT", ShellBagNtuserPlugin),
    ("Baggage/C/Users/admin/AppData/Local/Microsoft/Windows/UsrClass.dat", ShellBagUsrclassPlugin),
]
for path, plugin in jobs:
    p = plugin(RegistryHive(path))
    p.run()
    for row in p.entries:
        print(row["path"], row["last_write"], row.get("access_time"))
```

`regipy` parses the shell items and decodes long names such as `OT Station 3 internal VPN`, `OnePassword MasterPass`, and `Everything-1.4.1.1028.x64.zip`. For the derived "Last Interacted" values, also walk the raw `BagMRU` tree and inspect each key's `LastWriteTime`, its numeric values, its `MRUListEx`, and its childless subkeys. A compact raw walker with `python-registry` is:

```python
from Registry import Registry
import struct

def mru(key):
    try:
        raw = key.value("MRUListEx").value()
        out = []
        for i in range(0, len(raw), 4):
            v = struct.unpack("<I", raw[i:i+4])[0]
            if v == 0xFFFFFFFF: break
            out.append(v)
        return out
    except Exception:
        return None

def walk(key, depth=0):
    vals = [v.name() for v in key.values() if v.name().isdigit()]
    print("  "*depth + f"{key.name()}  LastWrite={key.timestamp().isoformat()}  values={vals}  MRUListEx={mru(key)}")
    for sub in key.subkeys():
        walk(sub, depth+1)

for hive, root in [
    ("Baggage/C/Users/steve/AppData/Local/Microsoft/Windows/UsrClass.dat", r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU"),
    ("Baggage/C/Users/steve/NTUSER.DAT", r"Software\Microsoft\Windows\Shell\BagMRU"),
]:
    print("\n==", hive)
    walk(Registry.Registry(hive).open(root))
```

Shellbag interpretation rules used below:

- Each numeric value under a `BagMRU` key is a shell item (folder, file, archive entry, network location, etc.); the subkey with the same number continues the tree one level deeper.
- `MRUListEx` lists the most-recently-used values first. **MRU position 0 is the most recently/last interacted-with sub-target.**
- The `LastWriteTime` of the **parent key** is the interaction timestamp for its MRU-0 child.
- For childless keys, the key's `LastWriteTime` is the first-interacted timestamp for that leaf.
- The per-item Created/Accessed/Modified fields are `$MFT` metadata snapshots and are **not** the shellbag interaction time. This is why the VPN's `access_time` (`07:11:50`) and the archive's `access_time` (`07:00:04`) are red herrings for this challenge.

All timestamps printed below are raw UTC registry times, which is what the challenge accepts.

## 1. The downloaded archive and Everything utility (Tasks 1–2)

In `steve`'s `UsrClass.dat`, under `Local Settings\Software\Microsoft\Windows\Shell\BagMRU\1` (the `Downloads` folder), value `0` is **`1.zip`**:

```text
path:       My Computer\Downloads\1.zip
shell_type: Directory (ZIP opened as a folder by Windows 11 Explorer)
reg_path:   \Local Settings\Software\Microsoft\Windows\Shell\BagMRU\1
last_write: 2025-09-03T07:26:18.855241+00:00
MFT times:  created 07:25:48, accessed/modified 07:26:04
```

The next key level (`...\BagMRU\1\0\0`) records navigation inside the archive at `07:26:23.874`. Windows 11's archive-as-folder shell extension lets Shellbags record ZIP navigation even though normal Shellbags never record ordinary file contents. `1.zip` is the only downloaded archive in the compromised profile.

While navigating the archive, Explorer also exposes the nested utility archive:

```text
path:       Shared Documents Folder (Users Files)\AppData\Local\Temp\Temp1_1.zip\1\Everything-1.4.1.1028.x64.zip
last_write: 2025-09-03T07:28:17.799648+00:00
MFT times:  created 2025-09-03 07:15:24, accessed/modified 2025-09-03 07:26:24
```

The utility is Voidtools **Everything**, a Windows file-search tool that indexes NTFS metadata and lets an attacker instantly locate sensitive documents by name/content. The embedded archive name is `Everything-1.4.1.1028.x64.zip`; the challenge expects the product name and four-part version: **`Everything 1.4.1.1028`**.

- **Task 1 — downloaded archive:** `1.zip`
- **Task 2 — search utility:** `Everything 1.4.1.1028`

## 2. Sensitive folders in the victim's Documents (Tasks 3–4)

With Everything/search capability established, the attacker browsed the victim's folders. In `steve`'s `UsrClass.dat`, key `...\BagMRU\1\1` is the **Documents** library. It has three values and `MRUListEx = [2, 1, 0]`:

| Value | Folder | MRU position |
|---:|---|---:|
| `0` | `OnePassword MasterPass` | 2 (least recent) |
| `1` | `Engineers Tab` | 1 |
| `2` | `OT Station 3 internal VPN` | **0 (last interacted)** |

The `OnePassword MasterPass` directory is where the victim stored password-manager material — literally the folder containing their passwords. Its Shellbag row is under `My Computer\Documents\OnePassword MasterPass` (`...\BagMRU\1\1`, value `0`), with `LastWriteTime` of the parent `1\1` key at `07:31:05.130697`.

The VPN directory is **`OT Station 3 internal VPN`**, value `2`. Because it is at **MRU position 0**, its **Last Interacted timestamp** is the parent key's `LastWriteTime`:

```text
Key: HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU\1\1
LastWriteTime: 2025-09-03 07:31:05.130697 UTC
MRUListEx: 2 - 1 - 0
  value 2 = OT Station 3 internal VPN  -> MRU position 0
```

This is exactly what the challenge hint means by "Look for Last Interacted Timestamp for the VPN directory." Do not use the folder's embedded `$MFT` `access_time` (`07:11:50`) or the shell item creation/modified value (`07:10:58`): those are file system metadata snapshots, while `07:31:05` is when Explorer last interacted with the VPN folder. The attacker also opened `OnePassword MasterPass` (parent key also records its childless `0` subkey at `07:28:49`) and `Engineers Tab` (childless `1` subkey at `07:29:34`); the VPN folder was the final and most recent item in that browsing sequence.

In `admin`'s `UsrClass.dat`, the same three folder names appear under `C:\Users\steve\Documents` (`...\BagMRU\1\0\0\0\0`, `MRUListEx = [2, 1, 0]`) with parent key LastWrite `07:12:26`, corroborating that the same sensitive directories were navigated from the other profile too. The attacker's staging/tool activity, however, is in `steve`'s hive.

- **Task 3 — VPN folder accessed (Last Interacted):** `2025-09-03 07:31:05`
- **Task 4 — password directory:** `OnePassword MasterPass`

## 3. Network share and dam construction files (Tasks 5–8)

In `steve`'s `NTUSER.DAT`, the network/Desktop bag records the SMB target. The shell item is named `\\Prod-ns-2\prodshare` with location description `Microsoft Network`, under `Software\Microsoft\Windows\Shell\BagMRU`:

```text
Root BagMRU
  value 0: Computers and Devices
    value 0: Prod-ns-2
      value 0: \\Prod-ns-2\prodshare
        value 0: Construction 2027
          value 0: Dam Construction Engineer Plans.zip
```

The UNC path is **`\\Prod-ns-2\prodshare`**. The same share is present in `admin`'s `NTUSER.DAT`/`UsrClass.dat` around `07:23:52–07:23:57`, but `steve`'s hive shows the actual pillaging and browsing inside the share.

Under the share, the directory is **`Construction 2027`**. The year encoded in that folder makes the planned dam-construction year **`2027`**. Inside it is the archive:

```text
Dam Construction Engineer Plans.zip
```

Its raw `NTUSER.DAT` Shellbag tree is:

```text
BagMRU                    LastWrite 07:34:04.048318
└─ 0                      LastWrite 07:32:27.153680
   └─ 0                   LastWrite 07:32:27.153680
      └─ 0                LastWrite 07:32:41.634691   (Construction 2027)
         └─ 0             LastWrite 07:34:04.048318   (Dam Construction Engineer Plans.zip)
            └─ 0          LastWrite 07:34:04.048318   (archive child)
```

The archive entry itself (value `0` in key `...\BagMRU\0\0\0\0`) has Shellbag/Last Interacted timestamp **`2025-09-03 07:34:04`** (`.048318`). The key's LastWriteTime is used as the archive's access/interaction timestamp; the parent `Construction 2027` key's `07:32:41` and the cached `$MFT` access time `07:00:04` are not the expected answer. The archive also appears later inside the staged copy in `a.zip`, confirming the attacker took the plans file from the share into local staging.

- **Task 5 — network share UNC:** `\\Prod-ns-2\prodshare`
- **Task 6 — dam construction year:** `2027`
- **Task 7 — archive on share:** `Dam Construction Engineer Plans.zip`
- **Task 8 — network-share archive accessed:** `2025-09-03 07:34:04`

## 4. Staging folder, compression, and exfiltration archive (Tasks 9–10)

After browsing Documents and the share, Explorer activity moves to `Pictures`. In `steve`'s `UsrClass.dat`, key `...\BagMRU\1\2` is `Pictures`; it has two values and `MRUListEx = [1, 0]`:

| Value | Name | Notes |
|---:|---|---|
| `0` | `a` | directory, first seen under Pictures |
| `1` | `a.zip` | archive (MRU position 0 — last interacted) |

`Pictures\a` is the attacker-created staging directory. Resolving the shell namespace to Steve's profile gives the full path **`C:\Users\steve\Pictures\a`**. Its key/timestamp history is:

```text
Pictures\a (folder)  item created/accessed/modified: 07:33:16
Pictures\a           childless subkey 0 last_write:   07:34:02.579734  (first interaction)
Pictures\a.zip       item created:                    07:34:24
Pictures\a.zip       item accessed/modified:          07:34:26
```

The attacker then compressed staging folder `a` into **`a.zip`**. The Shellbag row for `a.zip` is value `1` in parent key `...\BagMRU\1\2`; its parent key LastWriteTime is **`2025-09-03 07:34:30.081864`**, and `a.zip` is at MRU position 0. That is the exfiltration archive's Last Interacted/accessed timestamp.

Browsing inside the newly created archive produces deeper records:

```text
...\1\2            LastWrite 07:34:30.081864  values a=0, a.zip=1, MRU [1,0]
...\1\2\1          LastWrite 07:34:32.626130  (inside a.zip)
...\1\2\1\0        LastWrite 07:34:37.830498  values 0,1,2, MRU [2,1,0]
```

Then `%TEMP%\Temp1_a.zip` is created/accessed at `07:34:40.789222` as Explorer unpacks the nested archive view. It contains:

```text
Shared Documents Folder (Users Files)\AppData\Local\Temp\Temp1_a.zip\a\Dam Construction Engineer Plans.zip
```

That final path ties the whole chain together: the network-share archive was copied into `Pictures\a`, the folder was compressed into `Pictures\a.zip`, and the archive was opened to verify its contents before exfiltration. The `07:34:30` parent-key LastWrite is the accepted "exfiltration archive accessed" timestamp; the item's cached MFT access value `07:34:26` and the later 07:34:32/07:34:40 child-navigation writes are not the asked-for shellbag interaction time.

- **Task 9 — staging folder:** `C:\Users\steve\Pictures\a`
- **Task 10 — exfiltration archive accessed:** `2025-09-03 07:34:30`

## Condensed attack timeline (UTC)

| Time (2025-09-03) | Artifact / Hive | Event |
|---|---|---|
| 07:25:48 | steve UsrClass | `Downloads\1.zip` created; opened at 07:26:04; MRU key written 07:26:18 |
| 07:26:23–07:26:24 | steve UsrClass | Explorer navigates inside `1.zip`; temp view reveals `Everything-1.4.1.1028.x64.zip` |
| 07:28:49 | steve UsrClass | first interaction with `OnePassword MasterPass` childless key |
| 07:29:34 | steve UsrClass | first interaction with `Engineers Tab` childless key |
| 07:31:05 | steve UsrClass | last interaction with `OT Station 3 internal VPN` (MRU 0, parent key LastWrite) |
| 07:32:23–07:32:27 | steve NTUSER/UsrClass | network share `\\Prod-ns-2\prodshare` browsed |
| 07:32:41 | steve NTUSER | `Construction 2027` key updated as zip child added |
| 07:33:16 | steve UsrClass | staging folder `Pictures\a` created |
| 07:34:04 | steve NTUSER | `Dam Construction Engineer Plans.zip` on share last interacted |
| 07:34:24–07:34:30 | steve UsrClass | `Pictures\a.zip` compressed; `a.zip` MRU-0 interaction at 07:34:30 |
| 07:34:32–07:34:40 | steve UsrClass | nested browsing inside `a.zip`; temp `Temp1_a.zip` exposes `a\Dam Construction Engineer Plans.zip` |
| 07:37:42 | steve UsrClass | final drive/root bag update |
| 07:53 | KAPE CopyLog | hives acquired by `admin` |

## Defensive takeaways

- **Shellbags are evidence of interaction, not just UI preferences.** Even without prefetch, $MFT, or process telemetry, these hives show the attacker downloaded `1.zip`, used Everything, located `OnePassword MasterPass`, `Engineers Tab`, and `OT Station 3 internal VPN`, pillaged `\\Prod-ns-2\prodshare`, and staged the dam plans for exfiltration.
- **Use the correct timestamp field.** Per-item Created/Accessed/Modified values are cached filesystem metadata. For the challenge and for accurate "last interacted" analysis, use the MRUListEx ordering and the parent/leaf BagMRU registry key `LastWriteTime` (UTC). Reporting the embedded `07:11:50` VPN access time or `07:34:26` archive access time gives a misleading interaction timeline.
- **Windows 11 archive-as-folder browsing leaks archive contents into Shellbags.** ZIP paths such as `Temp1_1.zip\1\Everything-1.4.1.1028.x64.zip` and `Temp1_a.zip\a\Dam Construction Engineer Plans.zip` let investigators see the attacker's nested archive navigation without the files themselves.
- **Hunt for dual-use portable tools and staging folders.** `Everything` in `%TEMP%` plus a newly created `Pictures\a` and `a.zip` containing a file copied from a network share is a strong collection/exfil pattern. Monitor Explorer/Shellbag activity, archive creation under user media folders, and outbound transfers of newly created ZIPs.
- **Protect sensitive directories and shares.** Credential stores should not sit in plain user folders such as `OnePassword MasterPass`; sensitive engineering data on `\\Prod-ns-2\prodshare` should be least-privilege, audited (SMB 5140/5145), and segmented from general workstations. Collect both `NTUSER.DAT` and `UsrClass.dat` for every profile during response, preserving KAPE copy/console logs for timezone and chain-of-custody context.

## References

- HackTheBox Sherlock — Baggage: <https://app.hackthebox.com/sherlocks/Baggage>
- Microsoft Windows Shellbags: `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` and `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU`
- `regipy` Shellbag plugins and `python-registry`; SANS ShellBags Explorer / SBECmd concepts for `MRUListEx` and Last Interacted analysis
- MITRE ATT&CK — T1083 File and Directory Discovery; T1560 Archive Collected Data; T1074 Data Staged; T1039 Data from Network Shared Drive
