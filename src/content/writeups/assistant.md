---
title: "HackTheBox — Assistant (Sherlock)"
machine: "Assistant"
image: /machines/assistant.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Easy"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "windows", "pca", "program-compatibility-assistant", "rdp", "rclone", "7zip", "eraser", "timeline"]
summary: "A Very Easy Windows 11 DFIR Sherlock built only from Program Compatibility Assistant logs: after remote access, the attacker installs 7-Zip, mistakenly GUI-launches rclone 1.73.3, kills it, collects data with 7zFM for 175.443 seconds, opens Windows Terminal, and uses Eraser to wipe tools."
---

## Overview

**Assistant** is a Very Easy Windows 11 DFIR Sherlock. The evidence is only two small files from the Windows **Program Compatibility Assistant (PCA)** database under `C:\Windows\appcompat\pca\`. There is no full event log, $MFT, prefetch, or memory image. The challenge is therefore a timeline and temporal-proximity exercise: reconstruct what the attacker ran from PCA launch and compatibility records, using adjacent timestamps to infer intent.

The scenario says a QA engineer's credentials leaked and the PC was accessed remotely without authorization. PCA records show the hands-on-keyboard activity that followed: download and install 7-Zip, accidentally double-click the console-only `rclone.exe`, kill it, use 7-Zip File Manager to stage/collect data for almost three minutes, open Windows Terminal (the likely command-line exfiltration step), then install and run **Eraser** to securely wipe the downloaded tools.

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | Full path of downloaded archive-utility setup | `C:\Users\cyberjunkie\Downloads\7z2600-x64.exe` |
| 2 | Time the second setup attempt successfully installed the utility | `2026-04-08 11:30:39` |
| 3 | CLI collection/exfiltration tool name and version | `rclone v1.73.3` |
| 4 | Time the mistaken GUI-launched rclone process was killed | `2026-04-08 11:32:08` |
| 5 | Time the data-collection process started | `2026-04-08 11:37:07` |
| 6 | Seconds spent concluding data collection | `175.443` |
| 7 | Full path of the secure-deletion utility used afterwards | `C:\Program Files\Eraser\Eraser.exe` |

## Artifact and integrity

`Assistant.zip` is password-protected with `hacktheblue` and is only 3.5 KB compressed. Extract safely:

```bash
mkdir assistant && cd assistant
7z x -p'hacktheblue' ~/Downloads/Assistant.zip
find Assistant -type f -maxdepth 6 -exec file {} \;
```

Contents:

```text
Assistant/C/Windows/appcompat/pca/PcaAppLaunchDic.txt   ASCII, CRLF, path|timestamp records
Assistant/C/Windows/appcompat/pca/PcaGeneralDb0.txt     UTF-16LE with BOM, pipe-delimited PCA events
Assistant/C/Windows/appcompat/pca/PcaGeneralDb1.txt     empty (0 bytes)
```

Hashes from the live artifact:

```text
c667dd0877f5176f55556c014e7f736992b0aa4f97c2a8299a70827c65f6669b  Assistant.zip
4085fa1abf286d50514549e1473288c520c693bb7623b50dc60780090c2fa382  PcaAppLaunchDic.txt
2c94581d54c8e7b184fb13e00fa7bea4e4ffa0115739604c34552aba2b7ddff2  PcaGeneralDb0.txt
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  PcaGeneralDb1.txt
```

## Reading the PCA logs

`PcaAppLaunchDic.txt` is ASCII with CRLF endings. Each line is an executable path, a pipe, and a launch timestamp:

```text
<path>|<YYYY-MM-DD HH:MM:SS.mmm>
```

`PcaGeneralDb0.txt` is UTF-16LE. Decode it before analysis:

```bash
iconv -f UTF-16LE -t UTF-8 PcaGeneralDb0.txt | nl -ba
```

The useful fields are:

```text
<timestamp>|<record_type>|<path>|<product>|<publisher>|<version>|<fingerprint>|<message>
```

Observed record types and messages in this evidence:

| Type | Message in this artifact | Meaning in context |
|---|---|---|
| `0` | `Installer failed` | PCA detected an installer failure |
| `2` | `Abnormal process exit with code 0x1` | the launched process ended abnormally — here, the GUI-launched CLI binary that was terminated |
| `3` | `PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0` | PCA resolution/exit record; for the second 7-Zip run this follows the successful install, and for `7zFM.exe` it marks the end of the File Manager session |

The attack activity is a compact cluster on **2026-04-08** between **11:30:26** and **11:43:38** local system time as recorded by PCA:

| Time (2026-04-08) | Source | Event |
|---|---|---|
| 10:12:30.451 | `PcaAppLaunchDic` | Windows Terminal launched earlier in the day (background/normal activity) |
| 11:30:26.117 | `PcaGeneralDb0` line 11 | `7z2600-x64.exe` abnormal exit `0x1` |
| 11:30:26.150 | `PcaGeneralDb0` line 12 | `7z2600-x64.exe` — `Installer failed` |
| 11:30:37.758 | `PcaAppLaunchDic` line 19 | attacker launches `C:\Users\cyberjunkie\Downloads\7z2600-x64.exe` a second time |
| 11:30:39.242 | `PcaGeneralDb0` line 13 | `7z2600-x64.exe` — PCA resolve succeeds (`result: 0`) |
| 11:32:00.303 | `PcaAppLaunchDic` line 20 | attacker launches `rclone.exe` from Downloads via GUI/Explorer |
| 11:32:08.187 | `PcaGeneralDb0` line 14 | `rclone.exe` — `Abnormal process exit with code 0x1` |
| 11:32:08.517 | `PcaGeneralDb0` line 15 | `rclone.exe` — PCA resolve follow-up |
| 11:37:07.600 | `PcaAppLaunchDic` line 22 | `C:\Program Files\7-Zip\7zFM.exe` launched (data collection/staging begins) |
| 11:40:03.043 | `PcaGeneralDb0` line 16 | `7zFM.exe` PCA resolve/exit record (collection concludes) |
| 11:40:16.828 | `PcaAppLaunchDic` line 21 | Windows Terminal launched (likely CLI rclone exfiltration) |
| 11:42:11.726 | `PcaAppLaunchDic` line 23 | `C:\Users\cyberjunkie\Downloads\Eraser 6.2.0.2996.exe` launched |
| 11:43:38.671 | `PcaAppLaunchDic` line 24 | installed `C:\Program Files\Eraser\Eraser.exe` launched (secure wipe) |
| 12:00:25.475 | `PcaAppLaunchDic` line 25 | `C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe` launched later |

## 1. Downloading and installing the archive utility (Tasks 1–2)

The first attacker-relevant `PcaGeneralDb0.txt` entries are the 7-Zip installer:

```text
2026-04-08 11:30:26.117|2|%USERPROFILE%\Downloads\7z2600-x64.exe|7-zip|igor pavlov|26.00|...|Abnormal process exit with code 0x1
2026-04-08 11:30:26.150|0|%USERPROFILE%\Downloads\7z2600-x64.exe|7-zip|igor pavlov|26.00|...|Installer failed
2026-04-08 11:30:39.242|3|%USERPROFILE%\Downloads\7z2600-x64.exe|7-zip|igor pavlov|26.00|...|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0
```

`PcaAppLaunchDic.txt` resolves `%USERPROFILE%` for this user (`cyberjunkie`) and shows the second launch between the failure and success records:

```text
C:\Users\cyberjunkie\Downloads\7z2600-x64.exe|2026-04-08 11:30:37.758
```

So the downloaded setup is **`C:\Users\cyberjunkie\Downloads\7z2600-x64.exe`**. The first attempt fails at 11:30:26; the attacker launches it again at 11:30:37.758; PCA records the successful resolution at 11:30:39.242, 1.484 seconds later. The next relevant artifact is the installed GUI `C:\Program Files\7-Zip\7zFM.exe` (7-Zip 26.00).

- **Task 1 — downloaded setup path:**

```text
C:\Users\cyberjunkie\Downloads\7z2600-x64.exe
```

- **Task 2 — successful install timestamp:** `2026-04-08 11:30:39`

## 2. The CLI exfiltration tool and the failed GUI launch (Tasks 3–4)

Two minutes after installing 7-Zip, Windows launches a CLI tool from the Downloads directory:

```text
# PcaAppLaunchDic.txt
C:\Users\cyberjunkie\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe|2026-04-08 11:32:00.303
```

Immediately afterwards PCA records an early abnormal exit for that same executable:

```text
2026-04-08 11:32:08.187|2|%USERPROFILE%\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe|rclone|https://rclone.org|1.73.3|...|Abnormal process exit with code 0x1
2026-04-08 11:32:08.517|3|%USERPROFILE%\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe|rclone|https://rclone.org|1.73.3|...|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0
```

The product metadata gives **rclone**, publisher `https://rclone.org`, version **1.73.3**. The expected answer includes the conventional `v` prefix, matching the folder name `rclone-v1.73.3-windows-amd64`: **`rclone v1.73.3`**.

Rclone is a CLI synchronisation/copy utility. The PCA launch dictionary records the Downloads executable being launched through Explorer/GUI-style execution; because it is a console program needing command-line arguments, it exits abnormally after only **7.884 seconds** (11:32:00.303 → 11:32:08.187). In the challenge narrative, the attacker double-clicked it by mistake and then killed the process. The process-termination event is the abnormal-exit record at 11:32:08.187.

- **Task 3 — CLI tool and version:** `rclone v1.73.3`
- **Task 4 — process killed at:** `2026-04-08 11:32:08`

## 3. Data collection with 7-Zip File Manager (Tasks 5–6)

After killing the accidental GUI rclone process, the attacker returns to the archive utility. `PcaAppLaunchDic.txt` records the GUI executable at:

```text
C:\Program Files\7-Zip\7zFM.exe|2026-04-08 11:37:07.600
```

`PcaGeneralDb0.txt` has the corresponding PCA record at 11:40:03.043:

```text
2026-04-08 11:40:03.043|3|%programfiles%\7-Zip\7zFM.exe|7-zip|igor pavlov|26.00|...|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0
```

The collection session therefore starts at **2026-04-08 11:37:07** (launch record `.600`). It concludes at the `7zFM.exe` PCA record **11:40:03.043**. The elapsed time is:

```python
from datetime import datetime
t = lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f")
(t("2026-04-08 11:40:03.043") - t("2026-04-08 11:37:07.600")).total_seconds()
# 175.443
```

That is **2 minutes 55.443 seconds = 175.443 seconds** spent in the data-collection/staging session.

For temporal context, Windows Terminal launches at **11:40:16.828**, only **13.785 seconds** after the 7zFM record and **189.228 seconds** after 7zFM started. The attempt to use the full start-to-terminal gap (`189.228`) is rejected: the challenge asks how long the attacker took to conclude data collection itself, which is the 175.443-second lifetime of the collection process. Windows Terminal is the separate next stage where the CLI rclone exfiltration would be run with proper arguments.

- **Task 5 — data collection started:** `2026-04-08 11:37:07`
- **Task 6 — data collection duration:** `175.443`

## 4. Command-line exfiltration and secure deletion (Task 7)

The next PCA launch entries after Windows Terminal are:

```text
C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23.20211.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe|2026-04-08 11:40:16.828
C:\Users\cyberjunkie\Downloads\Eraser 6.2.0.2996.exe|2026-04-08 11:42:11.726
C:\Program Files\Eraser\Eraser.exe|2026-04-08 11:43:38.671
```

The downloaded `Eraser 6.2.0.2996.exe` in `Downloads` is the installer. After it runs, the installed executable **`C:\Program Files\Eraser\Eraser.exe`** is launched at 11:43:38.671. Eraser is a Windows secure-deletion utility designed to overwrite and permanently erase files/free space so the downloaded tools and staging data cannot be recovered. That installed executable is the utility the attacker used to wipe evidence; the full path requested is:

```text
C:\Program Files\Eraser\Eraser.exe
```

The later `C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe` launch at 12:00:25 is a KAPE forensic-collection executable, not the attacker's wiping tool.

- **Task 7 — secure-deletion utility full path:**

```text
C:\Program Files\Eraser\Eraser.exe
```

## Defensive takeaways

- **PCA logs are a high-value DFIR timeline source on Windows 11.** `PcaAppLaunchDic.txt` gives executable paths and launch times; `PcaGeneralDb0.txt` gives installer failures, abnormal exits, product/publisher/version metadata, and PCA resolution events. Even without Security 4688 or Sysmon, these two files reconstruct the entire intrusion sequence.
- **Watch for living-off-the-land portable tools in Downloads.** `7z2600-x64.exe` → `7zFM.exe` → `rclone.exe` → `Eraser.exe` is a coherent collection/exfiltration/anti-forensics chain. EDR should alert on `rclone.exe` launched interactively from a user Downloads folder, especially shortly after installing 7-Zip.
- **Correlate process start and end events.** The rclone GUI mistake is visible as an abnormal exit after 7.884 seconds; the 7zFM collection window is 175.443 seconds. Temporal proximity to Windows Terminal 13.785 seconds later is strong circumstantial evidence of a pivot from GUI archiving to command-line exfiltration.
- **Eraser is a dual-use anti-forensics indicator.** A freshly downloaded and installed secure-deletion utility launched immediately after archive/terminal activity should trigger investigation; preserve volatile evidence and central logs before the attacker wipes local artifacts.
- **Contain the account and host.** Revoke the QA engineer's leaked credentials, force MFA/password reset, terminate unauthorized RDP sessions, isolate the Windows 11 endpoint, and collect `C:\Windows\appcompat\pca\` plus Security, TerminalServices, PowerShell, and EDR telemetry before remediation.

## References

- HackTheBox Sherlock — Assistant: <https://app.hackthebox.com/sherlocks/Assistant>
- Microsoft Windows Program Compatibility Assistant (PCA) client logs under `C:\Windows\appcompat\pca\`
- MITRE ATT&CK — T1560 Archive Collected Data; T1048 Exfiltration Over Alternative Protocol; T1070 Indicator Removal; T1485 Data Destruction
