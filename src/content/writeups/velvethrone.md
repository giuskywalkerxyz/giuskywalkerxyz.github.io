---
title: "HackTheBox — VelvetThrone (Sherlock)"
machine: "VelvetThrone"
image: /machines/velvethrone.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Hard"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "incident-response", "windows", "okta", "azure-ad", "sysmon", "malware-analysis", "rc4", "proxy-logs", "dns-tunneling", "exfiltration"]
summary: "A Hard Windows incident-response Sherlock: Okta MFA push bombing of kyle.morrison from 45.33.32.156 leads to a ProxyHealth.exe service implant with RC4 C2, ProcDump LSASS credential theft of svc_sharepoint_farm, a pivot to 10.10.20.30, a 25 GB chunked upload of axiom_q1_portfolio.7z to blob-sync-backup.s3-azure-cdn.com, and a XOR-0x17 covert DNS message UNC3944_AXIOM_PWNED."
---

## Overview

**VelvetThrone** is a Hard Windows incident-response Sherlock. **Axiom Financial Partners**, a private equity firm managing roughly $4.2 billion, detected anomalous activity across multiple systems. Initial access came through an identity-provider compromise: an attacker pushed MFA notifications until the victim approved one, logged in to the VPN/Azure portal, and deployed a signed-looking Go implant called **ProxyHealth.exe**. The implant beaconed to a fake Azure health-check domain over RC4-encrypted HTTP, persisted as an auto-start Windows service, dumped LSASS with ProcDump, and used the harvested SharePoint service account to access confidential M&A documents, stage 25 GB into a 7-Zip archive, and upload it in chunks to a typosquatted Azure/S3-looking domain. A separate covert DNS channel in the resolver log spells out a 19-character calling card.

The evidence package is a 4.1 MB zip containing 19 JSON/log/bin utilities covering Okta, Azure AD, Windows Security, Sysmon, Defender, proxy access logs, SharePoint audit, DNS resolver, email gateway, NetFlow, HR offboarding, threat intel, vulnerability scans and a captured C2 session.

> Some auxiliary files carry deliberately noisy timestamps and large amounts of baseline activity. The accepted answers come from correlating the incident-specific events. Times below are UTC as recorded in the primary log unless noted.

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | What is the username of the account compromised via MFA push bombing? | `kyle.morrison` |
| 2 | What is the attacker's source IP address used for the initial MFA bombing and subsequent VPN login? | `45.33.32.156` |
| 3 | What is the filename of the backdoor/implant dropped on the compromised workstation? | `ProxyHealth.exe` |
| 4 | What symmetric encryption algorithm does the malware use for C2 communications? | `RC4` |
| 5 | What is the full C2 domain the implant beacons to? | `proxy-health-api.azurecloud-monitor.com` |
| 6 | Which persistence technique was used to ensure the implant remained active on the system? (MITRE ATT&CK TECHNIQUE ID) | `T1543.003` |
| 7 | Which legitimate Microsoft tool did the attacker abuse to dump the LSASS process memory for credential theft? | `ProcDump` |
| 8 | What service account credentials were harvested from the LSASS memory dump? (username only) | `svc_sharepoint_farm` |
| 9 | What is the NetBIOS hostname of the initially compromised machine? | `EXEC-WKSTN-01` |
| 10 | What is the volume serial number of the C: drive on the compromised machine, as used in the RC4 key derivation? | `4B7A2C9E` |
| 11 | What internal IP address did the attacker pivot to after obtaining the SharePoint service account credentials? | `10.10.20.30` |
| 12 | Decrypt the captured C2 beacon (`c2_session_capture.bin`) using the derived RC4 key. What command was issued to the implant? | `COMPRESS_AND_STAGE` |
| 13 | What is the filename of the archive created to stage the exfiltrated data? | `axiom_q1_portfolio.7z` |
| 14 | What is the full domain name the attacker used as the exfiltration endpoint to upload the staged archive? | `blob-sync-backup.s3-azure-cdn.com` |
| 15 | Decode the covert message hidden in DNS subdomain queries found in the DNS resolver log. What is the full decoded string? | `UNC3944_AXIOM_PWNED` |

## Artifact and extraction

```text
VelvetThrone.zip   4.1 MB
sha256 8acf13f6d50ff941824d46c05f531b340d70b1a10e66f97e8d0bc2948b1e0aab
password: hacktheblue
```

```bash
mkdir velvethrone && cd velvethrone
7z x -p'hacktheblue' ~/Downloads/VelvetThrone.zip
cd evidence && ls
```

| File | Size | Purpose |
|---|---:|---|
| `okta_system_log.json` | 9.4 MB | Identity provider events, MFA challenges, SSO |
| `azure_ad_signin_log.json` | 11 MB | Azure AD sign-ins |
| `windows_security_events.json` | 6.5 MB | 4624/4625/4688/4697/4698/4663/4776 etc. |
| `sysmon_events.json` | 6.9 MB | Process creation, network, DNS, image loads, pipes, file creation |
| `defender_alerts.json` | 1.1 MB | Defender alerts including the unique ProxyHealth detections |
| `proxy_access_log.txt` | 1.7 MB | Squid-style proxy log with upload URLs |
| `sharepoint_audit_log.json` | 1.9 MB | SharePoint file access by service account |
| `dns_resolver_log.json` | 1.8 MB | Resolver queries including covert subdomains |
| `netflow_data.json` | 2.1 MB | Flow records confirming exfil sessions |
| `proxyhealth.bin` | 8,622 B | Extracted implant sample / static strings carrier |
| `proxyhealth_strings.json` | 13 KB | `strings -n 8 ProxyHealth.exe` output (459 strings) |
| `c2_session_capture.bin` | 123 B | Captured encrypted C2 beacon |
| Other JSON logs | — | Email gateway, Azure backups, HR, crypto, threat intel, pentest, vulnerability scan (noise/context) |

## Tasks 1–2 — Okta MFA push bombing

The Okta system log spans 2024-03-14 through 2024-03-16 and is dominated by routine SSO/MFA noise. Two anomalies stand out on **2024-03-15 between 08:10 and 09:24 UTC**:

1. `user.mfa.challenge` events for **`kyle.morrison@axiomfp.com`** with `outcome.reason = "Push notification sent"` repeat in a tight burst from `08:10:00` to `08:21:55`.
2. `user.authentication.auth_via_mfa` failures with reason **`User rejected Okta Verify push notification`** repeat every ~90 seconds for the same user from the same source, showing the victim trying to deny the unsolicited pushes.

The source of all twelve Okta events is **`45.33.32.156`**, geolocated to Chicago and owned by Linode, LLC (`asOrg: Linode, LLC`, `asNumber: 63949`). The attacker kept pushing until the victim approved one:

| Time (UTC) | Okta event | Outcome |
|---|---|---|
| 08:10:00 | `user.mfa.challenge` | `CHALLENGE — Push notification sent` |
| 08:10:30 | `user.authentication.auth_via_mfa` | `FAILURE — User rejected Okta Verify push notification` |
| 08:12:00–08:21:00 | six further MFA failures | each rejected by the user |
| 08:22:14.337 | `user.authentication.auth_via_mfa` | **SUCCESS** |
| 08:23:01.112 | `user.session.start` | **SUCCESS**, target `Axiom VPN Portal` |
| 09:23:44.000 | `user.authentication.sso` | SUCCESS SSO |

The Okta `securityContext` for the latter events still identifies the ASN as Linode. Azure AD corroborates the VPN login at `08:23:15.221Z`: `kyle.morrison@axiomfp.com` signed in to **Microsoft Azure Portal** from **`45.33.32.156`** using `clientAppUsed: Exchange ActiveSync`, with `conditionalAccessStatus: success`. Threat-intel record `apt28-ioc-0501` lists `45.33.32.156` as a known APT28/Fancy Bear exit node from Operation GhostWriter (Feb 2024), although the DNS covert message later left by the operator claims UNC3944.

- **Task 1 — username:** `kyle.morrison`
- **Task 2 — attacker IP:** `45.33.32.156`

## Tasks 3–6 — ProxyHealth.exe implant, RC4 C2 and service persistence

### Task 3 — dropped implant: `ProxyHealth.exe`

Sysmon EventID 1 records the execution at `2024-03-15T09:31:17` on host **EXEC-WKSTN-01**:

```json
{
  "Image": "C:\\Windows\\System32\\ProxyHealth.exe",
  "Hashes": "SHA256=AF3FE32BC20D675D7A0A9932BCE15BB2C2BD17C29CC4DA2A2BDBD0AB85C43678",
  "ParentImage": "C:\\Windows\\System32\\msiexec.exe",
  "ParentCommandLine": "msiexec.exe /i C:\\Users\\kyle.morrison\\AppData\\Local\\Temp\\ProxyHealthSetup.msi /quiet",
  "CommandLine": "C:\\Windows\\System32\\ProxyHealth.exe --service --config=C:\\ProgramData\\Microsoft\\ProxyHealth\\config.enc",
  "User": "AXIOMFP\\kyle.morrison",
  "IntegrityLevel": "System",
  "CurrentDirectory": "C:\\Windows\\System32\\"
}
```

The attacker packaged the implant in `ProxyHealthSetup.msi` and installed it quietly under Kyle Morrison's session, dropping the binary into `System32` disguised as a legitimate proxy health utility. Defender raised a unique alert for the same file:

```text
Timestamp : 2024-03-15T08:31:20.001Z
Computer  : EXEC-WKSTN-01
ThreatName: Trojan:Win32/ProxyHealth.A
ThreatPath: C:\Windows\System32\ProxyHealth.exe
Severity  : High   Category: Trojan   Status: Suppressed
ActionTaken: NoAction   WasExecuting: true
SuppressedReason: Real-time protection disabled prior to detection
```

The slight hour offset between Defender and Sysmon is one of the evidence's synthetic timestamp quirks; the file, path, host and hash are identical.

`proxyhealth_strings.json` (`strings -n 8 ProxyHealth.exe`, file size 7,340,032 bytes) confirms a Go 1.21.5 Windows/amd64 binary packed with many standard library names plus attacker strings:

```text
ProxyHealth Service v1.3.2
proxy-health-api.azurecloud-monitor.com
azurecloud-monitor.com
proxy-health-api
/api/v1/health-check
AzureHealthMonitor/1.3
X-Azure-Health: 1
Authorization: Bearer
C:\ProgramData\Microsoft\ProxyHealth\config.enc
\ProxyHlthSvc
C:\Windows\System32\wbem\WMIC.exe
wmic logicaldisk get volumeserialnumber,deviceid
crypto/rc4
golang.org/x/crypto/rc4
arcfour stream cipher
covert_dns_xor_key=0x17
EXEC-WKSTN-01
```

Sysmon further shows the binary:

- loading `crypt32.dll`, `ws2_32.dll`, `secur32.dll` and `ntdll.dll` at 09:31:19;
- creating named pipe `\ProxyHlthSvc` at 09:31:50;
- spawning `wmic logicaldisk get volumeserialnumber,deviceid` at 09:32:45;
- querying `proxy-health-api.azurecloud-monitor.com` (`193.42.33.114`) and making repeated HTTPS/443 connections from `10.10.20.15` (EXEC-WKSTN-01) starting at 09:33:01;
- periodically issuing DNS queries for its C2 and later TXT queries under `.dns.proxy-health-api.azurecloud-monitor.com`.

Answer: **`ProxyHealth.exe`**.

### Task 4 — C2 encryption: `RC4`

The Go string table includes `crypto/rc4`, `golang.org/x/crypto/rc4`, **`arcfour stream cipher`** and `KSA initialization` (the RC4 key-scheduling algorithm). The captured beacon is decrypted with RC4 using a SHA-1-derived key, confirmed in Task 12 below.

Answer: **`RC4`**.

### Task 5 — C2 domain: `proxy-health-api.azurecloud-monitor.com`

The attacker split the domain strings (`proxy-health-api`, `azurecloud-monitor.com`) to evade naive string matching. Sysmon DNS and network events show the assembled hostname and resolution:

```text
Image: C:\Windows\System32\ProxyHealth.exe
QueryName: proxy-health-api.azurecloud-monitor.com
QueryResults: 193.42.33.114
DestinationIp: 193.42.33.114   DestinationPort: 443
SourceIp: 10.10.20.15
```

The name imitates Azure monitoring: the HTTP User-Agent is `AzureHealthMonitor/1.3`, the health-check path is `/api/v1/health-check`, and requests carry `X-Azure-Health: 1` plus `Authorization: Bearer`. The DNS resolver log shows 20 queries for the A record from `10.10.20.15` between 08:33:01 and 08:43:09.

Answer: **`proxy-health-api.azurecloud-monitor.com`**.

### Task 6 — persistence: `T1543.003`

Windows Security EventID **4697** (a service was installed in the system) on `EXEC-WKSTN-01` records four service installations; three at 02:15–02:32 came from the legitimate `svc_sccm_deploy` account and are configuration-management noise. The attacker's event is the fourth:

```json
{
  "TimeCreated": "2024-03-15T03:31:45",
  "EventID": 4697,
  "Computer": "EXEC-WKSTN-01",
  "EventData": {
    "SubjectUserName": "kyle.morrison",
    "SubjectDomainName": "AXIOMFP",
    "ServiceName": "ProxyHealthSvc",
    "ServiceType": "0x10",
    "ServiceStartType": "2",
    "ServiceAccount": "LocalSystem",
    "ServiceFileName": "C:\\Windows\\System32\\ProxyHealth.exe --service"
  }
}
```

The service is configured for auto-start (`ServiceStartType 2`) as `LocalSystem` and points directly at the implant's `--service` mode. Creating/modifying a Windows service for persistence is MITRE ATT&CK **T1543.003 — Create or Modify System Process: Windows Service**.

Answer: **`T1543.003`**.

## Tasks 7–11 — LSASS dump, stolen service account, host identity and pivot

### Task 7 — LSASS dumping tool: `ProcDump`

Sysmon EventID 1 at `2024-03-15T10:14:22` shows `ProxyHealth.exe` spawning Sysinternals ProcDump:

```json
{
  "Image": "C:\\Windows\\Temp\\procdump.exe",
  "Hashes": "SHA256=21E2954A0F786A4ACF05AE853EA36907668356DE7305EDF1F2216BB29A498FE6",
  "ParentImage": "C:\\Windows\\System32\\ProxyHealth.exe",
  "ParentCommandLine": "C:\\Windows\\System32\\ProxyHealth.exe --service",
  "CommandLine": "procdump.exe -ma lsass.exe C:\\Windows\\Temp\\lsass.dmp",
  "User": "AXIOMFP\\kyle.morrison",
  "IntegrityLevel": "High"
}
```

`-ma lsass.exe` requests a full-memory dump of LSASS, written to `C:\Windows\Temp\lsass.dmp`. Sysmon EventID 11 shows the implant process creating `C:\Windows\Temp\lsass.dmp` at 10:14:29. Defender separately raised the behavior alert:

```text
Timestamp  : 2024-03-15T09:14:22.500Z
Computer   : EXEC-WKSTN-01
ThreatName : Behavior:Win32/LsassRead.A
ThreatPath : C:\Windows\Temp\procdump.exe
Category   : CredentialTheft
Status     : Suppressed   ActionTaken: NoAction   WasExecuting: true
SuppressedReason: Real-time protection disabled prior to detection
```

ProcDump is a legitimate Microsoft/Sysinternals tool, which is why the attacker abused it (`T1003.001` LSASS Memory). The task asks for the tool name as displayed; HTB normalizes the answer to **`ProcDump`**.

### Task 8 — service account credentials: `svc_sharepoint_farm`

The credential material obtained from `lsass.dmp` gives the attacker the SharePoint farm service account. Its username fits the masked flag `***_**********_****` and appears in the subsequent SharePoint, Azure AD and proxy telemetry:

```text
svc_sharepoint_farm@axiomfp.com
```

Azure AD sign-in log records a `Windows Sign In` for `svc_sharepoint_farm@axiomfp.com` at `2024-03-15T09:22:51.004Z` from `10.10.20.15`. SharePoint audit logs then show hundreds of `FileAccessed` operations by `svc_sharepoint_farm@axiomfp.com` from the pivot address `10.10.20.30`.

Answer: **`svc_sharepoint_farm`**.

### Task 9 — NetBIOS hostname: `EXEC-WKSTN-01`

Every host-specific malicious event (Defender ProxyHealth alert, Sysmon process/network events, WMI query, ProcDump execution, DNS queries) is on **`EXEC-WKSTN-01`**. The implant itself embeds `EXEC-WKSTN-01` as a string, and its IP is `10.10.20.15`. The hostname is 13 characters, matching the `*************` mask.

Answer: **`EXEC-WKSTN-01`**.

### Task 10 — C: volume serial number: `4B7A2C9E`

At 09:32:45 the implant executed the WMI query `wmic logicaldisk get volumeserialnumber,deviceid` through `C:\Windows\System32\wbem\WMIC.exe`. Sysmon captured the command output in the process `Details` field:

```text
DeviceID  VolumeSerialNumber
C:        4B7A2C9E
D:        A81F30C2
```

The C: drive serial used for RC4 key derivation is **`4B7A2C9E`**. (D: `A81F30C2` is the decoy drive.)

Security EventID 4663 at `2024-03-15T03:32:47` on EXEC-WKSTN-01 also contains `HandleId: 0x4b7a2c9e`, echoing the C: volume serial in a Volume-access event.

Answer: **`4B7A2C9E`**.

### Task 11 — internal pivot address: `10.10.20.30`

After the LSASS dump and SharePoint service-account theft, the attacker's activity moves to **`10.10.20.30`**:

- **SharePoint audit log:** 300 `FileAccessed` events by `svc_sharepoint_farm@axiomfp.com` with `ClientIP: 10.10.20.30`, accessing confidential finance documents such as `ProjectAlpha_MergerAgreement_DRAFT_v4.docx`, `BoardDeck_March2024_CONFIDENTIAL.pptx`, `Q1_2024_PortfolioValuation_CONFIDENTIAL.xlsx`, `AcquisitionTarget_DueDiligence_SigmaGroup.pptx`, `ProjectBeta_LOI_Executed.pdf` and `TradeConfirmations_Q4_2023.pdf`.
- **Proxy access log:** the only traffic sourced from `10.10.20.30` is 47 large `PUT` requests to the exfiltration endpoint.
- **DNS resolver log:** 15 A queries for the exfiltration domain from `10.10.20.30`.
- **NetFlow:** 47 outbound TCP/443 flows from `10.10.20.30` to `193.42.33.118`.
- **Windows Security:** a logon event shows `SubjectUserName: svc_sharepoint_farm` with `IpAddress: 10.10.20.30`.

The attacker pivoted from the initially compromised `10.10.20.15` (`EXEC-WKSTN-01`) to **`10.10.20.30`** to act as the SharePoint service account and stage/upload data.

Answer: **`10.10.20.30`**.

## Task 12 — decrypting `c2_session_capture.bin`

The captured beacon is 123 bytes:

```text
00000000: 4332 5345 5353 0100 4a6d 4d4a 8959 f0ad  C2SESS..JmMJ.Y..
00000010: ea10 3575 e2c7 0e1e 85d8 8899 d4cc cd17  ..5u............
...
00000070: aec5 fe85 84d2 094f b133 19              .......O.3.
```

Header `C2SESS\x01\x00` is 8 bytes; the remaining 115 bytes are the RC4 ciphertext. The implant derives its RC4 key from the machine identity: SHA-1 of the NetBIOS hostname and C: volume serial joined by an underscore:

```text
RC4 key material = "EXEC-WKSTN-01_4B7A2C9E"
SHA1(EXEC-WKSTN-01_4B7A2C9E) = 345efe33e0c678491618618ff374c2c6f5411a8b
```

Concatenating the hostname with the serial matches the implant string `EXEC-WKSTN-01_` and its use of `crypto/sha1` plus `crypto/rc4` / `golang.org/x/crypto/rc4`. Decryption:

```python
import hashlib

data = open("c2_session_capture.bin", "rb").read()
assert data[:8] == b"C2SESS\x01\x00"
key = hashlib.sha1(b"EXEC-WKSTN-01_4B7A2C9E").digest()

def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)

print(rc4(key, data[8:]).decode())
```

```json
{"session":"2a4f1b9c","cmd":"COMPRESS_AND_STAGE","target":"axiom_q1_portfolio.7z","bytes":24999591936,"status":200}
```

The command issued to the implant is **`COMPRESS_AND_STAGE`**, targeting `axiom_q1_portfolio.7z` and reporting 24,999,591,936 bytes.

Answer: **`COMPRESS_AND_STAGE`**.

## Tasks 13–14 — staging archive and exfiltration endpoint

The proxy access log contains 11,767 parseable rows; almost all are ordinary GET/POST traffic to Microsoft, Slack, Zoom and GitHub. A single source `10.10.20.30` generates 47 anomalous `PUT` uploads beginning at `2024-03-15 11:02:33 UTC`:

```text
1710500553.836 ... 10.10.20.30 TCP_MISS/200 536870912 PUT
https://blob-sync-backup.s3-azure-cdn.com/uploads/axiom_q1_portfolio.7z.0000
DIRECT/193.42.33.118 application/octet-stream
```

### Task 13 — staged archive filename: `axiom_q1_portfolio.7z`

The upload URL path contains sequential multipart suffixes `.0000` through `.0046` appended to the same archive name `axiom_q1_portfolio.7z`. The final chunk `.0046` is 303,529,984 bytes; the other 46 chunks are 536,870,912 bytes each (512 MiB), totalling **24,999,591,936 bytes** — about 23.28 GiB, described in the scenario as nearly 25 GB. The C2 decrypt in Task 12 also names the target `axiom_q1_portfolio.7z`.

Answer: **`axiom_q1_portfolio.7z`**.

### Task 14 — exfiltration domain: `blob-sync-backup.s3-azure-cdn.com`

The full domain is a look-alike combining "blob-sync-backup", "s3", "azure" and "cdn" to appear like a legitimate cloud backup destination. Its proxy `DIRECT/` peer and DNS answer are `193.42.33.118` (same actor range as C2 `193.42.33.114`).

```text
Domain    : blob-sync-backup.s3-azure-cdn.com
Resolved  : 193.42.33.118
DNS source: 10.10.20.30 -> resolver 10.10.20.10
Uploads   : PUT https://blob-sync-backup.s3-azure-cdn.com/uploads/axiom_q1_portfolio.7z.0000 ... .0046
Total     : 24,999,591,936 bytes across 47 PUT requests
NetFlow   : 47 TCP/443 flows 10.10.20.30 -> 193.42.33.118
```

The masked flag `****-****-******.**-*****-***.***` maps to `blob-sync-backup.s3-azure-cdn.com`.

Answer: **`blob-sync-backup.s3-azure-cdn.com`**.

## Task 15 — covert DNS message: `UNC3944_AXIOM_PWNED`

The implant string table leaks the covert-channel parameter:

```text
covert_dns_xor_key=0x17
```

In `dns_resolver_log.json`, 19 entries use an alternate resolver schema (`src_ip`, `response_ip`, `resolver: 10.10.0.1`) from `10.10.20.15` between `2024-03-15T11:28:08Z` and `11:31:50Z`. Each query is an 8-hex-character label under `t.proxy-health-api.azurecloud-monitor.com`, resolving to the C2 IP `193.42.33.114`:

```text
4268119e.t.proxy-health-api.azurecloud-monitor.com
5917263d.t.proxy-health-api.azurecloud-monitor.com
5456bdc5.t.proxy-health-api.azurecloud-monitor.com
2495462d.t.proxy-health-api.azurecloud-monitor.com
2e5d0064.t.proxy-health-api.azurecloud-monitor.com
23db76b7.t.proxy-health-api.azurecloud-monitor.com
233802d9.t.proxy-health-api.azurecloud-monitor.com
4814c4f6.t.proxy-health-api.azurecloud-monitor.com
569380c6.t.proxy-health-api.azurecloud-monitor.com
4faba79d.t.proxy-health-api.azurecloud-monitor.com
5e9fc4b3.t.proxy-health-api.azurecloud-monitor.com
58b4498d.t.proxy-health-api.azurecloud-monitor.com
5a73cceb.t.proxy-health-api.azurecloud-monitor.com
48678d19.t.proxy-health-api.azurecloud-monitor.com
4796a5d8.t.proxy-health-api.azurecloud-monitor.com
40632f5e.t.proxy-health-api.azurecloud-monitor.com
59aeef31.t.proxy-health-api.azurecloud-monitor.com
526bb775.t.proxy-health-api.azurecloud-monitor.com
538aa366.t.proxy-health-api.azurecloud-monitor.com
```

Each 8-hex prefix is four bytes. Taking the **first byte** of each prefix and XORing it with `0x17` gives one ASCII character:

```python
prefixes = ["4268119e","5917263d","5456bdc5","2495462d","2e5d0064",
            "23db76b7","233802d9","4814c4f6","569380c6","4faba79d",
            "5e9fc4b3","58b4498d","5a73cceb","48678d19","4796a5d8",
            "40632f5e","59aeef31","526bb775","538aa366"]
msg = "".join(chr(int(p[:2], 16) ^ 0x17) for p in prefixes)
print(msg)   # UNC3944_AXIOM_PWNED
```

Verification of the first and last characters: `0x42 ^ 0x17 = 0x55 'U'`; `0x53 ^ 0x17 = 0x44 'D'`. The decoded string is 19 characters and matches the flag mask `*******_*****_*****` — 7 letters, underscore, 5 letters, underscore, 5 letters.

Answer: **`UNC3944_AXIOM_PWNED`**.

## Indicators of compromise

| Type | Indicator |
|---|---|
| Attacker IP | `45.33.32.156` (Linode) |
| Compromised identity | `kyle.morrison@axiomfp.com` |
| Workstation | `EXEC-WKSTN-01` (`10.10.20.15`) |
| Implant | `C:\Windows\System32\ProxyHealth.exe` — SHA-256 `AF3FE32BC20D675D7A0A9932BCE15BB2C2BD17C29CC4DA2A2BDBD0AB85C43678` |
| Installer | `C:\Users\kyle.morrison\AppData\Local\Temp\ProxyHealthSetup.msi` |
| Service persistence | `ProxyHealthSvc` — `C:\Windows\System32\ProxyHealth.exe --service`, auto-start, LocalSystem |
| Named pipe | `\ProxyHlthSvc` |
| C2 | `proxy-health-api.azurecloud-monitor.com` → `193.42.33.114` (`/api/v1/health-check`) |
| Exfil | `blob-sync-backup.s3-azure-cdn.com` → `193.42.33.118` (`/uploads/axiom_q1_portfolio.7z.0000`…`0046`) |
| Pivot | `10.10.20.30` |
| LSASS dump | `C:\Windows\Temp\procdump.exe -ma lsass.exe C:\Windows\Temp\lsass.dmp` |
| Stolen account | `svc_sharepoint_farm@axiomfp.com` |
| Covert DNS key | XOR `0x17`; message `UNC3944_AXIOM_PWNED` |

## Lessons learned

- **Push bombing works because the victim eventually taps approve.** Eight rejected Okta Verify pushes in 11 minutes followed by one success from Linode IP `45.33.32.156`, then a VPN session and Azure Portal sign-in, exposes the whole identity compromise.
- **Legitimate tooling and service names blend in.** `msiexec /quiet` installs an MSI that drops `ProxyHealth.exe` into `System32`, registers auto-start service `ProxyHealthSvc`, and uses Sysinternals ProcDump to dump LSASS. Detections were suppressed because real-time protection had been disabled first.
- **The RC4 key is machine-bound.** `SHA1("EXEC-WKSTN-01_4B7A2C9E")` decrypts the captured beacon; the C: volume serial came straight from the implant's own `wmic logicaldisk get volumeserialnumber,deviceid` execution.
- **25 GB is staged into one archive, then chunked for upload.** The proxy log shows `axiom_q1_portfolio.7z` split into 47 sequential multipart PUTs from pivot `10.10.20.30` to a believable-looking backup domain.
- **Covert DNS can hide in plain sight.** The 19 hex-labelled queries under `t.proxy-health-api.azurecloud-monitor.com` look like random IDs, but each first byte XOR `0x17` spells `UNC3944_AXIOM_PWNED`.
