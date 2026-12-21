---
title: "HackTheBox — Safecracker (Sherlock)"
machine: "Safecracker"
image: /machines/safecracker.png
platform: "HackTheBox"
kind: "sherlock"
difficulty: "Insane"
os: "Windows"
date: "2026-12-21"
tags: ["sherlock", "dfir", "malware-analysis", "windows", "wsl", "elf", "ransomware", "packer", "aes-256-cbc", "zlib", "memfd", "anti-debug", "mitre-attack"]
summary: "An Insane ransomware malware-analysis Sherlock: a packed Linux ELF masquerading as MsMpEng.exe runs under WSL via memfd_create, AES-256-CBC + zlib unpack to the Cybergang31337 ransomware, which XOR-decodes its extension list, raises SIGSEGV around anti-debug checks, encrypts 33 files under /mnt/c/Users to .31337, and leaves .note demands for 16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe."
---

## Overview

**Safecracker** is an Insane Windows malware-analysis / ransomware-response Sherlock. Forela.org's backup server was hit by ransomware after contractors were given domain accounts. The sysadmin found critical files encrypted with ransom notes. The provided `safecracker.zip` is a Velociraptor/KAPE triage collection (`WinServer-Collection`) containing Windows event/registry/browser artefacts, the NTFS metadata (`$MFT`, `$UsnJrnl`, `$LogFile`), and a 9 GB physical memory image. Standard tooling "didn't pick up any of the actions" because the payload is not a normal Windows PE: it is a **Linux ELF executable dropped as `C:\Users\Administrator\Downloads\MsMpEng.exe` and executed inside WSL (Ubuntu)**.

The ELF is a two-stage threat:

1. **Outer packer:** a stripped ELF that AES-256-CBC decrypts a blob in its `.data`, decompresses it with zlib, writes the result into an anonymous `memfd` named `test`, and executes it as process `PROGRAM` through `/proc/self/fd/<n>`.
2. **Inner ransomware (Cybergang31337 / Red Badger lineage):** a stripped ELF statically linked with curl/OpenSSL/zlib. It checks `/proc/self/status` for `TracerPid` (printing `*******DEBUGGED********` when traced), handles `SIGSEGV`, XOR-decrypts its targeted-extension list with `daV324982S3bh2`, recursively walks `/mnt/c/Users` (with `getdents64`), encrypts 33 files to `.31337`, writes 33 `.note` ransom notes, and removes the originals with `unlink`.

The intrusion started with the domain contractor account **`contractor01`**. Its PowerShell history shows reconnaissance and an interactive SYSTEM shell via Sysinternals **`.\PsExec64.exe -s -i cmd.exe`**.

## Answers at a glance

| # | Task | Answer |
|---|---|---|
| 1 | User account used for initial access | `contractor01` |
| 2 | Command used to escalate to SYSTEM | `.\PsExec64.exe -s -i cmd.exe` |
| 3 | Number of files encrypted | `33` |
| 4 | Name of the process the unpacked executable runs as | `PROGRAM` |
| 5 | XOR key for encrypted strings | `daV324982S3bh2` |
| 6 | Encryption used by the packer | `AES-256-CBC` |
| 7 | Encryption key and IV for the packer | `a5f41376d435dc6c61ef9ddf2c4a9543c7d68ec746e690fe391bf1604362742f:95e61ead02c32dab646478048203fd0b` |
| 8 | Name of the memory fd used by the packer | `test` |
| 9 | Target directory for the ransomware | `/mnt/c/Users` |
| 10 | Compression library used to compress the packed binary | `zlib` |
| 11 | File the binary checks to detect a debugger | `/proc/self/status` |
| 12 | Exception the binary raises | `SIGSEGV` |
| 13 | Extension not targeted from the list | `.exe` |
| 14 | Compiler used to create the malware | `GCC` |
| 15 | String printed when a debugger is detected | `*******DEBUGGED********` |
| 16 | Contents of the `.comment` section | `GCC: (Debian 10.2.1-6) 10.2.1 20210110` |
| 17 | Extension ransomware renames files to | `.31337` |
| 18 | Bitcoin address in the ransom note | `16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe` |
| 19 | String the binary looks for when checking for a debugger | `TracerPid` |
| 20 | Handle of the hacker who sold the malware strain | `blitztide` |
| 21 | System call used to list files in targeted directories | `getdents64` |
| 22 | System call used to delete the original files | `unlink` |

## Artifact and extraction

`safecracker.zip` is a ~1.5 GB password-protected archive. `7z` with the Sherlock password `hacktheblue` extracts `DANGER.txt` and `WinServer-Collection.zip` (1,530,559,781 bytes). `DANGER.txt` supplies the nested password `*HA1Ty1sLQEq`. The inner zip expands to roughly 10 GB:

```bash
mkdir safe && cd safe
7z x -p'hacktheblue' ~/Downloads/safecracker.zip
7z x -p'*HA1Ty1sLQEq' WinServer-Collection.zip
find WinServer-Collection -maxdepth 3 -type d
```

```text
WinServer-Collection/
  collection_context.json                    Velociraptor session F.CI9FFD0A7CL7K
  results/                                   KAPE JSON result metadata (784 uploaded files)
  uploads/PhysicalMemory.raw                 9,663,676,416 bytes (9 GB)
  uploads/auto/C%3A/...                      KAPE-collected files (URL-encoded paths)
  uploads/ntfs/\\.\C%3A/$MFT                 226,492,416 bytes (221,184 entries)
  uploads/ntfs/\\.\C%3A/$Extend/$UsnJrnl:$J  25,952,256 bytes
  ...
```

All work below is static analysis of the recovered files; the sample was never executed.

### Initial triage findings

Under the collected `C:` drive the obvious ransomware artefacts are in the Administrator profile:

```text
C:\Users\Administrator\Downloads\MsMpEng.exe          4,301,472 bytes  ELF 64-bit LSB PIE, stripped
C:\Users\Administrator\Downloads\Sysmon.zip.note                 336 bytes
C:\Users\Administrator\Downloads\Sysmon.zip.31337          5,097,152 bytes
C:\Users\Administrator\Backups\updates.zip.note                  336 bytes
C:\Users\Administrator\Backups\updates.zip.31337          24,510,912 bytes
C:\Users\Administrator\Backups\sales-pitch.mp4.note              336 bytes
C:\Users\Administrator\Backups\sales-pitch.mp4.31337      53,017,920 bytes
```

`MsMpEng.exe` is **not** Microsoft Defender: `file` reports an ELF 64-bit PIE executable for GNU/Linux, MD5 `5d2e812bf4dd236a6f6c14b6eb234db1`, SHA-256 `6b091a4a56a66f858d4c75eb72e16e87169526873147fc78cc4dc261d4cac000`. It would be executed by the Ubuntu WSL instance on the server.

## 1. Initial access and privilege escalation (Tasks 1–2)

The contractor profile's PowerShell ReadLine history is at:

```text
uploads/auto/C%3A/Users/contractor01/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt
```

```powershell
ubuntu
whoami
net user
net group
net groups
cd ../../
cd .\Users\contractor01\Contacts\
ls
cd .\PSTools\
ls
.\PsExec64.exe -s -i cmd.exe
```

The session belongs to **`contractor01`**, the contractor domain account used for initial access. The administrator's own PowerShell history contains only benign setup commands (Chocolatey, Firefox, FileZilla, WSL installation), so it is not the initial-access account. The `ubuntu` command also explains how an ELF came to run on this Windows server: through WSL.

`contractor01` browsed to `C:\Users\contractor01\Contacts\PSTools\` (Sysinternals PsTools extracted there; MFT entries 90981/90989 confirm `PsExec.exe` and `PsExec64.exe`) and ran:

```cmd
.\PsExec64.exe -s -i cmd.exe
```

`-s` runs the process as the local **SYSTEM** account and `-i` makes it interactive, giving the attacker a SYSTEM command shell from the compromised contractor account.

- **Task 1:** `contractor01`
- **Task 2:** `.\PsExec64.exe -s -i cmd.exe`

## 2. Counting encrypted files from `$MFT` (Task 3)

The uploaded `auto` set contains only three large `.31337` files, but that is **not** the full count — KAPE's file targets did not upload every small encrypted icon. The `$MFT` collected from the volume records every file. Parse it offline with the Python `mft` library:

```python
import mft
p = mft.PyMftParser("$MFT", skip_errors=True)
enc = [e for e in p.entries() if not e.is_dir and e.full_path.lower().endswith(".31337")]
print(len(enc), sum(1 for e in enc if e.is_allocated))
```

Result: **33** entries ending in `.31337`, all allocated. There are also **33** allocated `.note` files of 336 bytes each — one ransom note per encrypted file.

| Location | Encrypted files |
|---|---|
| `C:\Users\Administrator\AppData\Local\FileZilla\default_*.png.31337` | 25 FileZilla UI icons (`.png`) |
| `C:\Users\Administrator\AppData\Local\Temp\chocolatey\chocoInstall\chocolatey.zip.31337` | 1 |
| `C:\Users\Administrator\Backups\` | 2 (`updates.zip`, `sales-pitch.mp4`) |
| `C:\Users\Administrator\Downloads\` | 1 (`Sysmon.zip`) |
| `C:\Users\contractor01\AppData\Roaming\Microsoft\Windows\Themes\CachedFiles\` | 1 (`CachedImage_1600_1200_POS4.jpg`) |
| `C:\Users\contractor01\Contacts\` | 1 (`PSTools.zip`) |
| **Total** | **33** |

- **Task 3:** `33`

## 3. Unpacking the outer ELF (Tasks 4–8, 10, 14, 16)

### 3.1 Compiler metadata (Tasks 14 and 16)

The outer sample has normal GCC section names and is dynamically linked only against `libdl.so.2` and `libc.so.6` (the OpenSSL crypto code is linked into the ELF). Its `.comment` section holds the classic GCC ident string:

```text
$ readelf -p .comment MsMpEng.exe       # conceptually; pyelftools .get_section_by_name('.comment').data()
GCC: (Debian 10.2.1-6) 10.2.1 20210110
```

- **Task 14:** `GCC` (the compiler is GCC; the platform stores it as `gcc`)
- **Task 16:** `GCC: (Debian 10.2.1-6) 10.2.1 20210110`

### 3.2 `main` at `0x3a50a` — AES, zlib and memfd

The ELF entry at `0x3a1a0` is the standard `_start` that passes `main = 0x3a50a` to `__libc_start_main`. `main` is a compact custom packer stub:

```c
buf1 = malloc(*(uint32_t *)0x418ee0);      // 0x18fb40 bytes (1,637,184)
buf2 = malloc(0x36d920);                   // 3,595,552 bytes output capacity
plain_len = decrypt_blob(0x2893a0, buf1, *(uint32_t *)0x418ee0);   // AES-256-CBC
if (plain_len < 0) exit(-1);
fd = memfd_create("test", 1);              // MFD_CLOEXEC
write(fd, buf2, inflate_zlib(buf1, plain_len, buf2, 0x36d920));
free(buf2);
sprintf(path, "/proc/self/fd/%i", fd);
execl(path, "PROGRAM", NULL);
```

The encrypted blob lives in `.data` at virtual address `0x2893a0` (file offset `0x2883a0`) and is 0x18fb40 bytes. The first worker (`0x3a29b`) is an OpenSSL EVP decrypt:

1. `malloc(0x20)` for the key and `malloc(0x10)` for the IV;
2. two helper calls parse hex strings into those buffers;
3. `EVP_CIPHER_CTX_new` → `EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv)`;
4. `EVP_DecryptUpdate` + `EVP_DecryptFinal_ex` over the `.data` blob.

The cipher is 32-byte key + 16-byte IV, i.e. **AES-256-CBC**. The ASCII-hex key and IV are stored in `.rodata` at `0x1db008` and `0x1db050`:

```text
key = a5f41376d435dc6c61ef9ddf2c4a9543c7d68ec746e690fe391bf1604362742f
iv  = 95e61ead02c32dab646478048203fd0b
```

Reproduce the first layer:

```bash
dd if=MsMpEng.exe of=packed.enc bs=1 skip=$((0x2883a0)) count=$((0x18fb40))
K=a5f41376d435dc6c61ef9ddf2c4a9543c7d68ec746e690fe391bf1604362742f
IV=95e61ead02c32dab646478048203fd0b
openssl enc -aes-256-cbc -d -K "$K" -iv "$IV" -in packed.enc -out layer1.zlib
```

The result is 1,637,173 bytes starting with `78 9c` — a zlib stream.

- **Task 6:** `AES-256-CBC`
- **Task 7:** `a5f41376d435dc6c61ef9ddf2c4a9543c7d68ec746e690fe391bf1604362742f:95e61ead02c32dab646478048203fd0b` (format `KEY:IV`)

The second worker (`0x3a3cb`) is zlib decompression: it calls `inflateInit2_(&strm, 47, "1.2.13", sizeof(z_stream))` (windowBits `0x2f` = 15 + 32 auto-detect zlib/gzip), `inflate`, and `inflateEnd`. The rodata around it contains zlib's `1.2.13` version banner. Decompress with Python:

```python
import zlib
raw = zlib.decompress(open("layer1.zlib", "rb").read(), 47)
open("unpacked.bin", "wb").write(raw)      # 3,594,528 bytes, starts 7f 45 4c 46
```

The uncompressed output is another x86-64 PIE ELF (`unpacked.bin`, 3,594,528 bytes, BuildID `02dbb3e4159827041282eeb0b88b6cfe5e2821a5`). Its header fits the 0x36d920 output buffer.

- **Task 10:** `zlib`

Finally `main` creates an anonymous memory file with `memfd_create("test", MFD_CLOEXEC)` and writes the unpacked ELF into it. It builds the string `/proc/self/fd/%i` and calls `execl(path, "PROGRAM", NULL)`: the kernel executes the memfd through the `/proc/self/fd` magic link, and the process argv[0]/name is **`PROGRAM`**.

- **Task 8:** `test`
- **Task 4:** `PROGRAM`

## 4. Inside the unpacked ransomware

`unpacked.bin` is a stripped x86-64 PIE, 3,594,528 bytes, needing `libdl.so.2`, `libpthread.so.0`, `libc.so.6`; libcurl, OpenSSL and zlib are compiled in statically (visible from their embedded strings). The custom malware logic is a small cluster of functions just before the linked libraries, around virtual addresses `0x4a1be`–`0x4b700`; `main` is at `0x4a1be`. Both ELFs retain the same `.comment`: `GCC: (Debian 10.2.1-6) 10.2.1 20210110`. OpenSSL/libcurl compile-time paths inside the binary point to `/home/blitztide/Projects/Payloads/LockPick3.0/...`, exposing the author's handle.

### 4.1 Anti-debugging: `/proc/self/status`, `TracerPid`, and `SIGSEGV` (Tasks 11, 12, 15, 19)

The very first call in `main` is the anti-debug routine at `0x4add8`. It calls `0x4ad2c`, which opens **`/proc/self/status`** with `fopen`, reads lines with `fgets`, searches each for the substring **`TracerPid`** with `strstr`, splits on `:` using `strtok_r` and converts the value with `atoi`:

```c
FILE *f = fopen("/proc/self/status", "r");
while (fgets(line, 0x3de, f))
    if ((p = strstr(line, "TracerPid")) != NULL) {
        strtok_r(p, ":", &save);
        return atoi(strtok_r(NULL, ":", &save));
    }
```

A non-zero `TracerPid` means a tracing debugger (gdb/strace/ltrace) is attached to the process. In that case the binary executes `puts("*******DEBUGGED********")`. When `TracerPid == 0` it installs a `SIGSEGV` handler with `sigaction(0xb, ...)` pointing at `0x4acfe`. The handler simply re-reads the signal disposition via `sigaction(SIGSEGV, NULL, &old)` and returns (calling `_exit(1)` only if `sigaction` itself fails), so the process survives deliberate faults.

Throughout the custom code the ransomware then executes `raise(0xb)` (`raise(11)` = **`SIGSEGV`**) inside its loops — before printing each dot of its fake `Checking uri: %s .......... [SUCCESS]` progress, while walking the file list, and around file handling. With no debugger the installed handler catches `SIGSEGV` and execution continues; a debugger that intercepts the signal changes the flow. The visible string printed on detection is exactly 7 asterisks + `DEBUGGED` + 8 asterisks:

```text
*******DEBUGGED********
```

- **Task 11:** `/proc/self/status`
- **Task 12:** `SIGSEGV`
- **Task 15:** `*******DEBUGGED********`
- **Task 19:** `TracerPid`

### 4.2 XOR-obfuscated extension list (Tasks 5, 13, 17)

At `.data` virtual address `0x368484` sits a 32-bit count (`0x0e` = 14). Starting at `0x3684a0` are fourteen 8-byte slots, each holding a short null-terminated XOR-encrypted extension. The decoder at `0x4ac61` loops through them, XORing each byte with the repeating 14-byte key **`daV324982S3bh2`**:

```python
key = b"daV324982S3bh2"
raws = [bytes.fromhex(h) for h in [
 "4a11325500000000","4a0539504a000000","4a11264700000000","4a1126474a000000",
 "4a05395000000000","4a1b3f4300000000","4a0b265400000000","4a11385400000000",
 "4a063f5500000000","4a0c260000000000","4a0c260700000000","4a0c394500000000",
 "4a1537411c534300","4a15374100000000"]]
for r in raws:
    s = r.split(b"\0")[0]
    print(bytes(c ^ key[i % len(key)] for i, c in enumerate(s)).decode())
```

```text
.pdf  .docx  .ppt  .pptx  .doc  .zip  .jpg  .png  .gif  .mp  .mp4  .mov  .tar.gz  .tar
```

The matcher uses `strstr(full_path, decrypted_extension)`. That single-character-short entry **`.mp`** is deliberate: it matches `.mp3` as well as `.mp4` (and anything else containing `.mp`), so among the Task 13 choices `.mp3` *is* effectively caught even though it is not a standalone entry. `.exe` is absent and is the one extension not targeted.

- **Task 5:** `daV324982S3bh2`
- **Task 13:** `.exe`

### 4.3 Target directory, listing and deletion syscalls (Tasks 9, 21, 22)

`main` loads the literal string **`/mnt/c/Users`** from `.rodata` (`0x2d3f49`) and passes it, together with a linked-list head on the stack, to the recursive function at `0x4ac39`. The path is the WSL mount of the Windows `C:\Users` directory, which is why the Linux ELF can encrypt Windows user profiles.

The walker calls `opendir(path)` and loops `readdir(dir)`; for `d_type == DT_DIR` (4) it recurses unless the name is `.` or `..`; for `d_type == DT_REG` (8) it calls the XOR extension matcher and appends matches to the linked list. Glibc implements `readdir()` on 64-bit Linux with the **`getdents64`** system call. The encrypted file list is then processed by `0x4a5c1`; after writing the `.31337` and `.note` outputs it removes the original with `remove(original_path)`, which glibc issues as the **`unlink`** system call (on error it prints `Failed to delete original file`).

- **Task 9:** `/mnt/c/Users`
- **Task 21:** `getdents64`
- **Task 22:** `unlink`

### 4.4 Encryption loop, `.31337`, `.note` and the Bitcoin address (Tasks 17–18)

The processing routine at `0x4a5c1` walks the linked list of matched files. For each original path it builds two new names with `snprintf`:

```c
snprintf(out_path,  0x100, "%s.31337", original_path);
snprintf(note_path, 0x100, "%s.note",  original_path);
```

It opens the original read-only, creates `original.31337`, reads the plaintext in `0x100`-byte blocks, and writes each encrypted block out (calling the crypto routines at `0x4a47d`/`0x4a523`, which use OpenSSL EVP contexts; the SIGSEGV handler lets the deliberate `raise(0xb)` calls pass). It then creates `original.note` (336 bytes), writes an encrypted/encoded copy of the ransom note into it, closes everything and deletes the original. The original file name is therefore replaced by `<name>.31337` and `<name>.note`.

- **Task 17:** `.31337`

The `.note` files recovered from `Administrator\Downloads` and `Administrator\Backups` are identical 336-byte notes:

```text
You have been hacked by Cybergang31337

Please can you deposit $200,000 in BTC to the following address:
-   16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe

Once you have done so please email: decryption@cybergang31337.hacker
indicating your source BTC address and we will confirm and release decryption keys.

Regards
	-Cybergang31337
```

- **Task 18:** `16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe`

### 4.5 The malware author's handle (Task 20)

The ransom is signed **Cybergang31337**, but that is the crew operating the ransomware. The binary itself was built by a different developer from whom the strain was obtained. Embedded throughout the statically linked OpenSSL and libcurl components are build-time absolute paths such as:

```text
/home/blitztide/Projects/Payloads/LockPick3.0/lib/ssl
/home/blitztide/Projects/Payloads/LockPick3.0/lib/ssl/cert.pem
OPENSSLDIR: "/home/blitztide/Projects/Payloads/LockPick3.0/lib/ssl"
ENGINESDIR: "/home/blitztide/Projects/Payloads/LockPick3.0/lib/ssl/lib/engines-1.1"
```

The developer's home directory and project name (`LockPick3.0`) survive inside the binary. The hacker handle is **`blitztide`** — the same alias also visible in the surrounding memory image where the module was loaded.

- **Task 20:** `blitztide`

## End-to-end attack chain

```text
contractor01 account (domain contractor) --- PowerShell history: ubuntu, whoami, net user/group
  |
  +-- C:\Users\contractor01\Contacts\PSTools\PsExec64.exe -s -i cmd.exe
  |     -> interactive cmd.exe as NT AUTHORITY\SYSTEM                    [Tasks 1-2]
  |
  +-- drops C:\Users\Administrator\Downloads\MsMpEng.exe (really Linux ELF)
        run inside WSL Ubuntu
          |
          +-- outer packer main @0x3a50a                                  [Tasks 14,16: GCC Debian 10.2.1]
                AES-256-CBC decrypt .data @0x2893a0, len 0x18fb40       [Tasks 6-7: key:iv in rodata]
                key a5f4...742f  iv 95e61ead...fd0b
                zlib inflateInit2_(windowBits=47)                       [Task 10]
                -> 3,594,528-byte inner ELF
                memfd_create("test", MFD_CLOEXEC)                       [Task 8]
                write(fd, inner_elf); execl("/proc/self/fd/<fd>","PROGRAM",NULL) [Task 4]
                      |
                      +-- inner ransomware runs as PROGRAM
                            anti-debug: /proc/self/status -> TracerPid   [Tasks 11,19]
                              traced -> puts("*******DEBUGGED********")  [Task 15]
                              clean  -> sigaction(SIGSEGV, handler); raise(11) [Task 12]
                            XOR key daV324982S3bh2 -> .pdf .docx .ppt .pptx .doc
                              .zip .jpg .png .gif .mp .mp4 .mov .tar.gz .tar  [Task 5]
                            recurse /mnt/c/Users via opendir/readdir -> getdents64 [Tasks 9,21]
                            for each of 33 matching files:                  [Task 3]
                              encrypt -> <name>.31337                       [Task 17]
                              write 336-byte <name>.note with BTC 16ftSEQ4ctQFDtVZiUBusQUjRrGhM3JYwe [Task 18]
                              remove(original) -> unlink                    [Task 22]
                            handle in build paths: blitztide               [Task 20]
```

## Defensive takeaways

- **Audit contractor accounts and privileged admin tooling.** `PsExec64.exe -s -i cmd.exe` from a user-writable `Contacts\PSTools` folder is a clear escalation indicator; restrict interactive logons for contractors, remove SeDebug/administrative rights, and alert on PsExec service creation and SYSTEM shells.
- **WSL is an execution path on Windows servers.** Attackers can drop ELF binaries onto `C:\` and run them through `wsl.exe`/Ubuntu; `MsMpEng.exe` in a user Downloads folder is not the Defender service. Monitor for `wsl`, `ubuntu`, `bash`, `memfd_create` and `/proc/self/fd` execution in EDR and Sysmon process creation.
- **Detect memfd execution.** A process executing an anonymous file via `/proc/self/fd/<n>` has no on-disk image; memory forensics or eBPF/auditd rules (execve from memfd) are needed to observe it. The argv[0] here is the generic `PROGRAM`.
- **Static unpacking beats running the sample.** The outer ELF exposes everything needed: `.comment` compiler tag, AES key/IV in `.rodata`, an OpenSSL EVP decrypt loop, a zlib stream and `memfd_create`/`execl`. Decrypt with `openssl enc -aes-256-cbc`, inflate with zlib `windowBits=47`, and analyse the resulting ELF without detonation.
- **Hunt for `.31337` and `.note` pairs, including tiny files.** KAPE's uploaded artefact list showed only three large encrypted files; the `$MFT` revealed the true impact of 33 files, including 25 FileZilla PNG icons. Always validate impact counts against filesystem metadata rather than just collected file listings.
- **Back up and monitor `/mnt/c/Users` from the Linux side too.** WSL processes have broad access to the Windows user profiles; EDR coverage that only sees Windows PE execution will miss a Linux ransomware ELF encrypting `C:\Users`.
- **Use the leaked metadata.** Build paths (`/home/blitztide/Projects/Payloads/LockPick3.0`), hard-coded XOR keys (`daV324982S3bh2`), fixed `.31337` extensions, the `*******DEBUGGED********` marker and the `PROGRAM` memfd argv are high-fidelity IOCs/YARA candidates for this ransomware family.

## References

- HackTheBox — Safecracker Sherlock: <https://app.hackthebox.com/sherlocks/Safecracker>
- Linux `memfd_create(2)`: <https://man7.org/linux/man-pages/man2/memfd_create.2.html>
- Linux `getdents64(2)` / `unlink(2)`: <https://man7.org/linux/man-pages/man2/getdents.2.html>, <https://man7.org/linux/man-pages/man2/unlink.2.html>
- zlib manual — `inflateInit2` (windowBits +32 auto-detection): <https://zlib.net/manual.html>
- OpenSSL `EVP_EncryptInit` / AES-256-CBC: <https://docs.openssl.org/master/man3/EVP_EncryptInit/>
