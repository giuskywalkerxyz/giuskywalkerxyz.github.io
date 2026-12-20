---
title: "HackTheBox — DarkTrust"
machine: "DarkTrust"
image: /machines/darktrust.png
platform: "HackTheBox"
difficulty: "Medium"
os: "Windows Server 2025"
date: "2026-12-12"
tags: ["windows", "server-2025", "iis", "asp.net", "nemesiis", "trustfall", "cve-2026-142748", "cve-2026-88235", "privesc"]
summary: "Unauthenticated NemesIIS (CVE-2026-142748) RCE on classic ASP.NET as a privilege-less service account, WinSCP.ini creds pivot to a domain user, then root via TrustFall (CVE-2026-88235) — an arbitrary file-copy-as-SYSTEM CBS COM bug — reached with a RunasCs interactive logon instead of RDP. Potatoes are dead on Server 2025."
downloads:
  - label: "DarkTrust — PoCs & scripts"
    description: "NemesIIS/TrustFall exploit scripts, RunasCs, patched ppoc.exe and supporting binaries."
    filename: "darktrust-scripts.zip"
    url: "/writeups/darktrust/darktrust-scripts.zip"
    size: 647095
    files:
      - "darktrust-scripts/README.md"
      - "darktrust-scripts/bin/EfsPotato.cs"
      - "darktrust-scripts/bin/RunasCs.exe"
      - "darktrust-scripts/bin/RunasCs.zip"
      - "darktrust-scripts/bin/SharpEfsPotato.exe"
      - "darktrust-scripts/bin/SigmaPotato.exe"
      - "darktrust-scripts/bin/ep.bat"
      - "darktrust-scripts/bin/ep.cs"
      - "darktrust-scripts/bin/epbundle.b64"
      - "darktrust-scripts/bin/epbundle.zip"
      - "darktrust-scripts/bin/g.bat"
      - "darktrust-scripts/bin/g2.bat"
      - "darktrust-scripts/bin/go.bat"
      - "darktrust-scripts/bin/go2.bat"
      - "darktrust-scripts/bin/gp.exe"
      - "darktrust-scripts/bin/poc.exe"
      - "darktrust-scripts/bin/ppoc.exe"
      - "darktrust-scripts/bin/ppz.b64"
      - "darktrust-scripts/bin/ppz.zip"
      - "darktrust-scripts/bin/pz.b64"
      - "darktrust-scripts/bin/pz.zip"
      - "darktrust-scripts/bin/rcs.exe"
      - "darktrust-scripts/bin/rcz.b64"
      - "darktrust-scripts/bin/rcz.zip"
      - "darktrust-scripts/bin/sp.exe"
      - "darktrust-scripts/bin/spbundle.b64"
      - "darktrust-scripts/bin/spbundle.zip"
      - "darktrust-scripts/bin/sr.bat"
      - "darktrust-scripts/bin/tzres.dll"
      - "darktrust-scripts/cve-2026-88235/README.md"
      - "darktrust-scripts/cve-2026-88235/src/poc.c"
      - "darktrust-scripts/cve-2026-88235/src/poc.h"
      - "darktrust-scripts/enum.ps1"
      - "darktrust-scripts/flag.ps1"
      - "darktrust-scripts/fxrun.py"
      - "darktrust-scripts/nemesiis_cmd.py"
      - "darktrust-scripts/nemesiis_exec.py"
      - "darktrust-scripts/poc.py"
      - "darktrust-scripts/privesc-chain.md"
      - "darktrust-scripts/psrun.py"
      - "darktrust-scripts/rcsfinish.py"
      - "darktrust-scripts/rcsrun2.py"
      - "darktrust-scripts/readflag.ps1"
      - "darktrust-scripts/root_chain.py"
      - "darktrust-scripts/spfinish.py"
---

## Overview

```
NemesIIS (CVE-2026-142748) unauth RCE on IIS / classic ASP.NET WebForms → darktrust\svc_web
  (service account, NO SeImpersonate) → WinSCP.ini stored session decrypts to sarah's domain
  password → sarah has no logon session, BUT RunasCs performs a real type-2 (INTERACTIVE) logon
  straight from the session-0 web shell → TrustFall (CVE-2026-88235): the CBS "Session" COM object
  is activatable by INTERACTIVE users and runs inside TiWorker.exe as LocalSystem; its CopyData
  transformer is an arbitrary file copy as SYSTEM → copy Administrator's root.txt to a readable
  path → root. No potato (they're dead on Server 2025), no RDP, no reverse shell.
```

Captured on the live instance:

- **user.txt** (`C:\Users\svc_web\Desktop\user.txt`): `b07314d9e193fb5c8a5d97d88d76fe35`
- **root.txt** (`C:\Users\Administrator\Desktop\root.txt`): `c4ecbaa7c231b695b7c4512b4cee058e`

**DarkTrust** is a Windows Server 2025 box with only **443** (IIS / classic ASP.NET WebForms) and **3389** (RDP) exposed. Foothold is the unauthenticated **NemesIIS** compile-time RCE; the interesting part is root, where the usual `SeImpersonate` → potato path is a **dead end on Server 2025**, and the intended route — **TrustFall (CVE-2026-88235)** — needs an *interactive* user. This writeup shows how to get both root **and** that interactive context without ever touching RDP, driving everything over an inbound-only HTTP channel (target egress to the attacker is firewalled).

## 1. Recon

Full `-p-`: exactly two ports.

- **443/tcp** — IIS 10.0, `X-AspNet-Version: 4.0.30319`, classic **WebForms** (`__VIEWSTATEGEN` present, `customErrors` off → yellow-screen stack traces). A static "DarkTrust Advisory" brochure app (`Default.aspx` + `Index.html`), self-signed cert `CN=DarkTrust`.
- **3389/tcp** — RDP with NLA; NTLM handshake leaks domain **DARKTRUST**, host **DarkTrust**, build **10.0.26100** (Windows Server 2025 / 24H2 family).

Classic ASP.NET on IIS + .NET 4.x is the exact precondition for NemesIIS.

## 2. Foothold — NemesIIS (CVE-2026-142748)

CVE-2026-142748 is a pre-auth RCE in classic ASP.NET on IIS. The `VBCodeGenerator` writes the **physical request path into a `#ExternalSource("…")` directive unescaped**; by abuse of cookieless-session path segments (`/(X(…))/`), legacy `…`-style traversal and a WinSxS `default.aspx`, a crafted URL path gets compiled as attacker-controlled **VB.NET**. Unauthenticated, GET-based.

Confirm, then weaponise against the right WinSxS component for this build (Server 2025 / .NET 4.8.1 x86):

```
WinSxS: x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3
```

Hard-won channel constraints on this host (all measured):

- The injected VB sits in a `Shared Sub New` static constructor; a **fresh 4-hex nonce per request** is required or the compiled page is cached and the ctor never re-runs.
- A literal `/`, `\`, `+`, `|`, `>` or `"` in the injected segment breaks the path (400/hang). Build Windows paths with `Join-Path` / `$env:` / `[IO.Path]::Combine`, VB string literals with the smart-quote pair `“ ”` (an apostrophe is a VB comment), `&` for concat (never `+`).
- The usable path budget is ~600 bytes, so each injected one-liner is tiny.

Pattern that works end-to-end: one request launches `System.Diagnostics.Process.Start("powershell", <arg>)` which writes output to `%TEMP%\<name>`; a second request reads it back into the response body. Execution context:

```
whoami            → darktrust\svc_web
```

Because the attacker-facing egress is blocked (no reverse shell, no `certutil`/`iwr` download), everything from here is **inbound + synchronous**: to stage binaries I append base64url chunks into a `%TEMP%` file through a fixed `AppendAllText(Request.QueryString("d"))` page, then decode on-box.

> Read `user.txt` from `C:\Users\svc_web\Desktop\user.txt` over that same channel.

## 3. Loot — WinSCP credentials → sarah

`svc_web` is a plain service account. The lead is **WinSCP**:

```powershell
Select-String -Path 'C:\Program Files\WinSCP\WinSCP.ini' -Pattern 'Password='
```

WinSCP stores a saved session (`sarah@dc.darktrust.htb`) with the password in its reversible format. Decrypt it with `winscppasswd` / any WinSCP-cipher tool (needs the hostname + username as part of the scheme) to recover **sarah**'s cleartext domain password:

```text
sarah : eHZGymcLkQnN7!
``` It verifies against RDP NLA (`xfreerdp /auth-only` succeeds; a wrong password gives `LOGON_FAILURE`).

## 4. The privesc dead-end — potatoes are gone on Server 2025

The obvious move is `SeImpersonate` → a potato → SYSTEM. Two problems, both worth internalising:

1. **`svc_web` has no `SeImpersonate`.** `whoami /priv` shows only `SeChangeNotifyPrivilege` + `SeIncreaseWorkingSetPrivilege`. So no direct impersonation from the web shell.
2. **The classic potato technique is broken on Server 2025.** GodPotato / SigmaPotato both reach the named-pipe step but report:

   ```
   CurrentUser: NT AUTHORITY\NETWORK SERVICE
   ImpersonationLevel: Identification
   Find System Token: False
   [-] Win32Error: 1314 (ERROR_PRIVILEGE_NOT_HELD)
   ```

   On 24H2 / Server 2025 the RPCSS DCOM coercion yields **NETWORK SERVICE, not SYSTEM** (there's no SYSTEM token to steal from the RPCSS OXID resolver anymore), and without `SeImpersonate` the impersonation can't even exceed *Identification* level.

Conclusion: forget potatoes. The box ships a dedicated Server-2025 LPE — **TrustFall** — and it wants an **interactive** user, which is why sarah's credentials matter.

## 5. An interactive logon without RDP

TrustFall's COM class grants `INTERACTIVE` launch/access (see §6), so we need a token carrying the **INTERACTIVE** SID (S-1-5-4). Every writeup gets this via RDP as sarah. We don't have to.

`CreateProcessWithLogonW` performs a **type-2 (interactive) logon** — exactly what we want. But calling it from the **session-0** IIS worker is the catch: `Start-Process -Credential` *returns a PID* yet the child **never runs** — a service's non-interactive window station denies the new user, so CSRSS kills the process before it executes. (Confirmed: the spawned `cmd` produced no output, ever.)

**RunasCs** solves precisely this: it sets up a window-station/desktop DACL the target user can access, does a real logon (`--logon-type 2` = interactive), and captures stdout. Stage `RunasCs.exe` over the NemesIIS channel into `C:\Users\Public`, then run it *as `svc_web`* — it only needs valid credentials, not any privilege:

```
rcs.exe sarah eHZGymcLkQnN7! "<command>" --logon-type 2 -t 90
```

The command now runs with sarah's **interactive** token.

## 6. Root — TrustFall (CVE-2026-88235)

CVE-2026-88235 ("TrustFall") is an authorization failure in CBS / `TrustedInstaller.exe`. The **Component Based Servicing `Session` COM class** (`ICbsSession10`) is hosted by `TrustedInstaller` as **LocalSystem**, and its launch/access permissions grant **INTERACTIVE** `ActivateLocal` / `Execute`. Any interactive user can therefore:

1. `CoCreateInstance` the class and `Initialize` a fully **caller-supplied** "offline servicing" environment (reference image, file storage — none of it validated);
2. `Install` a caller-written manifest selecting the native **`CopyData`** transformer with arbitrary `SourcePath` / `DestinationPath` / `DestinationName`;
3. `Commit`, at which point `TiWorker.exe` executes the copy **as LocalSystem**.

That's an arbitrary file **copy/move/delete as SYSTEM** (file *and* registry). crisprss's PoC drives the transformers directly: `poc.exe copy --src <s> --dst <d>`. The working copy is the patched `ppoc.exe` in the bundle (the unpatched `poc.exe` keeps the caller-side `GetFileAttributesW` check).

Reversing `TrustedInstaller` / CBS shows exactly where that primitive lives:

<figure>
  <img src="/writeups/darktrust/icbssession10.png" alt="IDA view of the ICbsSession10 CBS Session COM interface" loading="lazy" />
  <figcaption>The CBS <code>ICbsSession10</code> interface recovered in IDA — hosted by <code>TrustedInstaller</code> as LocalSystem, its launch/access ACL grants INTERACTIVE, and <code>CreateExternalTransformerExecutor</code> is the way in.</figcaption>
</figure>

<figure>
  <img src="/writeups/darktrust/create-executor.png" alt="Decompiled CCbsTiSession::CreateExternalTransformerExecutor" loading="lazy" />
  <figcaption><code>CCbsTiSession::CreateExternalTransformerExecutor</code> decompiled — a thin, feature-gated factory that hands the executor COM object back to the caller.</figcaption>
</figure>

<figure>
  <img src="/writeups/darktrust/executor-vtable.png" alt="CCSIExternalTransformerExecutor COM vtable" loading="lazy" />
  <figcaption>The <code>CCSIExternalTransformerExecutor</code> vtable: <code>Initialize</code> → <code>Install</code> → <code>Commit</code>/<code>Uninstall</code> is the transformer lifecycle the PoC drives.</figcaption>
</figure>

<figure>
  <img src="/writeups/darktrust/install-decomp.png" alt="Decompiled CCSIExternalTransformerExecutor::Install" loading="lazy" />
  <figcaption><code>CCSIExternalTransformerExecutor::Install</code> (source: <code>onecore\base\wcp\componentstore\com\externaltransformerexecutor.cpp</code>) only <em>queues</em> the caller's <code>CopyData</code> manifest; the arbitrary copy runs at <code>Commit</code> inside <code>TiWorker</code> as SYSTEM.</figcaption>
</figure>

Two implementation details that cost time:

- **The PoC pre-checks the source with `GetFileAttributesW` as the caller.** sarah can't stat `C:\Users\Administrator\Desktop\root.txt`, so the unpatched PoC bails with *"source does not exist"* before it ever calls the COM object. Patch out that one client-side check and rebuild (mingw: `x86_64-w64-mingw32-gcc -municode poc.c -lole32 -loleaut32 -luuid`) — the actual read happens inside `TiWorker` as SYSTEM, which *can* read it.
- **The PoC builds its scratch/offline-store under the current directory.** Launched by RunasCs the CWD defaults to `System32`, where sarah can't create directories (`CreateDirectoryW(...) failed: 5`). `cd` into a writable dir first.

Putting §5 and §6 together — run entirely over the web shell, no RDP:

```
rcs.exe sarah eHZGymcLkQnN7! \
  "cmd /c cd /d C:\Users\Public && C:\Users\Public\ppoc.exe copy \
   --src C:\Users\Administrator\Desktop\root.txt --dst C:\Users\Public\rt.txt" \
  --logon-type 2 -t 90
```

sarah's interactive token activates the CBS Session object, `TiWorker` (LocalSystem) copies the flag into world-readable `C:\Users\Public\rt.txt`, and `svc_web` reads it back over the NemesIIS channel. **Root:** `c4ecbaa7c231b695b7c4512b4cee058e`.

<figure>
  <video src="/writeups/darktrust/trustfall-lpe.mp4" controls muted loop playsinline preload="metadata"></video>
  <figcaption>TrustFall end to end: an interactive logon as sarah activates the CBS <code>Session</code> object and <code>TiWorker</code> copies <code>root.txt</code> out of the Administrator desktop as SYSTEM.</figcaption>
</figure>

## Lessons

- **Classic ASP.NET on IIS is an unauthenticated RCE surface.** NemesIIS (CVE-2026-142748) compiles the request path as code; patch to .NET 4.8.4813.0+ or move off classic WebForms.
- **Credentials in config files travel.** A WinSCP `WinSCP.ini` saved session is reversible — it bridged a privilege-less service account to an interactive domain user.
- **Potatoes are not a given on Windows Server 2025 / 24H2.** The RPCSS OXID-resolver coercion resolves to NETWORK SERVICE now; `Find System Token: False` / error 1314 is the tell. Know an alternative before you need one.
- **You don't need RDP for an "interactive-only" exploit.** `CreateProcessWithLogonW` is a type-2 logon; RunasCs makes it actually run from a service context and hands you the INTERACTIVE SID that gates COM classes like CBS.
- **An arbitrary-SYSTEM-file-copy primitive doesn't need a shell.** TrustFall's `CopyData` reads the flag as SYSTEM and drops it somewhere you can read — mind the PoC's *caller-side* source check and its scratch-dir CWD.

## References

- CVE-2026-142748 — "NemesIIS", classic ASP.NET `VBCodeGenerator` `#ExternalSource` path-injection RCE (dinosn PoC).
- CVE-2026-88235 — "TrustFall", CBS `Session` COM (`ICbsSession10` `CreateExternalTransformerExecutor`) arbitrary file/registry operations as LocalSystem (crisprss PoC; `CopyData`/`MoveData` transformers).
- RunasCs — `CreateProcessWithLogonW` from a service context with proper window-station setup and logon-type control (antonioCoco).
- GodPotato / SigmaPotato and why the RPCSS DCOM coercion no longer yields SYSTEM on Server 2025 / Windows 11 24H2.
