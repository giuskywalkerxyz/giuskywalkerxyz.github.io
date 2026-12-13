---
title: "Any website can drive the user's Chrome in browserctl-mcp (permissive CORS + CDP)"
cve: "CVE-pending"
ghsa: "GHSA-pp29-g84f-8jvq"
vendor: "nguyenvanhuy0612"
product: "browserctl-mcp"
cwe: ["CWE-346", "CWE-942"]
cvss: "9.3"
severity: "Critical"
status: "published"
credited: true
date: 2026-11-25
tags: ["mcp", "cors", "cdp", "chrome", "local-service", "cwe-346"]
summary: "The local control server returned Access-Control-Allow-Origin: * and accepted simple POST requests (text/plain, no preflight), and its /cdp WebSocket had the same gap — so any website the victim visited could drive their real Chrome over the DevTools Protocol and exfiltrate cookies and session data."
advisoryUrl: "https://github.com/nguyenvanhuy0612/browserctl/security/advisories/GHSA-pp29-g84f-8jvq"
draft: false
---

> `giuskywalker@death-star:~$ cat ./disclosures/browserctl-mcp-cors-cdp.md`

## TL;DR

`browserctl-mcp` runs a local server that controls the user's real Chrome through
the DevTools Protocol. It answered with **`Access-Control-Allow-Origin: *`** and
accepted **simple `POST` requests** (`text/plain`, no preflight), and its
WebSocket endpoint `/cdp?session=` shared the same gap. The result: **any website
the victim is browsing** can reach the server cross-origin and drive their actual
Chrome — reading pages, and in the lab **exfiltrating cookies**.

## The bug

- `ACAO: *` plus acceptance of CORS *simple requests* means no preflight ever
  gates the call, so a cross-origin page's `fetch` reaches the control server.
- The server bridges straight to CDP, so full browser control is exposed, not a
  narrow API. The `/cdp?session=` WebSocket had no origin check either.

## Impact

Visiting a malicious page while the tool is running is enough for that page to
puppeteer the victim's logged-in Chrome — read authenticated pages, steal
cookies/session tokens, act as the user. Rated **Critical (9.3)**.

## Fix

Fixed in **browserctl-mcp 1.0.3** (≤ 1.0.2 affected, deprecated on npm): a `Host`
allowlist, rejection of `Origin` (including `null`) except on `/health`,
`/extension` restricted to `chrome-extension://`, removal of `ACAO: *`, and the
same origin checks on the `/cdp` WebSocket. A bearer token, local-SSRF hardening
and required `Content-Type` remain documented known limitations.

## Timeline

- Reported by e-mail (PVR was off at the time); maintainer confirmed and
  reproduced, accepted a 90-day window.
- Fix shipped in 1.0.3, retested in the lab (attack closed).
- **GHSA-pp29-g84f-8jvq** published 2026-11-25, credited to *Giulliano Amaral
  (giullianoamaral.com)*. CVE requested, number pending.

> *Responsible disclosure throughout. Cookie exfiltration was demonstrated only against a lab browser I controlled.*
