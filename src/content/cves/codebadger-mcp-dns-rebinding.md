---
title: "DNS rebinding in codebadger (MCP) via missing Host/Origin validation"
cve: "CVE-pending"
ghsa: "GHSA-2crx-xvj7-vfvw"
vendor: "QCRI"
product: "codebadger"
cwe: ["CWE-350", "CWE-346"]
cvss: "5.3"
severity: "Medium"
status: "published"
credited: true
date: 2026-11-26
tags: ["mcp", "dns-rebinding", "fastmcp", "local-service", "cwe-350"]
summary: "The codebadger MCP server (FastMCP over HTTP) didn't validate the Host/Origin header, so a web page the user visited could use DNS rebinding to reach the locally-bound server and invoke its tools. Fixed in 0.9.1-beta by enabling FastMCP host_origin_protection plus an MCP_ALLOWED_HOSTS allowlist."
advisoryUrl: "https://github.com/qcri/codebadger/security/advisories/GHSA-2crx-xvj7-vfvw"
draft: false
---

> `giuskywalker@death-star:~$ cat ./disclosures/codebadger-mcp-dns-rebinding.md`

## TL;DR

`codebadger` exposes its MCP server over HTTP (FastMCP) bound to localhost, but it
**didn't validate the `Host`/`Origin` header**. That makes it reachable by **DNS
rebinding**: a page the user visits rebinds its hostname to loopback and then
calls the server's tools as if same-origin.

## The bug

A localhost bind is not an access control. Without a `Host`/`Origin` check, the
browser will happily send requests to `127.0.0.1` on behalf of an attacker page
once DNS rebinding collapses the origin boundary — so the MCP tool surface is
exposed to arbitrary websites.

## Impact

Any site the user browses while the server runs can reach it and invoke its tools.
Rated **Medium (5.3)** — the exposed surface here is narrower than a full
code-execution or browser-control primitive, but the tenant boundary is gone.

## Fix

Fixed in **0.9.1-beta** (affected: `0.9.0-beta` / `@a113f2b`) by turning on
FastMCP's **`host_origin_protection`** and adding an **`MCP_ALLOWED_HOSTS`**
allowlist. Verified in the lab: `421` for rebinding, `403` for cross-site
`Origin`, local clients still work.

## Timeline

- Reported through GitHub Private Vulnerability Reporting; maintainer confirmed
  and fixed.
- **GHSA-2crx-xvj7-vfvw** published 2026-11-26, finder credited. CVE requested,
  number pending.

> *Responsible disclosure throughout. Proven on a local lab instance I controlled end to end.*
