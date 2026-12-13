---
title: "Unauthenticated RCE in codeql-development-mcp-server via DNS rebinding"
cve: "CVE-pending"
ghsa: "GHSA-8xv3-m587-c5xw"
vendor: "GitHub Advanced Security"
product: "codeql-development-mcp-server"
cwe: ["CWE-346", "CWE-78"]
cvss: "7.5"
severity: "High"
status: "published"
credited: true
date: 2026-11-25
tags: ["mcp", "dns-rebinding", "cors", "rce", "local-service", "cwe-346"]
summary: "In HTTP mode the MCP server enabled CORS with no Host-header validation, so a malicious web page could reach the locally-bound server through DNS rebinding and invoke codeql_database_create with an attacker-controlled --command — remote code execution on the developer's machine."
advisoryUrl: "https://github.com/advanced-security/codeql-development-mcp-server/security/advisories/GHSA-8xv3-m587-c5xw"
draft: false
---

> `giuskywalker@death-star:~$ cat ./disclosures/codeql-development-mcp-rce.md`

## TL;DR

The `codeql-development-mcp-server`, when run in HTTP mode, served its endpoints
with permissive CORS and **no `Host` header check**. A locally-bound developer
tool with no origin validation is reachable from the browser via **DNS
rebinding**: a page the developer merely visits rebinds its hostname to
`127.0.0.1`, then speaks to the MCP server directly. One of the exposed tools,
`codeql_database_create`, takes a `--command` argument — so the attacker's page
runs **arbitrary commands** on the developer's machine.

## The bug

- HTTP mode wrapped responses with `cors()` but validated neither `Origin` nor
  `Host`, so once DNS rebinding points the attacker's hostname at loopback, the
  browser's same-origin assumptions no longer protect the server.
- The `codeql_database_create` tool accepts a `--command` parameter intended for
  legitimate build commands. Reachable cross-origin, it becomes a code-execution
  primitive.

## Impact

Any website the developer visits while the server is running can execute commands
in their local context. Rated **High (7.5)**; the practical bar is `AC:H` — the
attacker's session has to be established before the legitimate client's, and
Chrome's Local Network Access prompt adds friction — but the outcome is full RCE.

## Fix

Fixed in **2.27.4-next.2** and **≥ 2.27.5** by validating the `Host` header /
origin so rebinding requests are rejected. Versions **≤ 2.27.4** are affected.

## Timeline

- Reported via GitHub Private Vulnerability Reporting; fix reviewed and retested
  (all attack cases → `403`).
- **GHSA-8xv3-m587-c5xw** published 2026-11-25, finder credited. CVE requested,
  number pending.

> *Responsible disclosure throughout. Everything was proven on a local lab instance I controlled end to end.*
