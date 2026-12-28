---
title: "HackTheBox — NeuroSync (Challenge)"
machine: "NeuroSync"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Hard"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Hard Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "NeuroSync — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-neurosync-scripts.zip", "size": 1216, "files": ["challenge-neurosync-scripts/880-neurosync.solve.py"], "url": "/writeups/challenge-neurosync/challenge-neurosync-scripts.zip"}]
draft: false
---

- **Challenge:** NeuroSync (HTB ID 880) · **Category:** Web · **Difficulty:** Hard · **Solved:** 2026-12-24 18:24 BRT · **EXP:** 400

**TL;DR** A Hard web challenge: NeuroSync BCI control panel behind Next.js middleware, with an internal analytics service and Redis-backed device commands.

## Summary
A Hard web challenge: NeuroSync BCI control panel behind Next.js middleware, with an internal analytics service and Redis-backed device commands.

## Recon & exploit
- Bypassed Next.js middleware auth with `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` (CVE-2025-29927).
- Used `PUT /api/bci/analytics` to set a `sourceUrl`, and `GET /api/bci/analytics` to fetch it — an SSRF primitive.
- Read `/tmp/secret.key` through the local logs endpoint with path traversal, signed an `OS_EXEC|base64(cmd)|hmac` command, and pushed it to Redis `bci_commands` via a `gopher://` URL.
- The device executed the command (`cat /flag*.txt > /var/log/flagout`) and the flag was read back through the logs traversal.

## Flag
`HTB{0n3_st3p_cl0s3r_t0_cyb3rpunk}`

## Verification

Flag accepted by HTB (saved in `results/web_hard_insane_secure.json`).

## Solve script

See [`880-neurosync.solve.py`](880-neurosync.solve.py).
