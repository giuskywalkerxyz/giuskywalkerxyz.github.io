---
title: "HackTheBox — ReactOOPS (Challenge)"
machine: "ReactOOPS"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Very Easy Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "ReactOOPS — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-reactoops-scripts.zip", "size": 1072, "files": ["challenge-reactoops-scripts/1081-reactoops.solve.py"], "url": "/writeups/challenge-reactoops/challenge-reactoops-scripts.zip"}]
draft: false
---

- **Challenge:** ReactOOPS (HTB ID 1081) · **Category:** Web · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:10 BRT · **EXP:** 100

**TL;DR** A Very Easy web challenge against a Next.js / React Server Components app (React2Shell, CVE-2025-55182).

## Summary
A Very Easy web challenge against a Next.js / React Server Components app (React2Shell, CVE-2025-55182).

## Recon & exploit
- Identified the Next.js server and its Server Action endpoint (`Next-Action` header).
- Sent a crafted multipart RSC payload that walks the prototype chain (`$1:__proto__:then`, `$1:constructor:constructor`) and reaches `process.mainModule.require('child_process').execSync`.
- Executed `cat /app/flag.txt` and read the output reflected in the action response.

## Flag
`HTB{jus7_1n_c4s3_y0u_m1ss3d_r34ct2sh3ll___cr1t1c4l_un4uth3nt1c4t3d_RCE_1n_R34ct___CVE-2025-55182}`

## Verification

Flag accepted by HTB (saved in `results/web_easy_medium.json`).

## Solve script

See [`1081-reactoops.solve.py`](1081-reactoops.solve.py).
