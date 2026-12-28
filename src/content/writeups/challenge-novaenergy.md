---
title: "HackTheBox — NovaEnergy (Challenge)"
machine: "NovaEnergy"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Easy"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Easy Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "NovaEnergy — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-novaenergy-scripts.zip", "size": 722, "files": ["challenge-novaenergy-scripts/966-novaenergy.solve.py"], "url": "/writeups/challenge-novaenergy/challenge-novaenergy-scripts.zip"}]
draft: false
---

- **Challenge:** NovaEnergy (HTB ID 966) · **Category:** Web · **Difficulty:** Easy · **Solved:** 2026-12-24 18:10 BRT · **EXP:** 200

**TL;DR** An Easy web challenge: NovaEnergy internal file-sharing portal with a weak registration/verification flow.

## Summary
An Easy web challenge: NovaEnergy internal file-sharing portal with a weak registration/verification flow.

## Recon & exploit
- Read the OpenAPI spec at `/api/openapi.json` to map the API.
- Registered a new account with an `@gonuclear.com` email, then called `POST /api/userDetails` with the email — it returned the `verifyToken`.
- Verified the email with `POST /api/email-verify`, logged in via `POST /api/login`, and used the bearer token to download `/api/files/5/download`, which returned the flag.

## Flag
`HTB{g00d_j0b_r3g1str4ti0n_byp4s5}`

## Verification

Flag accepted by HTB (saved in `results/web_easy_medium.json`).

## Solve script

See [`966-novaenergy.solve.py`](966-novaenergy.solve.py).
