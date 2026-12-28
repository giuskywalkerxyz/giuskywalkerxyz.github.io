---
title: "HackTheBox — Flag Command (Challenge)"
machine: "Flag Command"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Very Easy Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Flag Command — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-flag-command-scripts.zip", "size": 618, "files": ["challenge-flag-command-scripts/646-flag-command.solve.py"], "url": "/writeups/challenge-flag-command/challenge-flag-command-scripts.zip"}]
draft: false
---

- **Challenge:** Flag Command (HTB ID 646) · **Category:** Web · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:10 BRT · **EXP:** 100

**TL;DR** A Very Easy web challenge: a text-adventure "Dimensional Escape Quest" with a hidden command API.

## Summary
A Very Easy web challenge: a text-adventure "Dimensional Escape Quest" with a hidden command API.

## Recon & exploit
- Enumerated the app and found `/api/options`, which leaks the available commands including a hidden `secret` array.
- Sent the secret command to `POST /api/monitor` as JSON `{"command": "..."}`; the response contained the flag.

## Flag
`HTB{D3v3l0p3r_t00l5_4r3_b35t__t0015_wh4t_d0_y0u_Th1nk??}`

## Verification

Flag accepted by HTB (saved in `results/web_easy_medium.json`).

## Solve script

See [`646-flag-command.solve.py`](646-flag-command.solve.py).
