---
title: "HackTheBox — GhostDoc (Challenge)"
machine: "GhostDoc"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Medium"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Medium Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "GhostDoc — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-ghostdoc-scripts.zip", "size": 789, "files": ["challenge-ghostdoc-scripts/1970-ghostdoc.solve.py"], "url": "/writeups/challenge-ghostdoc/challenge-ghostdoc-scripts.zip"}]
draft: false
---

- **Challenge:** GhostDoc (HTB ID 1970) · **Category:** Web · **Difficulty:** Medium · **Solved:** 2026-12-24 18:10 BRT · **EXP:** 300

**TL;DR** A Medium web challenge: GhostDoc, an internal DokuWiki with anonymous media uploads and Ghostscript-based preview thumbnails.

## Summary
A Medium web challenge: GhostDoc, an internal DokuWiki with anonymous media uploads and Ghostscript-based preview thumbnails.

## Recon & exploit
- Confirmed DokuWiki and anonymous media upload (`doku.php?...&do=media`).
- Uploaded a malicious PostScript file (`payload.ps`) that executes a shell command when Ghostscript renders the preview, writing the flag to a web-readable path.
- Triggered `preview.php?id=payload.ps` and fetched `/flagout` to read the result.

## Flag
`HTB{a9991f04d42db4013429af4f724d0b75}`

## Verification

Flag accepted by HTB (saved in `results/web_easy_medium.json`).

## Solve script

See [`1970-ghostdoc.solve.py`](1970-ghostdoc.solve.py).
