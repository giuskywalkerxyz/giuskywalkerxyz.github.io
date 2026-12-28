---
title: "HackTheBox — Dark Embargo (Challenge)"
machine: "Dark Embargo"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Medium"
os: "Web"
date: "2026-12-26"
tags: ["challenge", "web"]
summary: "Medium Web challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Dark Embargo — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-dark-embargo-scripts.zip", "size": 5394, "files": ["challenge-dark-embargo-scripts/1926-dark-embargo.solve.py"], "url": "/writeups/challenge-dark-embargo/challenge-dark-embargo-scripts.zip"}]
draft: false
---

- **Challenge:** Dark Embargo (HTB ID 1926) · **Category:** Web · **Difficulty:** Medium · **Solved:** 2026-12-24 18:10 BRT · **EXP:** 300

**TL;DR** A Medium web challenge: Embargo Freight Solutions is in maintenance mode, running PHP 8.4.26 mod_php. The intended path is the PHP 8.4 `session.upload_progress` memory-corruption chain (CVE-2026-109618 / CVE-2026-109619, "PHP2Shell").

## Summary
A Medium web challenge: Embargo Freight Solutions is in maintenance mode, running PHP 8.4.26 mod_php. The intended path is the PHP 8.4 `session.upload_progress` memory-corruption chain (CVE-2026-109618 / CVE-2026-109619, "PHP2Shell").

## Recon & exploit
- `X-Powered-By` identified PHP 8.4.26; no app surface beyond a static brochure page.
- Used the unauthenticated PHP2Shell exploit: saturate the 149/150 Apache prefork children, leak the ZendMM chunk base and libphp base through a large `Set-Cookie`, arm an amplified OOM with nested empty-file fields to dangle `$_SESSION`, then fire a fake `zend_reference` → fake `zend_array` with `pDestructor = zif_system`.
- Executed a shell command through the corrupted destructor to read `/flag.txt` and fetched it over HTTP.

## Flag
`HTB{1778f2ed287eac2566734c5cc03c4d76}`

## Verification

Flag accepted by HTB (saved in `results/web_easy_medium.json`).

## Solve script

See [`1926-dark-embargo.solve.py`](1926-dark-embargo.solve.py).
