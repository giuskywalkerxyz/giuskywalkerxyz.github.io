---
title: "HackTheBox — TinyPlatformer (Challenge)"
machine: "TinyPlatformer"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Easy"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Easy Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "TinyPlatformer — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-tinyplatformer-scripts.zip", "size": 646, "files": ["challenge-tinyplatformer-scripts/924-tinyplatformer.solve.py"], "url": "/writeups/challenge-tinyplatformer/challenge-tinyplatformer-scripts.zip"}]
draft: false
---

- **Challenge:** TinyPlatformer (HTB ID 924) · **Category:** Reversing · **Difficulty:** Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_924.zip` → `TinyPlatformer` (PyInstaller one-file game)

**TL;DR** A small pygame platformer packed with PyInstaller. Unpack the bundle, take `main.pyc` (Python 3.11) and read the game logic: the levels live in `LEVELS`, and a `win()` / `secret_flag` path holds the flag text (`secret_text`, `secret_x`).

## Analysis

`file` identifies a PyInstaller one-file ELF; the extracted bundle (`work/924/files/rev_tinyplatformer/TinyPlatformer_extracted/`) contains the usual runtime (`pyiboot01_bootstrap.pyc`, `pyimod*.pyc`, `libpython`, SDL2/SDL2_mixer/SDL2_image, …) plus the challenge code:

- `main.pyc` — 9,558 bytes, Python 3.11 bytecode (`magic 42 0d 0d 0a` = 3394).
- Printable strings in `main.pyc` give the structure away:

```
LEVELS
key
secret_flag
secret_text
secret_x
win
YOU WIN!
Next level:
KEYDOWN / KEYUP
```

So the game keeps a list of level layouts (`LEVELS`), advances with `Next level:` and calls `win()` on the last one. The winning path reads a `secret_flag` and prints `secret_text` at `secret_x` — the flag is stored there as a string constant in `main.pyc`.

## Exploitation / solve

```bash
unzip challenge_924.zip
# PyInstaller one-file -> extract with pyinstxtractor (or the CArchive reader)
python3 pyinstxtractor.py TinyPlatformer        # -> TinyPlatformer_extracted/main.pyc
# disassemble/decompile main.pyc (Python 3.11) and follow win() / secret_flag
python3 924-tinyplatformer.solve.py TinyPlatformer_extracted/main.pyc
```

The solve script reads `main.pyc`, prints the interesting strings and the `secret_text`-related constants recovered from the bytecode.

## Flag

```
HTB{pl4tf0rm3r_r3vv1ng}
```
