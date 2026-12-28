---
title: "HackTheBox — ShadowLabyrinth (Challenge)"
machine: "ShadowLabyrinth"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Hard"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Hard Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "ShadowLabyrinth — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-shadowlabyrinth-scripts.zip", "size": 4833, "files": ["challenge-shadowlabyrinth-scripts/927-shadowlabyrinth.solve.py"], "url": "/writeups/challenge-shadowlabyrinth/challenge-shadowlabyrinth-scripts.zip"}]
draft: false
---

- **Challenge:** ShadowLabyrinth (HTB ID 927) · **Category:** Reversing · **Difficulty:** Hard · **Solved:** 2026-12-24 15:24 BRT · HackTheBox challenge
- **Files:** `challenge_927.zip` → `shadow_labyrinth`, `file.bin`

**TL;DR** A labyrinth VM with an AES/bytecode layer. Reversing the binary gives two linear-algebra puzzles: (1) a set of small bounded equations (solved with a lattice/CVP helper) that yields the first 48 flag characters through a shuffle box, and (2) a 35×35 linear system modulo 2³² that yields the last 35 bytes. Solve both in Sage and concatenate.

## Analysis

The challenge description (author Rafa10) frames it as a shifting maze guarding "Operation Blackout". Reversing `shadow_labyrinth` (Ghidra output in `work/927/files/rev_shadowlabyrinth/decomp.c`, plus `file.bin` data) exposes the two checks that make up the flag:

1. **Bounded linear equations.** For each of a list of `config` entries the binary checks
   `config[0][0]*x0 + config[0][1]*x1 + ... ≡ config[1] (mod 2^64)` with each `xi` a byte (0..255).
   This is a bounded linear system — solved with the classic LLL + Babai CVP routine (`solve(mat, L, U)` in `solve_sage.py`). Each solution gives 4 bytes; concatenated they form a 48-byte key.
   A 48-element `shuffle_box` then permutes those bytes: `key2[shuffle_box[i]] = chr(key[i])`.
2. **Modular matrix system.** The binary also computes `m · x = v (mod 2^32)` where `m` is the 35×35 matrix `coefs` (dumped from the binary/VM) and `v` the 35 target values. `m.solve_right(v)` over `Zmod(2**32)` gives 35 bytes.

Final flag = `"HTB{" + key2 + bytes(sol) + "}"`.

## Exploitation / solve

Requires SageMath (`from sage.all import *`):

```bash
unzip challenge_927.zip
sage 927-shadowlabyrinth.solve.py     # work/927/solve_sage.py
# -> HTB{by_4dd1ng_nd_multiply1ng_w3_pl4y_4_l1ttl3_m3l0dy_tuturututu_n3v3r_g0nna_g1v3_y0u_up}
```

The solve script contains the LLL/Babai CVP helper, the 12 `equation_system` configs, the `shuffle_box`, the 35×35 `coefs` matrix and the target vector, and prints the flag.

## Flag

```
HTB{by_4dd1ng_nd_multiply1ng_w3_pl4y_4_l1ttl3_m3l0dy_tuturututu_n3v3r_g0nna_g1v3_y0u_up}
```
