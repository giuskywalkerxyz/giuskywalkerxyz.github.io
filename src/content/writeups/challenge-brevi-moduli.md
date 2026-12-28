---
title: "HackTheBox — brevi moduli (Challenge)"
machine: "brevi moduli"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Crypto"
date: "2026-12-26"
tags: ["challenge", "crypto"]
summary: "Very Easy Crypto challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "brevi moduli — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-brevi-moduli-scripts.zip", "size": 1230, "files": ["challenge-brevi-moduli-scripts/799-brevi-moduli.solve.py"], "url": "/writeups/challenge-brevi-moduli/challenge-brevi-moduli-scripts.zip"}]
draft: false
---

- **Challenge:** brevi moduli (HTB challenge ID 799)
- **Category:** Crypto
- **Difficulty:** Very Easy (100 EXP)
- **Solve date:** 2026-12-24 22:52 BRT
- **Platform:** HackTheBox challenge (download + container)

**TL;DR** The service plays five rounds of a factoring game: each round it sends a 220-bit RSA modulus (product of two 110-bit primes) and asks for the two factors. 220 bits is tiny for a general number-field sieve — a local msieve SIQS binary factors each modulus in ~12–18 s, so the script answers all five rounds and receives the flag.

## Analysis

Connecting to the service prints a PEM public key and the prompt `enter your first pumpkin = `. The modulus is ~220 bits (≈ 66 decimal digits). Trial division or Pollard rho would be slow, but a general-purpose SIQS implementation handles 66-digit composites almost instantly. The challenge name is a pun on *brevi moduli* ("short moduli").

## Exploitation

Build msieve locally and place the binary at `work/799/msieve/msieve`:

```bash
git clone https://github.com/radii/msieve && cd msieve
make -O2 -fno-strict-aliasing   # avoid the GCC strict-aliasing bug in mp_isqrt
```

(`-fno-strict-aliasing` matters: an `-O2` build without it miscompiles the integer square-root helper.)

Then run the solver against the spawned container, passing the host and port through the environment:

```bash
HTB_IP=<container-host> HTB_PORT=<port> python3 799-brevi-moduli.solve.py
```

For each of the five rounds the script parses the PEM, imports the modulus with PyCryptodome, runs `msieve -q <n>`, extracts the two primes from `prp…` lines, verifies `p·q == n`, sends `p` then `q`, and moves to the next round. After round five it prints the flag.

The solver is next to this writeup as `799-brevi-moduli.solve.py` (original in `work/799/solve3.py`).

## Flag

```
HTB{cracking_pumpkins_and_small_rsa_moduli_for_a_living}
```
