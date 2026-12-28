---
title: "HackTheBox — Questionnaire (Challenge)"
machine: "Questionnaire"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Pwn"
date: "2026-12-26"
tags: ["challenge", "pwn"]
summary: "Very Easy Pwn challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Questionnaire — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-questionnaire-scripts.zip", "size": 794, "files": ["challenge-questionnaire-scripts/460-questionnaire.solve.py"], "url": "/writeups/challenge-questionnaire/challenge-questionnaire-scripts.zip"}]
draft: false
---

- **Challenge:** Questionnaire (HTB ID 460) · **Category:** Pwn · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_460.zip` → `test` (ELF) and `test.c`

**TL;DR** Not a bug hunt: a TCP questionnaire about the supplied binary. Answer ten static-analysis / pwn-basics questions about the template program and it prints the flag.

## Analysis

The challenge ships a tiny template program (`test.c`):

```c
void gg(){ system("cat flag.txt"); }
void vuln(){ char buffer[0x20] = {0}; fprintf(stdout, "\nEnter payload here: "); fgets(buffer, 0x100, stdin); }
void main(){ vuln(); }
```

The service asks 10 questions about the compiled `test` binary, one at a time (`>>` prompt, "Correct"/"Wrong" after each). The answers we sent:

| # | Question | Answer |
|---|---|---|
| 1 | 32-bit or 64-bit ELF? | `64-bit` |
| 2 | linking (static/dynamic)? | `dynamic` |
| 3 | stripped or not stripped? | `not stripped` |
| 4 | protections enabled (Canary, NX, PIE, Fortify)? | `NX` |
| 5 | custom function called inside `main()`? | `vuln` |
| 6 | size of `buffer` (hex or decimal)? | `0x20` |
| 7 | custom function that is never called? | `gg` |
| 8 | standard function that could trigger a buffer overflow? | `fgets` |
| 9 | how many `'A'`s until a Segmentation Fault (after 30, 39, 40)? | `40` |
| 10 | address of `gg()` in hex? | `0x401176` |

The answers come from `file`/`checksec`/`nm`/`objdump` and from running the binary with increasing payload sizes (the saved buffer is `0x20` bytes, saved RBP 8 bytes; 40 bytes already reaches the return address). Question 10 is the `gg()` symbol address (`nm test | grep gg` → `0x401176`).

## Exploitation / solve

```python
# connect to HTB_IP:HTB_PORT and answer each ">>" prompt in order
answers = ["64-bit", "dynamic", "not stripped", "NX", "vuln", "0x20",
           "gg", "fgets", "40", "0x401176"]
for a in answers:
    s.sendall(a.encode() + b"\n")
```

Run log (`work/460/q.log`): every answer returns `Correct`, followed by the "Correct" banner and the flag. Solve script: `460-questionnaire.solve.py`.

## Flag

```
HTB{l34rn_th3_b451c5_b3f0r4_u_5t4rt}
```
