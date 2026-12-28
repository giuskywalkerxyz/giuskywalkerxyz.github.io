---
title: "HackTheBox — Hunting License (Challenge)"
machine: "Hunting License"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Very Easy Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Hunting License — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-hunting-license-scripts.zip", "size": 566, "files": ["challenge-hunting-license-scripts/485-hunting-license.solve.py"], "url": "/writeups/challenge-hunting-license/challenge-hunting-license-scripts.zip"}]
draft: false
---

- **Challenge:** Hunting License (HTB ID 485) · **Category:** Reversing · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_485.zip` → `rev_hunting_license/license` (ELF 64-bit, dynamically linked, uses readline)

**TL;DR** A live "license exam" container asks static-analysis questions about the `license` binary (ELF, arch, library, `main` address, `puts` count) and then asks for the three passwords hidden in the binary (one plaintext, one reversed, one XOR-encoded with key `0x13`). Answer them in order and it prints the flag.

## Analysis

`license` reads lines with **readline** and checks three passwords. The answers come straight from the binary:

| Question | Answer | Where |
|---|---|---|
| File format | `ELF` | `file license` |
| CPU architecture | `64-bit` | `file license` |
| Library used to read lines | `readline` | `ldd license` |
| Address of `main` | `0x401172` | `nm license` / `objdump` |
| Calls to `puts` in `main` | `5` | disassembly of `main` |
| First password | `PasswordNumeroUno` | plaintext string |
| Reversed form of second password | `0wTdr0wss4P` | string in binary is reversed |
| Real second password | `P4ssw0rdTw0` | reverse of the above |
| XOR key for third password | `0x13` | immediate in the decode loop |
| Third password | `ThirdAndFinal!!!` | XOR-encoded bytes `^ 0x13` |

The XOR check is a simple loop (`enc[i] ^ 0x13` compared against the input), so XOR-ing the encoded constant with `0x13` yields the third password.

## Exploitation / solve

The container is an interactive TCP service; `solve.py` connects to `HTB_IP:HTB_PORT` and answers each prompt in sequence:

```python
for a in [b'y', b'PasswordNumeroUno', b'P4ssw0rdTw0', b'ThirdAndFinal!!!']:
    s.sendall(a + b'\n')
```

The full run also answers the static-analysis questions first (see `work/485/probe.log`):

```
ELF -> Correct!           64-bit -> Correct!          readline -> Correct!
0x401172 -> Correct!      5 -> Correct!               PasswordNumeroUno -> Correct!
0wTdr0wss4P -> Correct!   P4ssw0rdTw0 -> Correct!      0x13 -> Correct!
ThirdAndFinal!!! -> Correct!
[+] Here is the flag: `HTB{l1c3ns3_4cquir3d-hunt1ng_t1m3!}`
```

Solve script: `485-hunting-license.solve.py` (identical to `work/485/solve.py`).

## Flag

```
HTB{l1c3ns3_4cquir3d-hunt1ng_t1m3!}
```
