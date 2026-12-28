---
title: "HackTheBox — Espresso (Challenge)"
machine: "Espresso"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Hardware"
date: "2026-12-26"
tags: ["challenge", "hardware"]
summary: "Very Easy Hardware challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Espresso — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-espresso-scripts.zip", "size": 802, "files": ["challenge-espresso-scripts/1254-espresso.solve.py"], "url": "/writeups/challenge-espresso/challenge-espresso-scripts.zip"}]
draft: false
---

- **Challenge:** Espresso (HTB challenge ID 1254)
- **Category:** Hardware
- **Difficulty:** Very Easy (130 EXP)
- **Solve date:** 2026-12-24 17:22 BRT
- **Platform:** HackTheBox challenge (download)

**TL;DR** `firmware.bin` is a 4 MB ESP32 flash image. Decompiling the application segment in Ghidra shows a function that builds a 31-byte string by XOR-ing a blob in the DROM segment with `0x42`. XOR the bytes at file offset `0x17688` with `0x42` and the flag appears.

## Analysis

Extracting `challenge_1254.zip` gives `hw_espresso/firmware.bin` (4,194,304 bytes). The ESP32 image starts at `0x10000`; its segment table maps DROM at `0x3f400020`, RAM at `0x40080000`/`0x400d0020`, and IRAM at `0x40084a14`. After loading the Xtensa segments into a Ghidra project, the application logic around `FUN_400d5c34` calls `FUN_400d5cb0`, which is tiny and self-contained:

```c
void FUN_400d5cb0(int param_1, uint param_2)
{
  uint uVar1;
  if (0x1f < param_2) {
    for (uVar1 = 0; uVar1 < 0x1f; uVar1 = uVar1 + 1) {
      *(byte *)(param_1 + uVar1) = *(byte *)(DAT_400d07d8 + uVar1) ^ 0x42;
    }
    *(undefined1 *)(param_1 + 0x1f) = 0;
  }
}
```

So the flag is 31 bytes taken from a table and XOR-ed with the single-byte key `0x42`.

## Exploitation

The obfuscated blob is in the DROM segment of the flash image at file offset `0x17688`, surrounded by zero padding:

```
00017680: 0000 0000 0000 0000 0a16 0039 712f 372e
00017690: 7636 2b2c 251d 2a35 1d2b 311d 3172 1d21
000176a0: 7272 2e63 6363 3f00 0000 0000 0000 0000
```

XOR-ing each of the 31 bytes with `0x42` gives the flag. The solver is next to this writeup as `1254-espresso.solve.py`:

```bash
python3 1254-espresso.solve.py hw_espresso/firmware.bin
```

## Flag

```
HTB{3mul4ting_hw_is_s0_c00l!!!}
```
