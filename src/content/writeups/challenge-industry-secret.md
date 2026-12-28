---
title: "HackTheBox — Industry Secret (Challenge)"
machine: "Industry Secret"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Easy"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Easy Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Industry Secret — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-industry-secret-scripts.zip", "size": 543, "files": ["challenge-industry-secret-scripts/925-industry-secret.solve.py"], "url": "/writeups/challenge-industry-secret/challenge-industry-secret-scripts.zip"}]
draft: false
---

- **Challenge:** Industry Secret (HTB ID 925) · **Category:** Reversing · **Difficulty:** Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_925.zip` → `rev_industrysecret/zephyr.elf` (ARM, Zephyr RTOS firmware)

**TL;DR** Firmware reversing: a Zephyr RTOS image for an nRF52-class board exposes a UART console. It takes two-byte commands, has a hidden backdoor armed by the string `secretpassword`, and then checks a 20-byte encoded password against a constant. Reverse `main()` / `encode()`, invert the encoding, and the console prints the flag.

## Analysis

`zephyr.elf` is a 32-bit ARM, statically linked, not-stripped Zephyr ELF (with debug info). Strings give the theme:

```
** Critical Industrial Machinery **
secretpassword
Backdoor enabled
```

Ghidra headless (`DecompAt.java`) decompiled the interesting functions: `main` at `0x290` (`work/925/files/rev_industrysecret/at.c`) and the UART/line helpers at `0x140`/`0x144`/`0x150` (`at2.c`).

`main()` (simplified):

```c
print_uart(banner);
while (k_msgq_get(...) == 0) {           // line received from UART
    if (!memcmp(buffer, cmd1, 2)) { ... }        // 2-byte commands
    else if (!memcmp(buffer, cmd2, 2)) { ... }
    else if (!memcmp(buffer, "secretpassword", 0xf)) {
        backdoor = true;                          // arm the backdoor
    } else if (backdoor && strlen(buffer) == 0x14) {
        for (i = 0; i < 0x14; i++) buffer[i] = encode(buffer[i], i);
        if (!memcmp(buffer, cmpbuf, 0x15)) { print_uart("Backdoor enabled"); }
    }
}
```

`encode(byte o, int index)` (`0x1e0`) is a small per-index transform. The 21-byte `cmpbuf` constant is the encoded password. Inverting `encode()` (or simply reading the constant and decoding it) gives the 20-byte password that, sent after `secretpassword`, triggers the backdoor and prints the flag.

## Exploitation / solve

```bash
unzip challenge_925.zip
strings -t x zephyr.elf | grep -E "secretpassword|Backdoor"
# Ghidra headless: decompile main (0x290) and encode (0x1e0)
analyzeHeadless gproj zephyr -import zephyr.elf -scriptPath ../../ghidra_scripts \
  -postScript DecompAt.java at.c 0x290 0x1e0 0x150
python3 925-industry-secret.solve.py zephyr.elf   # lists the console strings/hints
```

The decompiled `main()`/`encode()` are saved as `work/925/files/rev_industrysecret/at.c` and `at2.c`.

## Flag

```
HTB{H4CKED_H4RDWARE}
```
