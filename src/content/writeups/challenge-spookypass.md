---
title: "HackTheBox — SpookyPass (Challenge)"
machine: "SpookyPass"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Very Easy Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "SpookyPass — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-spookypass-scripts.zip", "size": 679, "files": ["challenge-spookypass-scripts/806-spookypass.solve.py"], "url": "/writeups/challenge-spookypass/challenge-spookypass-scripts.zip"}]
draft: false
---

- **Challenge:** SpookyPass (HTB ID 806) · **Category:** Reversing · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_806.zip` → `pass` (ELF 64-bit, not stripped)

**TL;DR** `main()` compares the input with a hard-coded password and then builds the flag byte-by-byte from a global `parts[]` array in `.data`. Read the password string, run the binary (or just read the array), get the flag.

## Analysis

`pass` is a tiny, not-stripped x86-64 ELF. Only `main` matters:

```c
// main() - simplified from objdump
printf("Before we let you in, you'll need to give us the password: ");
fgets(input, 0x80, stdin);
input[strcspn(input, "\n")] = 0;
if (strcmp(input, "s3cr3t_p455_f0r_gh05t5_4nd_gh0ul5") == 0) {
    puts("Welcome inside!");
    for (i = 0; i <= 0x19; i++)          // 25 dwords
        flag[i] = (char)parts[i];         // low byte of each dword
    puts(flag);
}
```

- Password (`strcmp` target at `0x2080`, `.rodata`): `s3cr3t_p455_f0r_gh05t5_4nd_gh0ul5`
- `parts[]` at `0x4060` (`.data`) holds 25 little-endian dwords whose low bytes are the flag characters:

```
0x48 0x54 0x42 0x7b 0x75 0x6e 0x30 0x62 0x66 0x75 0x35 0x63 0x34 0x74 0x33 0x64
0x5f 0x35 0x74 0x72 0x31 0x6e 0x67 0x35 0x7d
```

## Exploitation / solve

```bash
unzip challenge_806.zip
strings pass | grep s3cr3t          # s3cr3t_p455_f0r_gh05t5_4nd_gh0ul5
./pass <<< 's3cr3t_p455_f0r_gh05t5_4nd_gh0ul5'
objdump -s -j .data pass            # parts[] -> flag bytes
```

The solve script `806-spookypass.solve.py` parses the `objdump -s -j .data pass` dump, reads the 25 dwords at `0x4060` and prints the low byte of each.

## Flag

```
HTB{un0bfu5c4t3d_5tr1ng5}
```
