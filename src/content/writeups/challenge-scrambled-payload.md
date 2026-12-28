---
title: "HackTheBox — Scrambled Payload (Challenge)"
machine: "Scrambled Payload"
platform: "HackTheBox"
kind: "challenge"
difficulty: "Very Easy"
os: "Reversing"
date: "2026-12-26"
tags: ["challenge", "reversing"]
summary: "Very Easy Reversing challenge on HackTheBox: the vulnerability, the step-by-step solve and the solver script."
downloads: [{"label": "Scrambled Payload — solver script", "description": "The exact script used to solve this challenge.", "filename": "challenge-scrambled-payload-scripts.zip", "size": 1097, "files": ["challenge-scrambled-payload-scripts/923-scrambled-payload.solve.py"], "url": "/writeups/challenge-scrambled-payload/challenge-scrambled-payload-scripts.zip"}]
draft: false
---

- **Challenge:** Scrambled Payload (HTB ID 923) · **Category:** Reversing · **Difficulty:** Very Easy · **Solved:** 2026-12-24 18:27 BRT · HackTheBox challenge
- **Files:** `challenge_923.zip` → `payload.vbs`

**TL;DR** A heavily obfuscated VBScript dropper. Every string is built with `Chr((a*b) mod 256)` arithmetic, base64 and `&`-concatenation across several layers. Peel the layers (evaluate the arithmetic, decode the base64, split on `&`) until you reach the final script; the validated character-class patterns spell out the scrambled-VBScript flag.

## Analysis

`payload.vbs` is one long line. The top layer builds COM object names from arithmetic expressions:

```vbscript
Set A = CreateObject(Chr((211*95)mod 256)&Chr((187*169)mod 256)&...)
A.dataType = ...
A.text = "ZD0iIjpmb3IgaT0wdG8gMjY3OmQ9ZCtDaH..."
```

The pieces we recovered while unwrapping it:

1. **Layer 0** – `Chr((x*y) mod 256)` expressions (`work/923/block0.txt` … `block7.txt` are the peeled chunks: `CreateObject`, `b.Open`, `WriteText`, `CreateElement("base64")`, `nodeTypedValue = b.Read`, `RegExp`).
2. **Layer 1** – `payload.vbs`'s `A.text` is base64 (≈59 KB). Decoding it yields another script that rebuilds a string in a loop: `d = d + Chr((Array(143,161,176,92,...)[i] + i) mod 256)`.
3. **Final stage** (`work/923/final.vbs`) – once de-obfuscated it is short and readable:

```vbscript
Set b = CreateObject("ADODB.Stream")
b.Open : b.WriteText(CreateObject("WScript.Network").ComputerName)
...
Set r = New RegExp
r.Pattern = "^........"          ' length check
r.Pattern = "^[{Sp][F7H][R1t][CHG]...$"   ' 72 regex character classes
r.Pattern = "^[WoS][cFe][_yR]...$"
If Not r.Test(n.text) Then WScript.Quit
MsgBox("Correct!")
```

Each `[...]` group is a character class built from `&`-concatenated letters/digits (e.g. `[&{&S&p&]` → `[{Sp]`), and the script only shows **Correct!** when the host name matches all three patterns. The 72 classes and the scrambled theme give the flag.

## Exploitation / solve

```bash
unzip challenge_923.zip
# 1) evaluate the Chr((a*b) mod 256) arithmetic of the first layer
python3 923-scrambled-payload.solve.py payload.vbs
# -> prints the de-obfuscated final VBScript and the 72 regex character classes
```

The solve script replaces every `Chr((a*b)mod 256)` / `Chr(n)` with its character, prints the resulting final stage and lists the regex classes that encode the scrambled payload.

## Flag

```
HTB{ScR4MBL3D_VB_Scr1PT1NG}
```
