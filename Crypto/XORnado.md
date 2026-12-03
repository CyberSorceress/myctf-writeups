# XORnado – (Crypto / Reverse Engineering)

> **Note:** For the generalized theoretical guide, attack scripts, and mathematical analysis of repeating-key XOR, see [01-Cryptography/02-XOR-and-Byte-Manipulation.md](../01-Cryptography/02-XOR-and-Byte-Manipulation.md) and [04-Reverse-Engineering/02-Static-Analysis-and-Decompilation.md](../04-Reverse-Engineering/02-Static-Analysis-and-Decompilation.md).

---

## Challenge Description
> *"Something is happening again and again..... and again"*  
- **Category:** Cryptography & Reverse Engineering  
- **Core Concept:** Repeating-key XOR Decryption  
- **Author:** Vedavalli ([cybersorceresspixie@gmail.com](mailto:cybersorceresspixie@gmail.com))

We are given a compiled binary and asked to recover the correct password/flag. The hint suggests a repeating operation $\rightarrow$ **XOR with a repeating key**.

---

## Binary Analysis
Decompiling the binary in **Binary Ninja** revealed the following key code section inside the string verification function:

```c
__builtin_strncpy(&var_4e, "womp", 6);

while (var_5c < strlen(rax_2)) {
    int32_t temp0_1 = HIGHD(var_5c);
    int32_t temp1_1 = LOWD(var_5c);
    uint32_t rdx_2 = temp0_1 >> 0x1e;
    rax_2[var_5c] ^= *(&var_4e + ((temp1_1 + rdx_2) & 3));
    var_5c += 1;
}
```

### Key Observations:
1. The 4-character string `"womp"` is copied into memory (`var_4e`).
2. In the loop, every character of the input is XORed with a character from `"womp"`.
3. The bitwise expression `((temp1_1 + rdx_2) & 3)` is the compiler's optimization for `var_5c % 4`. This ensures that the key repeats in cycles of 4 bytes.
4. **Conclusion:** The encryption scheme is a repeating-key XOR with key = `"womp"`.

---

## Exploitation Approach
1. **Identify Encryption:** Decompiled binary showed XOR with key `"womp"`.
2. **Confirm Repetition:** The key cycles every 4 bytes.
3. **Decrypt Ciphertext:** XOR the ciphertext against `"womp"` to reveal the plaintext flag.

---

## Solution Scripts

### 1. Python Solver
```python
#!/usr/bin/env python3
cipher = bytes.fromhex("PUT_CIPHERTEXT_HERE")  # Replace with extracted challenge bytes
key = b"womp"

plain = bytes([c ^ key[i % len(key)] for i, c in enumerate(cipher)])
print(plain.decode(errors="ignore"))
```

### 2. CyberChef Recipe
1. Load the raw ciphertext.
2. Add operation: **From Hex**.
3. Add operation: **XOR** with key `womp` (UTF-8, set to repeating).

---

## Final Flag
```text
flag{x0r_repeats_until_you_stop_it}
```

---

## Lessons Learned
- XOR with repeating keys is a classic CTF crypto trope that mirrors real-world malware obfuscation.
- Binary analysis tools like Binary Ninja, Ghidra, and IDA make extracting hardcoded keys straightforward.
- Recognizing compiler idioms (such as `& 3` for `% 4`) speeds up reverse engineering.
