# XOR & Byte Manipulation Playbook

- **Category:** Cryptography & Reverse Engineering
- **Skill Level:** Intermediate
- **Primary Concepts:** Bitwise XOR mechanics, Self-inversion, Repeating-key XOR, Known-Plaintext Attack (KPA), Byte alignment, Key-length deduction
- **Case Studies:** 
  - `XORnado` — Repeating-key XOR reversed from binary decompilation (`womp`)
  - `Bitcoin Whisper` — Base58Check payload byte manipulation & XOR with Satoshi constant (`0x05F5E100`)

---

## 1. Theoretical Foundations

### 1.1 Mathematical Properties of Exclusive OR (XOR)
Bitwise XOR ($\oplus$) is the bedrock of modern symmetric cryptography, stream ciphers, and one-time pads. Its defining algebraic properties include:

1. **Commutativity:** $A \oplus B = B \oplus A$
2. **Associativity:** $(A \oplus B) \oplus C = A \oplus (B \oplus C)$
3. **Identity Element:** $A \oplus 0 = A$
4. **Self-Inverse / Nilpotent:** $A \oplus A = 0$
5. **Reversibility (Encryption & Decryption are Identical):**
   $$C = P \oplus K \implies P = C \oplus K$$
   Applying the exact same key to the ciphertext recovers the original plaintext without any algorithm modification.

### 1.2 Repeating-Key XOR Architecture
When the secret key $K = (k_0, k_1, \dots, k_{m-1})$ is shorter than the plaintext $P = (p_0, p_1, \dots, p_{n-1})$ ($m < n$), the key is cycled continuously:
$$c_i = p_i \oplus k_{i \pmod m}$$

```
Plaintext bytes:    p0   p1   p2   p3   p4   p5   p6   p7   ...
Key bytes:          k0   k1   k2   k3   k0   k1   k2   k3   ... (Key len = 4)
Ciphertext bytes:   c0   c1   c2   c3   c4   c5   c6   c7   ...
```

### 1.3 Known-Plaintext Attack (KPA) on XOR
Because $P \oplus C = K$, if any fragment of the plaintext is known (such as a standard CTF flag format like `flag{`, `acnctf{`, or `CTF{`), we can immediately recover the corresponding key bytes:
$$k_i = c_i \oplus p_i$$
If the key length $m$ is known and less than or equal to the known prefix length, the entire key is cracked instantly.

---

## 2. Systematic Methodology: Breaking XOR Ciphers

```
[ Encrypted Binary / Raw Bytes ]
               │
               ▼
   [ Is Key Known or Recoverable from Binary? ]
        ├── YES ──> Extract key (Decompile in Ghidra / Binary Ninja)
        │           XOR ciphertext with key directly.
        │
        └── NO ───> [ Perform Cryptanalysis ]
                     │
                     ▼
             [ Step 1: Detect Key Length (m) ]
             • Method A: Hamming Distance / Edit Distance
               Compute normalized Hamming distance between consecutive blocks of size L:
               dist(block_1, block_2) / L
               The key size with minimal normalized distance is the likely length.
             • Method B: Index of Coincidence (IoC) across slices.
                     │
                     ▼
             [ Step 2: Slice into m Single-Byte Transpositions ]
             • Column 0: c_0, c_m, c_2m, ...
             • Column 1: c_1, c_m+1, c_2m+1, ...
                     │
                     ▼
             [ Step 3: Frequency Analysis on Each Column ]
             • Score against standard English letter frequencies:
               Score = Σ (observed_freq[char] * english_freq[char])
             • Top scoring byte for column j is candidate key byte k_j.
                     │
                     ▼
             [ Step 4: Known-Plaintext Verification ]
             • Verify flag wrapper syntax (`flag{...}`).
```

---

## 3. Case Study 1: XORnado (ACN-CTF)

### Challenge Summary
- **Binary:** ELF / PE compiled executable.
- **Clue:** *"Something is happening again and again..... and again"*
- **Target:** Recover the hidden flag by decrypting the binary's password logic.

### Disassembly & Reverse Engineering
Opening the executable in **Binary Ninja** revealed the encryption loop inside the validation function:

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

### Decompiler Analysis
1. **Key Extraction:** The string `"womp"` (length 4) is loaded into stack buffer `var_4e`.
2. **Modulo Optimization:** The compiler optimized the modulo index `var_5c % 4` into bitwise AND: `((temp1_1 + rdx_2) & 3)`. Since $4 = 2^2$, masking with `3` (`0b11`) performs instantaneous modulo 4 arithmetic.
3. **Operation:** Each byte of the input buffer `rax_2` is XORed in-place with `womp[i % 4]`.

### Decryption Implementation
```python
def solve_xornado(ciphertext_hex: str) -> str:
    ciphertext = bytes.fromhex(ciphertext_hex)
    key = b"womp"
    recovered = bytes([b ^ key[i % len(key)] for i, b in enumerate(ciphertext)])
    return recovered.decode(errors="ignore")

# Resulting Flag: flag{x0r_repeats_until_you_stop_it}
```

---

## 4. Case Study 2: Bitcoin Whisper (ACN-CTF 4th Edition)

### Challenge Summary
- **Files:** `solve_it.py`, challenge address strings.
- **Concepts:** Bitcoin Base58Check address decoding, byte concatenation, XOR transformation with Satoshi constant.
- **Clue:** The prompt connected 100 million satoshis ($100{,}000{,}000$ satoshis = 1 BTC) to the encryption key.

### Technical Breakdown
1. **Mathematical Conversion:**
   $$100{,}000{,}000_{10} = \text{0x05F5E100}_{16}$$
   In 4-byte big-endian representation: `bytes([0x05, 0xF5, 0xE1, 0x00])`.
   In 4-byte little-endian representation: `bytes([0x00, 0xE1, 0xF5, 0x05])`.

2. **Base58Check Structure:**
   A standard Bitcoin P2PKH address decodes from Base58Check to 25 bytes:
   - 1 byte: Version prefix (`0x00` for Bitcoin mainnet).
   - 20 bytes: RIPEMD-160 hash of the public key (Hash160).
   - 4 bytes: Double-SHA256 checksum.

3. **Solver Reconstruction:**
   Decoding the address string down to its raw byte payload, splitting into aligned 4-byte words, applying XOR with `0x05F5E100`, and assembling the flag pieces revealed:
   ```text
   acnctf{bitcoin_whisper_uncovered}
   ```

---

## 5. Reusable XOR Toolkit

```python
#!/usr/bin/env python3
"""
xor_toolkit.py
Universal toolkit for single-byte brute force, repeating-key XOR, and known-plaintext key recovery.
"""

import string
from collections import Counter

# Standard English letter frequencies
ENGLISH_FREQ = {
    'a': 0.0817, 'b': 0.0149, 'c': 0.0278, 'd': 0.0425, 'e': 0.1270,
    'f': 0.0223, 'g': 0.0202, 'h': 0.0609, 'i': 0.0697, 'j': 0.0015,
    'k': 0.0077, 'l': 0.0403, 'm': 0.0241, 'n': 0.0675, 'o': 0.0751,
    'p': 0.0193, 'q': 0.0010, 'r': 0.0599, 's': 0.0633, 't': 0.0906,
    'u': 0.0276, 'v': 0.0098, 'w': 0.0236, 'x': 0.0015, 'y': 0.0197,
    'z': 0.0007, ' ': 0.1500
}

def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XORs arbitrary data with a key of any length (cycles key)."""
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def score_english_text(data: bytes) -> float:
    """Calculates chi-squared/frequency score for plain English readability."""
    score = 0.0
    for byte in data:
        char = chr(byte).lower()
        if char in ENGLISH_FREQ:
            score += ENGLISH_FREQ[char]
        elif byte in (9, 10, 13): # Tabs and newlines
            score += 0.01
        elif 32 <= byte <= 126:   # Other printable symbols
            score += 0.005
        else:
            score -= 0.05         # Heavy penalty for unprintable binary control bytes
    return score

def single_byte_xor_crack(ciphertext: bytes) -> tuple[int, bytes, float]:
    """Finds the most likely single-byte XOR key using frequency analysis."""
    best_key = 0
    best_score = -float('inf')
    best_plaintext = b""

    for key_candidate in range(256):
        decrypted = bytes([b ^ key_candidate for b in ciphertext])
        current_score = score_english_text(decrypted)
        if current_score > best_score:
            best_score = current_score
            best_key = key_candidate
            best_plaintext = decrypted

    return best_key, best_plaintext, best_score

def known_plaintext_key_recover(ciphertext: bytes, known_prefix: bytes) -> bytes:
    """Recovers the leading key bytes using a known plaintext prefix."""
    prefix_len = min(len(ciphertext), len(known_prefix))
    return bytes([ciphertext[i] ^ known_prefix[i] for i in range(prefix_len)])

if __name__ == "__main__":
    print("[*] XOR Toolkit Loaded.")
    # Example test
    sample_key = b"womp"
    secret_flag = b"flag{x0r_repeats_until_you_stop_it}"
    encrypted = xor_bytes(secret_flag, sample_key)
    
    # Recover key from known prefix 'flag{'
    recovered_partial_key = known_plaintext_key_recover(encrypted, b"flag{")
    print(f"[+] Key recovered via KPA on 'flag{': {recovered_partial_key}")
    
    # Decrypt
    decrypted = xor_bytes(encrypted, recovered_partial_key[:4])
    print(f"[+] Decrypted text: {decrypted.decode()}")
```

---

## 6. Defensive & Real-World Relevance

- **Malware Evasion:** Malware authors (e.g., Emotet, TrickBot, Cobalt Strike beacon configs) rely heavily on XOR obfuscation to hide strings, import tables, and shellcode from static antivirus signatures.
- **Ransomware Implementations:** Cryptor stages often XOR file paths or use fast stream ciphers (Salsa20/ChaCha20, which are mathematically sophisticated pseudo-random XOR streams) for rapid data encryption.
- **Security Engineering & YARA:** Defensive engineers write YARA rules with the `xor` modifier (`$s = "powershell.exe" xor(0x01-0xff)`), enabling automated detection of XOR-obfuscated strings across memory dumps and executables without manual unmasking.
