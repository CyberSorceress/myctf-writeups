# Multi-Layer Encoding & Base64 Analysis Guide

- **Category:** Cryptography & Encoding
- **Skill Level:** Beginner to Intermediate
- **Primary Concepts:** Base64 mechanics, Multi-layer encoding, Entropy analysis, Magic byte identification, Cipher transformation chains
- **Case Studies:** Double Base64 Flag Decoding (`wpjvJAM{...}`), Nested Format Chains

---

## 1. Theoretical Foundations

### 1.1 Encoding vs. Encryption
A fundamental rule in cybersecurity: **Encoding is NOT encryption**.
- **Encoding** is a reversible representation of data using a publicly defined scheme (e.g., Base64, Hex, ASCII, URL encoding). It provides no confidentiality and requires no secret key.
- **Encryption** transforms plaintext into ciphertext using a cryptographic algorithm and a secret key ($K$). Confidentiality is preserved because decrypting without $K$ is computationally infeasible.

### 1.2 Base64 Encoding Mechanics
Base64 represents arbitrary binary data using 64 printable ASCII characters (`A-Z`, `a-z`, `0-9`, `+`, `/`), with `=` used as padding:
- Every 3 bytes (24 bits) of binary input are split into four 6-bit groups.
- Each 6-bit group maps to a character in the Base64 index table ($2^6 = 64$ entries).
- **Padding Rules:**
  - If input length $\pmod 3 = 1$: 2 padding characters (`==`) are appended.
  - If input length $\pmod 3 = 2$: 1 padding character (`=`) is appended.
  - If input length $\pmod 3 = 0$: No padding is needed.

```
Input bytes:    [   'M'   ] [   'a'   ] [   'n'   ]
Binary:          01001101   01100001   01101110
6-bit groups:    010011   010110   000101   101110
Dec index:         19       22        5       46
Base64 char:       T        W         F        u
```

### 1.3 Multi-Layer Encodings ("Matryoshka / Onion" Encodings)
In CTFs, challenge authors frequently stack encodings:
$$\text{Plaintext} \xrightarrow{\text{Encode}_1} C_1 \xrightarrow{\text{Encode}_2} C_2 \xrightarrow{\dots} C_n$$
Examples include:
- Base64 $\rightarrow$ Base32 $\rightarrow$ Hex $\rightarrow$ URL encoding $\rightarrow$ Binary string.
- Repeated Base64 (Double, Triple, or iterative $N$-times until fixed-point).

---

## 2. Systematic Methodology & Playbook

When presented with an unknown encoded string:

```
[ Input String ]
       │
       ▼
[ Step 1: Character Set & Padding Inspection ]
  • Only [A-Za-z0-9+/=]? -> Base64
  • Only [A-Z2-7=]?      -> Base32
  • Only [0-9a-fA-F]?    -> Hexadecimal
  • High % of '%' signs? -> URL Encoded
       │
       ▼
[ Step 2: Iterative Decoding Loop ]
  • Decode one layer.
  • Inspect output entropy & printable character ratio.
  • If valid Base64/Hex/Base32 signature remains -> Repeat decode.
       │
       ▼
[ Step 3: Magic Byte & File Signature Check ]
  • If non-text output is received, inspect the first 4–8 bytes:
    - 50 4B 03 04 -> PK.. (ZIP archive)
    - 89 50 4E 47 -> .PNG (PNG image)
    - 1F 8B 08    -> GZIP compressed stream
    - 7F 45 4C 46 -> ELF binary
       │
       ▼
[ Step 4: Cipher Transformation Detection ]
  • If output looks like text or flag format (e.g., `wpjvJAM{...}` or `xxxx{...}`)
    but letters are scrambled:
    - Caesar / ROT-N Shift
    - Monoalphabetic Substitution Cipher
    - Vigenère Cipher
```

---

## 3. Case Study: Double Base64 & Cipher Transformation

### Challenge Scenario
In an entry-level CTF challenge, an encoded string was provided. After decoding Base64 once, the result still contained valid Base64 characters with standard padding. 

Applying a second Base64 decoding pass yielded:
```text
wpjvJAM{jhlzhy_k3jy9wa3k_m0212758}
```

### Forensic Analysis of Intermediate Output
Notice the structural anatomy:
1. `wpjvJAM{...}` has the exact syntax of a flag wrapper (`flag{...}` or `ctf{...}`).
2. Inside the braces, `jhlzhy_k3jy9wa3k_m0212758` has clear English phonetic patterns separated by underscores:
   - `jhlzhy` (6 letters)
   - `k3jy9wa3k` (leetspeak word with `3` for `e`, `9` for `p`/`g`)
   - `m0212758` (hash/numeric suffix)

### Cryptanalysis: Caesar Shift Analysis
Testing Caesar shift substitutions on `jhlzhy`:
- Shift by 7 backwards ($k \to c$):
  - $j - 7 = c$
  - $h - 7 = a$
  - $l - 7 = e$
  - $z - 7 = s$
  - $h - 7 = a$
  - $y - 7 = r$
  - **Result: `caesar`!**

Now checking `k3jy9wa3k` under shift 7:
- $k - 7 = d$
- `3` (remains `3`)
- $j - 7 = c$
- $y - 7 = r$
- `9` (remains `9`)
- $w - 7 = p$
- $a - 7 = t$
- `3` (remains `3`)
- $k - 7 = d$
- **Result: `d3cr9pt3d`!**

Now checking `wpjv` under shift 17 ($w \to f$):
- In mixed-case or custom-keyed challenges, the prefix `wpjvJAM` may either use an alternate alphabet shift or a keyed substitution.
- This demonstrates a vital CTF lesson: **A legible string is not always the end of the challenge.** Always test subsequent classical ciphers when intermediate outputs exhibit flag syntax.

---

## 4. Reusable Automation Script

Here is an automated multi-layer unpeeling script in Python:

```python
#!/usr/bin/env python3
"""
multi_layer_decoder.py
Iteratively peels Base64, Base32, Hex, and URL encodings until plaintext or a recognized file format emerges.
"""

import base64
import binascii
import re
import urllib.parse
import string

FLAG_REGEX = re.compile(r"[a-zA-Z0-9_\-]{3,15}\{[a-zA-Z0-9_\-\+\=\!@#\$\%]{4,100}\}")

def is_mostly_printable(data: bytes, threshold: float = 0.85) -> bool:
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(data)) >= threshold

def try_decode_step(data: bytes) -> tuple[bytes, str]:
    """Tries various standard decoding routines."""
    text = data.decode("utf-8", errors="ignore").strip()

    # 1. URL Decode
    if "%" in text:
        unquoted = urllib.parse.unquote(text).encode("utf-8")
        if unquoted != data:
            return unquoted, "URL-Decode"

    # 2. Hex Decode
    cleaned_hex = re.sub(r"\s+", "", text)
    if len(cleaned_hex) >= 2 and len(cleaned_hex) % 2 == 0 and all(c in string.hexdigits for c in cleaned_hex):
        try:
            return binascii.unhexlify(cleaned_hex), "Hexadecimal"
        except Exception:
            pass

    # 3. Base64 Decode
    try:
        # Check standard base64 characters
        if re.match(r"^[A-Za-z0-9+/]+={0,2}$", text) and len(text) % 4 == 0:
            decoded = base64.b64decode(text, validate=True)
            if decoded != data:
                return decoded, "Base64"
    except Exception:
        pass

    # 4. Base32 Decode
    try:
        if re.match(r"^[A-Z2-7]+=*$", text.upper()) and len(text) % 8 == 0:
            decoded = base64.b32decode(text.upper())
            if decoded != data:
                return decoded, "Base32"
    except Exception:
        pass

    return data, "None"

def unpeel_encoding(payload: str, max_depth: int = 20):
    current = payload.encode("utf-8")
    history = []

    print(f"[*] Starting Multi-Layer Decoding (Max Depth: {max_depth})")
    for depth in range(1, max_depth + 1):
        next_data, method = try_decode_step(current)
        if method == "None":
            print(f"[!] No further standard encodings recognized at depth {depth}.")
            break

        history.append(method)
        current = next_data
        print(f"  [+] Layer {depth:02d}: Decoded via {method} -> {len(current)} bytes")

        # Check for flag pattern
        as_text = current.decode("utf-8", errors="ignore")
        match = FLAG_REGEX.search(as_text)
        if match:
            print(f"\n[★] FLAG CANDIDATE FOUND at depth {depth}!")
            print(f"    Raw string: {match.group(0)}")
            return current, history

    print("\n[*] Final Decoded Output:")
    if is_mostly_printable(current):
        print(current.decode("utf-8", errors="replace"))
    else:
        print(f"Raw Bytes (Hex): {current.hex()[:100]}... (Length: {len(current)})")

    return current, history

def caesar_brute_force(text: str):
    """Prints all 25 Caesar shifts for alphabetic text."""
    print("\n[*] Running Caesar Cipher Brute-Force (All 25 Shifts):")
    for shift in range(1, 26):
        shifted = []
        for ch in text:
            if 'a' <= ch <= 'z':
                shifted.append(chr((ord(ch) - ord('a') - shift) % 26 + ord('a')))
            elif 'A' <= ch <= 'Z':
                shifted.append(chr((ord(ch) - ord('A') - shift) % 26 + ord('A')))
            else:
                shifted.append(ch)
        print(f"  Shift -{shift:02d}: {''.join(shifted)}")

if __name__ == "__main__":
    test_input = "dM9walZKTUF7amhsenh5X2szanku..." # Insert CTF challenge string
    # unpeel_encoding(test_input)
    caesar_brute_force("jhlzhy_k3jy9wa3k_m0212758")
```

---

## 5. Defensive & Real-World Relevance

- **Malware Command-and-Control (C2) Traffic:** Advanced persistent threats (APTs) routinely nest Base64, XOR, and compression (e.g., PowerShell `-enc` scripts downloading GZIP-compressed Base64 payloads) to evade simple signature-based IDS/IPS rules.
- **Data Exfiltration:** Insiders and malware exfiltrate data across DNS TXT queries or HTTP headers using Base64/Hex encoding to blend in with legitimate web traffic.
- **Defensive Engineering:** Blue teams must implement recursive decoding pipelines in SIEM and SOAR systems so that nested encodings are automatically unpacked before submitting content to YARA rules.
