# Classical Ciphers & Cryptanalysis Playbook

- **Category:** Cryptography
- **Skill Level:** Beginner to Intermediate
- **Primary Concepts:** Monoalphabetic Substitution, Polyalphabetic Ciphers (Vigenère), Signal Transposition & Morse Code, Index of Coincidence ($IoC$), Kasiski Examination, Frequency Analysis
- **Case Studies:** `Thunder Morse`, `Forecast Grid`, `Monk Cipher` (ACN-CTF Track Design)

---

## 1. Theoretical Foundations

### 1.1 Taxonomy of Classical Ciphers
Classical ciphers operate at the character or symbol level rather than bit-level blocks:

1. **Monoalphabetic Substitution:** Each plaintext character is replaced by a fixed ciphertext character (e.g., Caesar Shift, Atbash, Affine cipher $E(x) = (ax + b) \pmod{26}$).
2. **Polyalphabetic Substitution:** A single plaintext character can map to multiple ciphertext characters depending on its position (e.g., Vigenère, Beaufort, Autokey).
3. **Transposition Ciphers:** Character identities remain unchanged; their positions are permuted (e.g., Rail Fence, Columnar Transposition).
4. **Encoding / Symbolic Systems:** Representing text via discrete signals or non-alphabetic alphabets (e.g., Morse Code, Bacon's cipher, Cistercian monk numerals).

### 1.2 Mathematical Cryptanalysis Tools

#### Index of Coincidence ($IoC$)
$IoC$ measures the probability that two randomly selected letters from a ciphertext are identical:
$$IoC = \frac{\sum_{i=A}^Z f_i(f_i - 1)}{N(N - 1)}$$
- **Standard English Text:** $IoC \approx 0.0667$
- **Random Uniform Text (or Polyalphabetic with long key):** $IoC \approx 0.0385$
- If a ciphertext has $IoC \approx 0.065$, it is almost certainly a **monoalphabetic substitution** or **transposition** cipher.

#### Kasiski Examination for Polyalphabetic Key Length
If a polyalphabetic key repeats, identical plaintext sequences separated by a distance that is a multiple of key length $m$ will produce identical ciphertext sequences. By computing the Greatest Common Divisor (GCD) of distances between repeated ciphertext n-grams, key length $m$ is revealed.

---

## 2. Systematic Methodology

```
[ Ciphertext Input ]
         │
         ▼
[ Step 1: Character Set & Structure Analysis ]
  • Dots and dashes (`.`, `-`, `/`)? -> Morse Code
  • Two arbitrary symbols (e.g. bold/italic, A/B)? -> Bacon's Cipher
  • Standard alphabet? -> Continue to Step 2
         │
         ▼
[ Step 2: Compute Index of Coincidence (IoC) ]
  • IoC > 0.060? -> Monoalphabetic (Caesar / Affine / Simple Substitution)
  • IoC < 0.045? -> Polyalphabetic (Vigenère / Beaufort)
         │
         ▼
[ Step 3: Attack Execution ]
  • Monoalphabetic:
    - Try all 25 Caesar shifts.
    - Run automated frequency analysis / hill-climbing substitution solver.
  • Polyalphabetic:
    - Find key length via Kasiski / IoC across slices.
    - Solve each slice as independent Caesar cipher using chi-squared scoring.
```

---

## 3. Case Studies from ACN-CTF Challenge Track

### 3.1 Thunder Morse (Signal Analysis)
- **Concept:** Signal timing and Morse audio/text interpretation.
- **Signal Breakdown:**
  - Dit: 1 unit (`.`)
  - Dah: 3 units (`-`)
  - Intra-character space: 1 unit
  - Letter space: 3 units
  - Word space: 7 units (`/` or ` `)
- **Challenge Insight:** Challenges often disguise Morse as alternating words (e.g., "Thunder" for dah, "Flash" for dit) or subtle audio frequencies.

### 3.2 Forecast Grid (Vigenère Cipher with Thematic Clues)
- **Concept:** Polyalphabetic Vigenère encryption paired with environmental context.
- **Thematic Clue:** References to "rain", "storm", "barometer".
- **Key Recovery:** In CTF Vigenère challenges, the key is rarely random gibberish; it is derived from narrative context or thematic keywords. Testing key candidates like `RAIN`, `WEATHER`, or `STORM` unmasks the flag directly.

### 3.3 Monk Cipher (Historical Cryptography)
- **Concept:** Medieval secret communication systems (e.g., Trithemius polygraphia, Cistercian monastic number systems).
- **Analysis:** Non-standard character symbols (quadrant-based ticks on vertical stems representing digits from 1 to 9999) decode to ASCII coordinates or character codes.

---

## 4. Reusable Python Classical Cryptanalysis Toolkit

```python
#!/usr/bin/env python3
"""
classical_crypto.py
Calculates Index of Coincidence, breaks Caesar shifts, and provides Vigenère cryptanalysis tools.
"""

from collections import Counter
import string

def calculate_ioc(text: str) -> float:
    """Computes the Index of Coincidence for a string."""
    clean = [c.upper() for c in text if c.isalpha()]
    n = len(clean)
    if n <= 1:
        return 0.0
    counts = Counter(clean)
    numerator = sum(f * (f - 1) for f in counts.values())
    denominator = n * (n - 1)
    return numerator / denominator

def break_caesar(ciphertext: str) -> list[tuple[int, str]]:
    """Generates all 25 shifts and returns them."""
    results = []
    for shift in range(1, 26):
        plain = []
        for c in ciphertext:
            if 'a' <= c <= 'z':
                plain.append(chr((ord(c) - ord('a') - shift) % 26 + ord('a')))
            elif 'A' <= c <= 'Z':
                plain.append(chr((ord(c) - ord('A') - shift) % 26 + ord('A')))
            else:
                plain.append(c)
        results.append((shift, "".join(plain)))
    return results

def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypts Vigenère ciphertext with a given keyword."""
    key = key.upper()
    key_len = len(key)
    plain = []
    k_idx = 0

    for c in ciphertext:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            shift = ord(key[k_idx % key_len]) - ord('A')
            plain.append(chr((ord(c) - base - shift) % 26 + base))
            k_idx += 1
        else:
            plain.append(c)
    return "".join(plain)

if __name__ == "__main__":
    sample_vigenere = "Tsk zrxw tsk jvkw...!"
    ioc = calculate_ioc(sample_vigenere)
    print(f"[*] Sample IoC: {ioc:.4f}")
    
    # Test Vigenère
    test_pt = "ATTACKATDAWN"
    test_key = "LEMON"
    print(f"[*] Decrypting with key {test_key}: {vigenere_decrypt('LXFOPVEFRNHR', test_key)}")
```

---

## 5. Defensive & Real-World Relevance

- **Malicious Document Macros:** Threat actors (e.g., Emotet/Qakbot Excel VBA macros) frequently employ custom Caesar or substitution shifts on URLs and DLL strings to bypass email gateway filters.
- **Obfuscated Malware Scripts:** PowerShell and JavaScript droppers frequently use substitution maps or reverse strings to break signature matching.
- **Security Awareness:** Understanding classical cryptography illustrates why modern encryption must guarantee **diffusion** (spreading plaintext influence across the entire ciphertext) and **confusion** (making the relationship between key and ciphertext as complex as possible).
