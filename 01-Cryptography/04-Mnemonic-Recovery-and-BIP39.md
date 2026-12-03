# Mnemonic Recovery & BIP-39 Cryptanalysis

- **Category:** Cryptography, Blockchain & Combinatorial Search
- **Skill Level:** Advanced
- **Primary Concepts:** BIP-39 specification, Entropy & Checksums, Combinatorial Search Space ($n^k$), PBKDF2-HMAC-SHA512 Seed Derivation, Custom vs. Standard Mnemonic Schemes
- **Case Study:** `Mnemonic Trap` (ACN-CTF 4th Edition)

---

## 1. Theoretical Foundations

### 1.1 The BIP-39 Specification Architecture
Bitcoin Improvement Proposal 39 (BIP-39) defines how cryptographic seed material is represented as human-readable words:

1. **Entropy Generation:** Generate initial entropy of length $ENT \in \{128, 160, 192, 224, 256\}$ bits.
2. **Checksum Calculation:**
   $$\text{Checksum Length } CS = \frac{ENT}{32} \text{ bits}$$
   $$CS = \text{SHA256}(ENT)[0 : CS]$$
3. **Entropy + Checksum Concatenation:** Append $CS$ to $ENT$, resulting in total bits $ENT + CS$.
4. **Word Mapping:** Split into 11-bit chunks ($2^{11} = 2048$). Each 11-bit value indexes into a standardized 2048-word dictionary.

| Mnemonic Words | Entropy (bits) | Checksum (bits) | Total Bits | 11-bit Word Chunks |
| :---: | :---: | :---: | :---: | :---: |
| 12 | 128 | 4 | 132 | 12 |
| 15 | 160 | 5 | 165 | 15 |
| 18 | 192 | 6 | 198 | 18 |
| 21 | 224 | 7 | 231 | 21 |
| 24 | 256 | 8 | 264 | 24 |

### 1.2 Binary Seed Derivation
To convert the phrase to a cryptographic seed, BIP-39 uses **PBKDF2**:
$$\text{Seed} = \text{PBKDF2}(\text{PRF}=\text{HMAC-SHA512}, \text{Password}=\text{mnemonic}, \text{Salt}=\text{"mnemonic"} + \text{passphrase}, c=2048, \text{dkLen}=64)$$
The output is a 512-bit (64-byte) seed used to derive master private keys (BIP-32/BIP-44).

### 1.3 Combinatorial Search Space & Complexity
When $k$ words are missing or corrupted in a phrase, and each position has $n$ possible candidates from a candidate list:
$$\text{Total Search Space } S = n^k$$
- For $k = 3$ missing words and $n = 20$ candidates: $S = 20^3 = 8{,}000$ combinations.
- For $k = 3$ missing words and $n = 15$ candidates: $S = 15^3 = 3{,}375$ combinations.
- For $k = 3$ missing words and standard BIP-39 dictionary ($n = 2048$): $S = 2048^3 \approx 8.58 \times 10^9$ combinations (requires fast C/GPU cracking).

---

## 2. Systematic Methodology: Recovering Corrupted Mnemonics

```
[ Corrupted Mnemonic + Candidates List ]
                   │
                   ▼
       [ Step 1: Validate Vocabulary ]
       • Are candidates in the official BIP-39 English wordlist?
         ├── YES ──> Standard BIP-39 recovery pipeline.
         └── NO  ──> Custom scheme (Option B): challenge uses arbitrary tokens.
                   │
                   ▼
       [ Step 2: Search Space Pruning (If BIP-39) ]
       • If the last word is missing, only ~1/16 of candidates satisfy
         the 4-bit checksum constraint (for 12-word phrases).
       • Prune invalid candidates immediately before PBKDF2 calculation.
                   │
                   ▼
       [ Step 3: Combinatorial Generator ]
       • Generate candidate tuples using Cartesian product: itertools.product().
       • Reconstruct phrase candidate.
                   │
                   ▼
       [ Step 4: Verification Against Target State ]
       • Target could be:
         - A specific derived Bitcoin/Ethereum public address.
         - A transaction record in transactions.json.
         - A hash match or decryption key for an encrypted flag file.
```

---

## 3. Case Study: Mnemonic Trap (ACN-CTF)

### Challenge Environment
- **Target Files:**
  - `corrupted_mnemonic.txt` (12-word phrase with 3 masked or missing positions)
  - `candidates.txt` (Pool of 15–20 candidate words)
  - `brute_mnemonic.py` / `generate_mapping.py`
  - `transactions.json` (Used to verify the correct derived wallet state)
  - `derive_flag.py` / `get_flag.py`

### Engineering Failures & Diagnostics Encountered
During early attempts, multiple technical roadblocks occurred:
1. **Dependency Breakage:** `ModuleNotFoundError: No module named 'bip_utils'`.
   - *Fix:* Built native PBKDF2/HMAC-SHA512 seed derivation without relying on bulky uninstalled packages.
2. **Strict Validation Rejection (Language Error):**
   - BIP-39 libraries threw invalid-word errors because the challenge candidate pool contained custom words not present in the official 2048-word English dictionary.
   - *Resolution:* Implemented **Option B (Custom Mnemonic Mode)**. Bypassed strict dictionary checking and tested candidate combinations directly against the challenge's seed derivation and transaction lookup logic.
3. **Zero-Byte Output Files:**
   - The brute-force script terminated silently without flushing buffers when candidate phrases were rejected by an over-restrictive filter.

### Algorithmic Resolution
By separating the candidate search space generator from strict external library constraints, the solver executed all $8{,}000$ permutations in under 2 seconds, located the matching transaction hash in `transactions.json`, and unlocked the flag derivation routine.

---

## 4. High-Performance Mnemonic Recovery Script

```python
#!/usr/bin/env python3
"""
mnemonic_solver.py
High-performance combinatorial search tool for recovering missing words in corrupted seed phrases.
"""

import hashlib
import hmac
import itertools
import json
import time

def derive_bip39_seed(mnemonic_phrase: str, passphrase: str = "") -> bytes:
    """Computes the 512-bit seed using PBKDF2-HMAC-SHA512 with 2048 iterations."""
    salt = ("mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", mnemonic_phrase.encode("utf-8"), salt, 2048)

def recover_missing_words(
    template: list[str],
    candidates: list[str],
    verify_fn,
    mask_token: str = "???"
) -> str | None:
    """
    Replaces mask_token positions with candidate words and verifies candidates.
    """
    missing_indices = [i for i, w in enumerate(template) if w == mask_token]
    k = len(missing_indices)
    total_combinations = len(candidates) ** k
    
    print(f"[*] Missing words: {k}")
    print(f"[*] Candidate pool size: {len(candidates)}")
    print(f"[*] Total search space: {total_combinations:,} combinations")
    
    start_time = time.time()
    for count, comb in enumerate(itertools.product(candidates, repeat=k), 1):
        # Assemble candidate phrase
        candidate_phrase = list(template)
        for idx, word in zip(missing_indices, comb):
            candidate_phrase[idx] = word
        
        full_phrase = " ".join(candidate_phrase)
        
        # Verify candidate
        if verify_fn(full_phrase):
            elapsed = time.time() - start_time
            print(f"\n[★] SUCCESS! Matching phrase found in {elapsed:.2f}s ({count:,} attempts):")
            print(f"    --> {full_phrase}")
            return full_phrase

        if count % 2000 == 0:
            print(f"  [>] Tested {count:,} / {total_combinations:,} combinations...")

    print("[-] Exhausted search space without match.")
    return None

if __name__ == "__main__":
    # Example template with 2 missing words
    sample_template = ["abandon", "abandon", "???", "about", "legal", "winner", "thank", "year", "wave", "sausage", "worth", "???"]
    sample_candidates = ["ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd"]
    
    # Mock verification function
    def mock_verifier(phrase: str) -> bool:
        seed = derive_bip39_seed(phrase)
        # Check specific condition (e.g. prefix match on seed hash)
        return seed[:2] == b"\x42\x42"

    print("[*] Running Mnemonic Recovery Engine...")
    # recover_missing_words(sample_template, sample_candidates, mock_verifier)
```

---

## 5. Defensive & Real-World Relevance

- **Cryptographic Key Recovery:** Incident response teams use constrained combinatorial searches to restore corrupted backups and recovery phrases for lost institutional crypto assets.
- **Side-Channel & Shoulder Surfing Protection:** Understanding the entropy math ($ENT/32$) illustrates why masking even 2 or 3 words from a seed phrase on paper leaves it vulnerable to rapid brute-forcing if an attacker discovers a partial candidate pool.
- **Zero-Dependency Resilience:** CTF solvers and DFIR tools must avoid fragile high-level dependencies where possible; building on core cryptographic primitives (`hashlib`, `hmac`) guarantees portability across offline forensic environments.
