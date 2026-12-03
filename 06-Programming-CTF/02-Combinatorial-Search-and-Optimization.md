# Combinatorial Search & Algorithmic Optimization

- **Category:** Algorithmic Problem Solving & Brute Force Optimization
- **Skill Level:** Intermediate to Advanced
- **Primary Concepts:** Combinatorial Complexity ($n^k$), Cartesian Products (`itertools.product`), Constraint Pruning, Multiprocessing in Python (`ProcessPoolExecutor`), Early-Exit Heuristics
- **Case Study:** Algorithmic State-Space Search in `Mnemonic Trap`

---

## 1. Theoretical Foundations

### 1.1 The Combinatorial Explosion Problem
In security challenges, brute-force search is often framed as an algorithmic state space exploration:
- For $k$ unknown variables, each with $n$ candidate choices:
  $$\text{Total Search Space } S = n^k$$
- If evaluating each candidate requires an expensive cryptographic transformation (e.g., PBKDF2 with 2048 iterations of HMAC-SHA512):
  $$\text{Total Execution Time } T = S \times t_{\text{crypto}}$$
- If $t_{\text{crypto}} = 1 \text{ ms}$:
  - $S = 8{,}000 \implies T = 8 \text{ seconds}$.
  - $S = 1{,}000{,}000 \implies T = 1{,}000 \text{ seconds} \approx 16.6 \text{ minutes}$.
  - $S = 10^9 \implies T = 11.5 \text{ days}$.

### 1.2 Constraint Pruning & Early-Exit Optimization
The most critical rule in combinatorial search: **Filter before transforming**.

```
[ Candidate Tuple Generation ]
              │
              ▼
    [ Fast Checksum / Syntax Filter ]  <-- Takes ~10 nanoseconds
              │
         Valid?
         ├── NO  ──> Discard candidate immediately (Skips expensive step)
         │
         └── YES ──> [ Heavy Cryptographic Derivation (PBKDF2) ] <-- Takes ~1 millisecond
                          │
                          ▼
                 [ Target Verification ]
```
By placing a lightweight constraint check (such as BIP-39 checksum bits or known character format constraints) in front of the cryptographic derivation, over **93% of unviable branches** are pruned instantly without running PBKDF2.

---

## 2. Reusable High-Performance Parallel Search Engine

```python
#!/usr/bin/env python3
"""
parallel_search.py
A parallelized, chunk-based combinatorial search framework utilizing all available CPU cores.
"""

import itertools
import os
import time
from concurrent.futures import ProcessPoolExecutor

def fast_checksum_filter(candidate_tuple: tuple[str, ...]) -> bool:
    """
    Lightweight heuristic test to prune unviable branches before running expensive hashes.
    """
    # Example heuristic: sum of lengths must be even
    return sum(len(w) for w in candidate_tuple) % 2 == 0

def expensive_verification_task(candidate_chunk: list[tuple[str, ...]]) -> tuple[str, ...] | None:
    """
    Worker function executed in parallel across CPU cores.
    """
    for candidate in candidate_chunk:
        if not fast_checksum_filter(candidate):
            continue  # Pruned instantly!

        # Simulate heavy cryptographic work (e.g., PBKDF2 / SHA-512)
        import hashlib
        combined = "-".join(candidate).encode("utf-8")
        h = hashlib.pbkdf2_hmac("sha256", combined, b"salt", iterations=1000)

        # Target condition
        if h.startswith(b"\x00\x00\x00"):
            return candidate

    return None

def run_parallel_combinatorial_search(candidates: list[str], k: int = 3, chunk_size: int = 500):
    total_space = len(candidates) ** k
    cpu_cores = os.cpu_count() or 4
    print(f"[*] Total Combinatorial Search Space: {total_space:,}")
    print(f"[*] Utilizing {cpu_cores} parallel CPU worker processes.")

    # Generator for Cartesian product
    product_gen = itertools.product(candidates, repeat=k)

    def chunked_generator():
        while True:
            chunk = list(itertools.islice(product_gen, chunk_size))
            if not chunk:
                break
            yield chunk

    start = time.time()
    with ProcessPoolExecutor(max_workers=cpu_cores) as executor:
        for result in executor.map(expensive_verification_task, chunked_generator()):
            if result:
                elapsed = time.time() - start
                print(f"\n[★] MATCH FOUND in {elapsed:.2f}s: {result}")
                return result

    print("[-] Search completed without match.")
    return None

if __name__ == "__main__":
    # Test execution
    words = [f"word_{i}" for i in range(15)]
    # run_parallel_combinatorial_search(words, k=3)
```

---

## 3. Defensive & Real-World Relevance

- **Password Policy Design:** Analyzing combinatorial search spaces demonstrates why length exponentially outpaces complexity. An 8-character password with symbols has $94^8 \approx 6 \times 10^{15}$ combinations, whereas a 16-character passphrase using only lowercase letters has $26^{16} \approx 4.3 \times 10^{22}$ combinations.
- **Side-Channel Timing Defense:** When implementing verification checks in authentication protocols, developers must avoid early exits that leak timing information (e.g., using `hmac.compare_digest()` for constant-time comparisons).
- **Incident Response Password Auditing:** Threat intelligence teams use hash cracking clusters (Hashcat, John the Ripper) with mask attacks and rule-based generation to simulate adversarial credential attacks against recovered corporate Active Directory NTDS.dit databases.
