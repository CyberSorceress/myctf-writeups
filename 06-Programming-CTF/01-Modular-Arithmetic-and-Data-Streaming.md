# Programming CTFs: Modular Arithmetic & Data Streaming

- **Category:** Algorithmic Problem Solving & Competitive Programming
- **Skill Level:** Intermediate
- **Primary Concepts:** Modular Arithmetic Congruences, Streaming I/O for Large Datasets, Time Complexity Optimization ($O(N^2) \rightarrow O(N)$), Remainder Frequency Mapping, Socket-based CTF Automation
- **Case Study:** `INFERNO CTF` — Level 1: LIMBO (`lvl1_data.txt` — 6,028 Integer Pairs Divisible by 67)

---

## 1. Theoretical Foundations

### 1.1 Modular Congruence in Pair Summation
A standard problem across algorithmic CTFs involves identifying pairs of integers $(a, b)$ whose sum is divisible by an integer modulus $m$:
$$(a + b) \equiv 0 \pmod m \iff (a + b) \bmod m = 0$$

By modular arithmetic properties:
$$(a \bmod m + b \bmod m) \equiv 0 \pmod m$$
This implies that for a given integer $a$, a valid partner $b$ must satisfy:
$$b \bmod m = (m - (a \bmod m)) \bmod m$$

### 1.2 Algorithmic Complexity: Naive vs. Optimal

#### Case A: Independent Pairs (Line-by-Line Processing)
If the challenge asks to evaluate pairs explicitly defined per line in a file:
- **Condition:** For each pair $(a_i, b_i)$ on line $i$, check if $(a_i + b_i) \bmod m == 0$.
- **Time Complexity:** $O(N)$, where $N$ is the number of lines.
- **Memory Complexity:** $O(1)$ when processed as a stream generator (never loading the entire dataset into RAM at once).

#### Case B: Subset / All-Pairs Summation (Two-Sum Modular Variant)
If the challenge asks to find *any* two numbers in a large array $A$ of size $N$ that sum to a multiple of $m$:
- **Naive Nested Loop:** Testing all pairs takes $O(N^2)$ operations. For $N = 100{,}000$, $N^2 = 10^{10}$ operations (will time out on CTF servers).
- **Optimal Remainder Hash-Map:** Count remainders $r_i = a_i \bmod m$ in a frequency map of size $m$. Then compute pairs in $O(N + m)$ time.

---

## 2. Case Study: INFERNO CTF — Level 1: LIMBO

### Challenge Blueprint
- **Event:** INFERNO CTF (Level 1: LIMBO)
- **Dataset Provided:** `lvl1_data.txt` (Contains 6,028 integer pairs)
- **Target Objective:** Count the exact number of pairs whose sum is evenly divisible by 67 ($m = 67$).

### Implementation Strategy
1. **File Parsing Resilience:** Ensure lines with malformed whitespace, trailing comments, or unexpected line breaks are stripped cleanly.
2. **Streaming Generator:** Read line-by-line using a context manager (`with open(...) as f:`) so memory footprint remains negligible regardless of file size.
3. **Condition Check:** Apply `(a + b) % 67 == 0`.

---

## 3. High-Performance Modular Solver & Stream Processor

```python
#!/usr/bin/env python3
"""
limbo_solver.py
Processes large datasets of numerical pairs, filtering and counting modular arithmetic congruences.
"""

import sys
import os

def solve_limbo_pairs(file_path: str, modulus: int = 67) -> int:
    """
    Reads pairs of integers from file_path and counts pairs where (a + b) % modulus == 0.
    """
    if not os.path.exists(file_path):
        print(f"[-] Data file not found: {file_path}")
        return -1

    valid_pair_count = 0
    total_lines = 0
    malformed_lines = 0

    print(f"[*] Processing dataset: {file_path} (Target Modulus: {modulus})")

    with open(file_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue  # Skip comments or empty lines

            total_lines += 1
            tokens = line_str.split()
            if len(tokens) != 2:
                malformed_lines += 1
                continue

            try:
                a = int(tokens[0])
                b = int(tokens[1])
                if (a + b) % modulus == 0:
                    valid_pair_count += 1
            except ValueError:
                malformed_lines += 1

    print("\n[*] Processing Complete:")
    print(f"    Total Pairs Read:      {total_lines:,}")
    print(f"    Malformed Lines:       {malformed_lines:,}")
    print(f"    Pairs Divisible by {modulus}: {valid_pair_count:,}")
    return valid_pair_count

def solve_all_combinations_modular(numbers: list[int], m: int = 67) -> int:
    """
    Finds count of all pairs (i, j) with i < j such that (numbers[i] + numbers[j]) % m == 0 in O(N) time!
    """
    remainder_counts = [0] * m
    for num in numbers:
        remainder_counts[num % m] += 1

    # Pairs with remainder 0: choose(count[0], 2)
    total_pairs = (remainder_counts[0] * (remainder_counts[0] - 1)) // 2

    # Pairs with remainders i and m - i
    for r in range(1, (m // 2) + 1):
        if r == m - r:  # When m is even and r = m/2
            total_pairs += (remainder_counts[r] * (remainder_counts[r] - 1)) // 2
        else:
            total_pairs += remainder_counts[r] * remainder_counts[m - r]

    return total_pairs

if __name__ == "__main__":
    if len(sys.argv) > 1:
        solve_limbo_pairs(sys.argv[1], modulus=67)
    else:
        # Self-test demonstration
        print("[*] Running modular hash-map demo...")
        test_data = [67, 134, 10, 57, 20, 47, 5]
        matches = solve_all_combinations_modular(test_data, 67)
        print(f"[+] Total combinations divisible by 67: {matches}")
```

---

## 4. Socket Automation Template for Remote Programming CTFs

Many programming CTFs host the problem on a remote TCP socket that closes if answers are not returned within 2 seconds:

```python
#!/usr/bin/env python3
"""
socket_solver.py
Template for automated socket communication in fast-response programming CTF challenges.
"""

from pwn import *
import re

def solve_remote_challenge(host: str, port: int):
    r = remote(host, port)
    
    # Receive banner and problem description
    prompt = r.recvuntil(b"Submit your answer:")
    print(prompt.decode())
    
    # Extract data using regex or stream processing
    # Example: numbers = list(map(int, re.findall(r"\d+", prompt.decode())))
    
    # Calculate answer
    answer = 42 # Insert calculated result
    r.sendline(str(answer).encode())
    
    # Capture flag response
    flag_response = r.recvall()
    print(flag_response.decode())

if __name__ == "__main__":
    # solve_remote_challenge("inferno.ctf.org", 9001)
    pass
```

---

## 5. Defensive & Real-World Relevance

- **Algorithmic Complexity Attacks (ReDoS & HashDoS):** Adversaries exploit unoptimized algorithms ($O(N^2)$ or exponential regex) in web application backends to trigger Denial of Service by sending crafted payloads that force worst-case computation time.
- **High-Throughput SIEM Event Processing:** Enterprise security pipelines ingest billions of syslog events per day. Security engineers must design event correlation rules using streaming $O(N)$ hash tables to avoid telemetry queue saturation.
- **Cryptographic Hash Table Balancing:** Modular hash mapping ensures uniform load distribution in distributed firewall state tables, defending against state-exhaustion attacks.
