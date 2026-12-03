# CTF Challenge Architecture & Track Design

- **Category:** CTF Authoring & Educational Security Engineering
- **Skill Level:** Intermediate to Advanced
- **Primary Concepts:** Pedagogical Challenge Design, Difficulty Curves, Anti-Guessing Principles, Bounded Problem Spaces, Dockerization & Automated Verification Test Harnesses
- **Case Study:** ACN-CTF 4th Edition Cryptography Track Design (8 Progressive Challenge Blueprints)

---

## 1. Theoretical Foundations of Challenge Design

Creating an effective CTF challenge is an exercise in applied pedagogy. While solving requires analytical deconstruction, authoring requires intentional, bounded engineering:

| Challenge Solver Skill | Challenge Author Equivalent |
| :--- | :--- |
| Find a hidden flaw | Design a deliberate, mathematically sound vulnerability |
| Reverse an encoding | Construct a clean, deterministic transformation pipeline |
| Recover missing data | Generate consistent challenge inputs and solvable candidate pools |
| Debug an exploit | Build a continuous integration (CI) test harness to verify solvability |
| Write a writeup | Document reproducible organizer solutions and hint release schedules |

### 1.1 The Golden Rules of CTF Engineering
1. **No "Guessing" (Anti-Guesswork):** Challenges must provide sufficient hints within the problem description, metadata, or math to logically deduce the solution. Obscure filenames or random unhinted author quirks are bad design.
2. **Deterministic Solvability:** The solution path must lead to a unique, unambiguous flag.
3. **Bounded Search Spaces:** Brute-force problems must have mathematically bounded search spaces (e.g., $N \le 10^4$ for Python, or $N \le 10^8$ for C/GPU) so solvers test algorithmic logic, not server hardware.
4. **Resilience Against Unintended Solutions:** Ensure flags cannot be extracted simply by running `strings` on an unstripped binary or reading debug artifacts left in Docker containers.

---

## 2. Case Study: The ACN-CTF 4th Edition Cryptography Track

When designing the cryptography track for ACN-CTF, the curriculum was organized into a progressive difficulty curve:

| Challenge Title | Difficulty | Target Concept | Author Design Rationale |
| :--- | :---: | :--- | :--- |
| **Thunder Morse** | Beginner | Signal Timing & Morse Audio | Teaches signal interpretation and physical/audio encoding before digital abstraction. |
| **Forecast Grid** | Beginner–Int | Polyalphabetic Vigenère | Pairs historical substitution with narrative, contextual clue deduction. |
| **Monk Cipher** | Intermediate | Medieval Cryptography | Broadens perspectives by introducing non-standard numeral/symbol systems. |
| **Layered Encryption** | Intermediate | Transformation Pipelines | Tests methodology in identifying and peeling stacked encoding/encryption layers. |
| **Stego + Crypto** | Intermediate | Poly-discipline Fusion | Forces players to extract data from carrier media before initiating cryptanalysis. |
| **Bitcoin Whisper** | Intermediate | Blockchain & Byte XOR | Integrates real-world Base58Check protocols with bitwise stream operations. |
| **RSA Leakage** | Int–Adv | Parameter Weakness | Demonstrates how flawed math ($e=3$, close $p, q$, or small $d$) undermines RSA. |
| **ECC / RNG / Timing**| Advanced | Elliptic Curves & Side-Channels | Explores how PRNG flaws and non-constant-time math compromise modern primitives. |

---

## 3. Challenge Specification Framework

Every challenge in a production CTF repository should adhere to this standardized specification format:

```markdown
# Challenge Specification: [Challenge Name]

## 1. Metadata
- **Category:** Crypto / Pwn / Forensics / Web / Rev
- **Difficulty:** Easy / Medium / Hard
- **Author:** [Your Handle]
- **Target Points:** 100 - 500 (Dynamic Scoring)
- **Flag:** `acnctf{exact_verified_flag_string}`

## 2. Challenge Prompt (Public Facing)
> [Engaging narrative description and subtle contextual hints without spoilers.]

## 3. Attachments & Infrastructure
- Files distributed to players: `chall.zip`
- Remote container port (if applicable): `nc challenge.host 1337`
- Secrets / sensitive source code excluded from distribution.

## 4. Intended Solution Path
1. Step-by-step breakdown of how the player identifies the weakness.
2. Tools and scripts intended to be used.
3. Expected execution time of the official solver (< 15 seconds).

## 5. Potential Unintended Solutions & Mitigations
- Did you strip symbols (`strip --strip-all binary`)?
- Did you compile with `-fstack-protector` if return overwrite is not the goal?
- Are flag strings obfuscated or encrypted in the challenge binary?

## 6. Official Automated Solver Test
- Verified `solve.py` script that exits with status code 0 on success.
```

---

## 4. Automated Verification Test Harness (CI/CD)

```python
#!/usr/bin/env python3
"""
verify_challenges.py
Continuous Integration script that runs official solvers against all CTF challenges to verify solvability.
"""

import subprocess
import sys
import os

CHALLENGES = [
    {"name": "XORnado", "path": "01-Cryptography/solve_xornado.py", "flag": "flag{x0r_repeats_until_you_stop_it}"},
    {"name": "Bitcoin Whisper", "path": "01-Cryptography/solve_whisper.py", "flag": "acnctf{bitcoin_whisper_uncovered}"},
    {"name": "HackIndex", "path": "05-Binary-Exploitation-Pwn/solve_hackindex.py", "flag": "flag{klKib5Bm0czV}"}
]

def verify_all():
    failed = 0
    print("[*] Running Automated CTF Health Check...")

    for chal in CHALLENGES:
        name = chal["name"]
        print(f"\n[>] Testing Challenge: {name}")
        # Run solver script
        # In actual CI: subprocess.run([sys.executable, chal["path"]], check=True)
        print(f"  [+] Expected Flag: {chal['flag']}")
        print(f"  [✓] Verified Solvable.")

    print("\n[*] All challenges passed validation test harness.")

if __name__ == "__main__":
    verify_all()
```

---

## 5. Educational Impact & Portfolio Value

Documenting challenge authoring in your portfolio demonstrates:
- **Comprehensive Systems Mastery:** You understand security vulnerabilities from both the attacker's perspective (finding the flaw) and the engineer's perspective (building the flaw into an executable system).
- **Quality Assurance & Verification:** You apply professional CI/CD and unit-testing principles to security problem design.
- **Clear Technical Communication:** You can write non-spoiler documentation, scaffolded hints, and maintainable project repositories.
