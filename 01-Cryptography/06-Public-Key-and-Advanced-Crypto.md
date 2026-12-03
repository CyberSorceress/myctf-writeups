# Public-Key Cryptography, RSA Leakage & ECC/RNG Pitfalls

- **Category:** Cryptography
- **Skill Level:** Intermediate to Advanced
- **Primary Concepts:** RSA Mathematical Architecture, Parameter Leakage, Fermat Factorization, Wiener's Small-$d$ Attack, Common Modulus Attacks, ECDSA Nonce Reuse, Timing Side-Channels
- **Themes Covered:** `RSA Leakage`, `ECC / RNG / Timing` (ACN-CTF Track)

---

## 1. Theoretical Foundations

### 1.1 RSA Mathematical Structure
RSA security relies on the hardness of integer factorization:
1. Select two large primes $p, q$ ($p \ne q$).
2. Compute the modulus:
   $$n = p \cdot q$$
3. Compute Euler's totient function:
   $$\phi(n) = (p - 1)(q - 1)$$
4. Choose public exponent $e$ such that $\gcd(e, \phi(n)) = 1$ (typically $e = 65537$).
5. Compute private exponent $d$ via modular multiplicative inverse:
   $$d \equiv e^{-1} \pmod{\phi(n)} \iff e \cdot d \equiv 1 \pmod{\phi(n)}$$
6. **Encryption & Decryption:**
   $$c \equiv m^e \pmod n, \quad m \equiv c^d \pmod n$$

### 1.2 Common RSA CTF Vulnerabilities Matrix

| Vulnerability | Identifying Characteristic | Mathematical Mechanism | Solver / Attack |
| :--- | :--- | :--- | :--- |
| **Small Public Exponent ($e=3$)** | $e = 3$, unpadded $m$ | If $m^3 < n$, modular reduction never triggers ($c = m^3$) | $m = \sqrt[3]{c}$ (integer root) |
| **Close Primes ($p \approx q$)** | $|p - q| \le n^{1/4}$ | $n = \left(\frac{p+q}{2}\right)^2 - \left(\frac{p-q}{2}\right)^2 = a^2 - b^2$ | **Fermat's Factorization** |
| **Small Private Exponent ($d$)** | $d < \frac{1}{3} n^{1/4}$ | Convergents of continued fraction of $\frac{e}{n}$ | **Wiener's Attack** |
| **Shared Prime Factor** | Multiple public keys $(n_1, e), (n_2, e)$ | Vulnerable RNG generates shared prime $p$ | $p = \gcd(n_1, n_2)$ |
| **Common Modulus** | Same $n$, different $e_1, e_2$ ($\gcd(e_1, e_2)=1$) | Bezout's identity: $r \cdot e_1 + s \cdot e_2 = 1$ | $c_1^r \cdot c_2^s \equiv m \pmod n$ |
| **Factordb / Small Modulus** | $n < 1024$ bits | Composite readily factorable by ECM or databases | Lookup via `factordb.com` |

---

## 2. Elliptic Curve Cryptography (ECC) & Weak RNGs

### 2.1 The ECDSA Signature Scheme
Elliptic curve digital signatures use private scalar $d$ and base point $G$ with public point $Q = d \cdot G$.
For message hash $z$, signature $(r, s)$ is generated using random ephemeral nonce $k$:
$$R = k \cdot G = (x_1, y_1), \quad r = x_1 \pmod n$$
$$s = k^{-1}(z + r \cdot d) \pmod n$$

### 2.2 The Fatal Flaw: Nonce Reuse ($k_1 = k_2$)
If an adversary observes two signatures $(r, s_1)$ and $(r, s_2)$ sharing the same $r$ (meaning the same nonce $k$ was reused):
$$s_1 - s_2 = k^{-1}(z_1 - z_2) \pmod n$$
$$k \equiv \frac{z_1 - z_2}{s_1 - s_2} \pmod n$$
Once $k$ is computed, the private key $d$ is immediately recovered:
$$d \equiv \frac{s_1 \cdot k - z_1}{r} \pmod n$$
*(Famous real-world failure: The Sony PlayStation 3 ECDSA master signing key leak).*

---

## 3. Systematic Methodology: Breaking Public-Key Challenges

```
[ RSA / ECC Challenge Files: (n, e, c) ]
                    │
                    ▼
          [ Step 1: Query FactorDB ]
          • Check if n is already factored online.
                    │
                    ▼
          [ Step 2: Parameter Inspection ]
          • Is e = 3? Test integer root: gmpy2.iroot(c, 3).
          • Is e huge (close to n)? Test Wiener's attack for small d.
          • Is sqrt(n) close to an integer? Test Fermat's factorization.
                    │
                    ▼
          [ Step 3: Multi-Key Analysis ]
          • Are there multiple moduli? Compute pairwise GCDs:
            for n1, n2 in pairs: gcd(n1, n2)
                    │
                    ▼
          [ Step 4: Discrete Log / Nonce Check (If ECC) ]
          • Look for duplicate r values across signatures (Nonce reuse).
          • Check curve order for Pohlig-Hellman vulnerability (smooth curve order).
```

---

## 4. Reusable RSA & Public-Key Exploit Scripts

```python
#!/usr/bin/env python3
"""
rsa_attacks.py
Automated solver implementations for Fermat factorization, Wiener's attack, and GCD attacks.
"""

import math
from fractions import Fraction

def fermat_factorization(n: int, max_iter: int = 1_000_000) -> tuple[int, int] | None:
    """Factors n when p and q are close to each other."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    
    for _ in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            return p, q
        a += 1
    return None

def gcd_attack(moduli: list[int]) -> list[tuple[int, int]]:
    """Finds shared prime factors across a list of RSA moduli."""
    factors = []
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            common = math.gcd(moduli[i], moduli[j])
            if common > 1 and common != moduli[i]:
                print(f"[★] Shared factor found between key {i} and {j}!")
                print(f"    p = {common}")
                factors.append((moduli[i], common))
    return factors

def small_e_attack(c: int, e: int = 3) -> int | None:
    """Solves RSA when m^e < n (unpadded small e)."""
    # High precision integer root
    low = 0
    high = 1
    while high ** e <= c:
        high *= 2
    
    while low <= high:
        mid = (low + high) // 2
        pwr = mid ** e
        if pwr == c:
            return mid
        elif pwr < c:
            low = mid + 1
        else:
            high = mid - 1
    return None

def common_modulus_attack(n: int, e1: int, e2: int, c1: int, c2: int) -> int:
    """Recovers plaintext m given identical modulus n and coprime public exponents."""
    def egcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = egcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    gcd, r, s = egcd(e1, e2)
    # Ensure positive powers using modular inverse
    if r < 0:
        c1 = pow(c1, -1, n)
        r = -r
    if s < 0:
        c2 = pow(c2, -1, n)
        s = -s

    m = (pow(c1, r, n) * pow(c2, s, n)) % n
    return m

if __name__ == "__main__":
    print("[*] Public-Key Cryptanalysis Suite Ready.")
    # Example Fermat factorization demonstration
    p_sim = 1000000007
    q_sim = 1000000009
    n_sim = p_sim * q_sim
    print(f"[*] Factoring test modulus {n_sim} via Fermat...")
    factors = fermat_factorization(n_sim)
    print(f"[+] Recovered: {factors}")
```

---

## 5. Defensive & Real-World Relevance

- **Cryptographic Random Number Generators:** True entropy is required for public key pair generation and ephemeral nonces. Systems must use CSPRNGs (e.g., `/dev/urandom`, `CryptGenRandom`, `secrets` module in Python) rather than predictable PRNGs like `random()`.
- **Key Length & Standard Compliance:** Modern public keys must use at least 2048-bit (preferably 3072+ bit) moduli and constant-time arithmetic libraries to defend against side-channel and timing attacks.
- **Hardware Security Modules (HSMs):** Critical signing operations should reside inside HSMs or secure enclaves that enforce non-exportable private keys and hardened deterministic nonce generation (RFC 6979).
