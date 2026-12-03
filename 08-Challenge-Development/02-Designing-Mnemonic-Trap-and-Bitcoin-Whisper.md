# Challenge Authoring Case Study: Designing Mnemonic Trap & Bitcoin Whisper

- **Category:** CTF Challenge Engineering
- **Skill Level:** Advanced
- **Primary Concepts:** Deterministic Key Derivation, Candidate Pool Construction, Bitcoin Base58Check Encoding Pipelines, BIP-39 Checksum Validation Engineering, Anti-Dependency Fragility
- **Projects:** `Mnemonic Trap` & `Bitcoin Whisper` (ACN-CTF 4th Edition)

---

## 1. Engineering "Bitcoin Whisper"

### 1.1 Design Objective
Create an intermediate cryptography challenge that requires players to:
1. Understand the difference between Base64 and Bitcoin's **Base58Check** encoding.
2. Decode Bitcoin addresses back to raw byte payloads while validating the 4-byte double-SHA256 checksum.
3. Decrypt the payload using a key derived from a narrative clue ("100 million satoshis").

### 1.2 Pipeline Architecture

```
[ Target Flag: acnctf{bitcoin_whisper_uncovered} ]
                       │
                       ▼
    [ Split into 20-byte Payload Blocks ]
                       │
                       ▼
    [ XOR with 4-byte Satoshi Key: 0x05F5E100 ]
                       │
                       ▼
    [ Prepend Version Byte: 0x00 (Mainnet P2PKH) ]
                       │
                       ▼
    [ Calculate Checksum: SHA256(SHA256(version + payload))[0:4] ]
                       │
                       ▼
    [ Encode to Base58Check Address ]
                       │
                       ▼
[ Output: Distributed Challenge Addresses ]
```

### 1.3 Challenge Author Implementation Script
```python
import hashlib

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, 'big')
    chars = []
    while n > 0:
        n, r = divmod(n, 58)
        chars.append(B58_ALPHABET[r])
    # Leading zeros
    pad = 0
    for byte in b:
        if byte == 0:
            pad += 1
        else:
            break
    return '1' * pad + ''.join(reversed(chars))

def create_challenge_address(payload_20b: bytes, satoshi_key: int = 100_000_000) -> str:
    key_bytes = satoshi_key.to_bytes(4, 'big')
    # XOR obfuscation
    obfuscated = bytes([b ^ key_bytes[i % 4] for i, b in enumerate(payload_20b)])
    # Version byte 0x00 for Bitcoin mainnet
    versioned = b"\x00" + obfuscated
    # Double SHA-256 Checksum
    checksum = hashlib.sha256(hashlib.sha256(versioned).digest()).digest()[:4]
    return b58encode(versioned + checksum)
```

---

## 2. Engineering "Mnemonic Trap"

### 2.1 Design Objective
Develop a challenging puzzle where players recover a corrupted 12-word cryptocurrency mnemonic seed phrase using a candidate pool and transaction verification.

### 2.2 Controlling Search Space Complexity
If 3 words are missing from a standard BIP-39 dictionary of 2048 words, the search space is:
$$2048^3 \approx 8.58 \times 10^9 \text{ combinations}$$
This is too large for competitors using standard Python scripts during a 24-hour CTF.

**Author Calibration:**
- Supply a curated `candidates.txt` containing 20 words.
- Search space:
  $$20^3 = 8{,}000 \text{ combinations}$$
- A single-threaded Python script evaluates $8{,}000$ combinations in under 2 seconds.

### 2.3 Challenge Verification Engine
Rather than merely asking players to find any valid BIP-39 phrase (which has multiple valid checksums), the authoring engine provides `transactions.json`:
1. The correct mnemonic derives a master private key via PBKDF2 (`HMAC-SHA512`, 2048 rounds).
2. The derived key generates a specific public address.
3. The address matches an entry in `transactions.json`, confirming the authentic solution.

### 2.4 Lessons Learned in Challenge Maintenance
- **Avoid Heavy Third-Party Dependencies:** Relying on external modules like `bip_utils` caused solver failures for players due to minor version incompatibilities. Writing the challenge with Python's built-in `hashlib` and `hmac` ensures total portability.
- **Support Custom Dictionaries (Option B):** If challenge candidates use thematic or non-standard words, challenge instructions must explicitly state whether strict BIP-39 English dictionary checks apply.
