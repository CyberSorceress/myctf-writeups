# Bitcoin & Blockchain Cryptography Playbook

- **Category:** Cryptography & Blockchain Security
- **Skill Level:** Intermediate to Advanced
- **Primary Concepts:** Base58Check encoding, Bitcoin address derivation, Satoshi unit conversions, Blockchain transaction anatomy, Covert data exfiltration via OP_RETURN
- **Case Study:** `Bitcoin Whisper` (ACN-CTF 4th Edition) — Flag: `acnctf{bitcoin_whisper_uncovered}`

---

## 1. Theoretical Foundations

### 1.1 Bitcoin Address Architecture & Base58Check
Bitcoin addresses do not use Base64 because characters like `0` (zero), `O` (capital o), `I` (capital i), and `l` (lowercase L) look ambiguous in print and fonts, and `+` and `/` cause issues with URL parsers.

Instead, Satoshi Nakamoto defined **Base58**, with alphabet:
```text
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

To prevent typos resulting in permanent coin loss, **Base58Check** appends an error-detecting checksum:
```
[ 1 Byte Version ] + [ 20 Bytes Payload (Hash160) ] + [ 4 Bytes Checksum ]
  (Total: 25 Bytes)
```
- **Payload:** Typically the RIPEMD-160 hash of the SHA-256 hash of the public key:
  $$\text{Hash160} = \text{RIPEMD160}(\text{SHA256}(\text{PublicKey}))$$
- **Checksum Calculation:**
  $$\text{Checksum} = \text{SHA256}(\text{SHA256}(\text{Version} \parallel \text{Payload}))[0:4]$$
- The full 25-byte array is converted to a big integer and mapped into Base58 characters, preserving leading zero bytes as `'1'`s.

```
+---------------+--------------------------------------+--------------------+
| Version (1B)  |     Hash160 Public Key Hash (20B)    | 4-Byte Checksum    |
+---------------+--------------------------------------+--------------------+
 0x00 (Mainnet)  0x1234567890abcdef1234567890abcdef...   First 4 bytes of 2xSHA
```

### 1.2 Bitcoin Denominations & Satoshi Math
- The smallest non-divisible unit on the Bitcoin ledger is the **Satoshi**.
- $1 \text{ Bitcoin (BTC)} = 100{,}000{,}000 \text{ Satoshis} = 10^8 \text{ satoshis}$.
- In hexadecimal:
  $$100{,}000{,}000_{10} = \text{0x05F5E100}_{16}$$
- This numeric constant appears frequently in CTF blockchain challenges as a key, salt, or initialization vector (IV).

### 1.3 Covert Data Storage in Blockchain Transactions
CTF creators and real-world adversaries hide information inside blockchain structures:
1. **OP_RETURN Outputs:** Script opcode allowing up to 80 bytes of arbitrary data to be written directly into an unspendable transaction output.
2. **Burn Addresses:** Generating vanity addresses that encode ASCII text (e.g., `1BitcoinEaterAddressDontSendf59kuE`).
3. **Multisig Public Key Fields:** Embedding raw byte strings instead of valid secp256k1 public points in 1-of-N or 2-of-N multisig transactions.

---

## 2. Systematic Methodology for Blockchain CTFs

```
[ Challenge Address / TXID / Raw Transaction ]
                      │
                      ▼
            [ Step 1: Format Identification ]
            • Starts with '1'? -> Legacy P2PKH Address (Base58Check)
            • Starts with '3'? -> P2SH Address (Base58Check)
            • Starts with 'bc1q'? -> SegWit Bech32 Address
            • 64-char Hex? -> Transaction ID (TXID) or Block Hash
                      │
                      ▼
            [ Step 2: Base58Check Decoding ]
            • Strip Base58 layer to recover 25 bytes.
            • Validate: Checksum matches SHA256(SHA256(data[:21]))[:4].
            • Isolate the 20-byte payload.
                      │
                      ▼
            [ Step 3: Inspect Payload for Text/Patterns ]
            • Is payload ASCII? Check character printable ranges.
            • Is payload XOR-encrypted? Check against clues:
              - Satoshi balance (0x05F5E100)
              - Block height
              - Timestamp
                      │
                      ▼
            [ Step 4: Assemble Fragmented Outputs ]
            • If multiple addresses were supplied, order and concatenate decoded slices.
```

---

## 3. Case Study: Bitcoin Whisper (ACN-CTF)

### Challenge Blueprint
- **Target:** Recover the flag hidden across encoded Bitcoin addresses using the challenge clue: *"100 million satoshis whisper the secret."*
- **Given Files:** `solve_it.py`, list of Bitcoin addresses.
- **Outcome:** `acnctf{bitcoin_whisper_uncovered}`

### Technical Execution
1. Decoded each address from Base58Check back to raw 25-byte buffers.
2. Extracted the inner 20-byte payloads.
3. Connected the 100 million satoshi clue to the 32-bit integer constant `100_000_000` (`0x05F5E100`).
4. Applied 4-byte repeating XOR with `b"\x05\xf5\xe1\x00"` across the extracted address bytes.
5. Concatenated the resulting ASCII fragments to reveal the flag.

---

## 4. Reusable Python Blockchain & Base58 Toolkit

```python
#!/usr/bin/env python3
"""
bitcoin_crypto_toolkit.py
Decodes Base58Check addresses, verifies double-SHA256 checksums, and provides byte manipulation utilities.
"""

import hashlib

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58decode(s: str) -> bytes:
    """Decodes a raw Base58 string to bytes without third-party dependencies."""
    num = 0
    for char in s:
        idx = B58_ALPHABET.find(char)
        if idx == -1:
            raise ValueError(f"Invalid Base58 character: {char}")
        num = num * 58 + idx

    # Convert integer to bytes
    res = []
    while num > 0:
        res.append(num & 0xFF)
        num >>= 8
    res = bytes(reversed(res))

    # Add back leading zero bytes for each leading '1'
    pad = 0
    for char in s:
        if char == '1':
            pad += 1
        else:
            break
    return (b'\x00' * pad) + res

def b58decode_check(address: str) -> tuple[int, bytes]:
    """
    Decodes a Base58Check address.
    Returns: (version_byte, 20_byte_payload)
    Raises: ValueError on checksum mismatch.
    """
    raw = b58decode(address)
    if len(raw) != 25:
        raise ValueError(f"Expected 25 bytes, got {len(raw)} bytes.")

    version = raw[0]
    payload = raw[1:21]
    checksum = raw[21:25]

    # Verify double-SHA256
    expected_checksum = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    if checksum != expected_checksum:
        raise ValueError(f"Checksum mismatch! Got {checksum.hex()}, expected {expected_checksum.hex()}")

    return version, payload

def solve_bitcoin_whisper(addresses: list[str], satoshi_val: int = 100_000_000) -> str:
    """
    XORs extracted Bitcoin payloads with the Satoshi integer key.
    """
    key_bytes = satoshi_val.to_bytes(4, byteorder='big')
    recovered_parts = []

    for addr in addresses:
        try:
            _, payload = b58decode_check(addr)
            # XOR each 4-byte block
            decrypted = bytes([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(payload)])
            recovered_parts.append(decrypted)
        except Exception as e:
            print(f"[-] Error processing {addr}: {e}")

    full_text = b"".join(recovered_parts).decode(errors="ignore")
    return full_text

if __name__ == "__main__":
    print("[*] Base58Check & Satoshi Toolkit ready.")
    # Example: 100M satoshis in hex
    satoshi_key = (100_000_000).to_bytes(4, byteorder='big')
    print(f"[+] 100 Million Satoshis in Hex: {satoshi_key.hex().upper()}")
```

---

## 5. Defensive & Real-World Relevance

- **Cryptocurrency Incident Response:** When investigating ransomware campaigns (e.g., LockBit, BlackCat), forensic analysts trace ransom payments across Bitcoin ledgers using transaction hashes, address clustering, and UTXO graph analysis.
- **Sanctions & AML Compliance:** Anti-Money Laundering (AML) heuristics rely on detecting deterministic address generation schemes, mixing services (CoinJoin), and peeling chains.
- **Smart Contract & Wallet Auditing:** Securing hierarchical deterministic (HD) wallet generation pipelines is critical to ensure private keys are never derived from predictable seeds or flawed entropy sources.
