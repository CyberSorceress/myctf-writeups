# Cybersecurity & CTF Tools Cheatsheet

- **Category:** Reference & Cheat Sheets
- **Audience:** CTF Competitors, Security Researchers, DFIR Analysts
- **Coverage:** Linux CLI, Cryptography, Digital Forensics, Windows Event Logs, Reverse Engineering, Binary Exploitation, and Web Security

---

## 1. Quick Triage & Linux Command Line

```bash
# File identification and magic bytes
file -b --mime-type target_file
xxd -l 64 target_file             # Inspect first 64 bytes in hex
hexdump -C -n 128 target_file

# Extract readable ASCII & Unicode strings
strings -a -n 8 target_file       # Strings of length >= 8
strings -e l target_file          # 16-bit little-endian Unicode strings (Windows)

# Find flag patterns directly across files
grep -rE "flag\{|acnctf\{|ctf\{" .
```

---

## 2. Cryptography & Encoding

### 2.1 Python Cryptography Quick Commands
```python
# Base64 Decode
import base64
base64.b64decode("SGVsbG8=").decode()

# Hex to ASCII
bytes.fromhex("666c6167").decode()

# Fast Single-Byte XOR
cipher = b"\x1a\x1b\x1c"
plain = bytes([b ^ 0x42 for b in cipher])

# SHA-256 / MD5 Hashing
import hashlib
hashlib.sha256(b"admin").hexdigest()
hashlib.md5(b"admin").hexdigest()

# PBKDF2 HMAC-SHA512 (BIP-39 style)
seed = hashlib.pbkdf2_hmac("sha512", b"mnemonic phrase", b"mnemonic", 2048)
```

### 2.2 Hashcat Mode Cheat Sheet
```bash
# Hashcat command syntax: hashcat -m <MODE> -a 0 hashes.txt wordlist.txt
hashcat -m 0 hashes.txt rockyou.txt     # MD5
hashcat -m 1000 hashes.txt rockyou.txt  # NTLM (Windows Active Directory)
hashcat -m 1400 hashes.txt rockyou.txt  # SHA-256
hashcat -m 1800 hashes.txt rockyou.txt  # SHA-512 (Unix /etc/shadow)
hashcat -m 3200 hashes.txt rockyou.txt  # bcrypt
```

---

## 3. Digital Forensics & Steganography

```bash
# Extract embedded archives & payloads
binwalk -Me image.png                 # Recursive extraction

# Inspect and strip image metadata
exiftool image.jpg                    # Read all EXIF tags
exiftool -all= image.jpg              # Strip all metadata (sanitization)

# PNG integrity and chunk validation
pngcheck -vtp image.png

# LSB Steganography detection (PNG/BMP)
zsteg -a image.png                    # Test all LSB channels automatically
zsteg image.png -E "b1,bgr,lsb,xy"    # Extract specific channel payload

# Steghide (JPEG steganography)
steghide info image.jpg
steghide extract -sf image.jpg -p "password"

# Carve specific byte ranges with dd
dd if=raw_disk.img of=carved.png bs=1 skip=1048576 count=45020
```

---

## 4. Windows Event Logs & Threat Hunting (PowerShell)

### 4.1 Master Event ID Quick Reference
| Event ID | Log Provider | Description |
| :---: | :--- | :--- |
| **4624** | Security | Successful Logon (Type 2=Console, 3=Network, 5=Service, 10=RDP) |
| **4625** | Security | Failed Logon Attempt (Brute-force indicator) |
| **4672** | Security | Special Privileges Assigned to New Logon (Admin logon) |
| **4688** | Security | New Process Created (Requires command-line audit policy) |
| **7045** | System | A service was installed in the system (Persistence / PsExec) |
| **4104** | PowerShell Operational | Script Block Logging (Captures full executed script code) |
| **1102** | Security | The audit log was cleared (Anti-forensics indicator) |

### 4.2 PowerShell Threat Hunting One-Liners
```powershell
# Hunt for Remote Network Logons (Type 3) with source IPs
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 100 |
    Where-Object { $_.Properties[8].Value -eq 3 } |
    Select-Object TimeCreated, @{N='User';E={$_.Properties[5].Value}},
                  @{N='Workstation';E={$_.Properties[11].Value}},
                  @{N='IP';E={$_.Properties[18].Value}}

# Extract Malicious PowerShell Script Blocks (Event ID 4104)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} |
    Where-Object { $_.Message -match "DownloadString|EncodedCommand|ScheduledTask|IEX" } |
    Format-List TimeCreated, Message
```

---

## 5. Reverse Engineering & Binary Exploitation (Pwn)

### 5.1 GDB & Peda / GEF Commands
```text
gdb ./binary
checksec                          # Inspect ASLR, NX, Canary, PIE
info functions                    # List all binary functions
disas main                        # Disassemble main function
disas shell                       # Disassemble target win function
b *0x080491c2                     # Set breakpoint at specific address
r < <(python3 exploit.py)         # Run with piped input
x/20wx $esp                       # Examine 20 words from stack pointer in hex
x/s $rax                          # Examine string at register RAX
```

### 5.2 Pwntools Template
```python
from pwn import *

context.update(arch='i386', os='linux')
# p = process('./chall')
# p = remote('ctf.target.org', 1337)

# Craft payload
payload = b"A" * 64 + p32(0x080491c2)
# p.sendline(payload)
# p.interactive()
```

---

## 6. Web Application Security & Client-Side

### 6.1 Curl Prototyping
```bash
# Send POST with custom cookies and headers
curl -X POST "https://target.com/api/update" \
     -H "Content-Type: application/json" \
     -H "Cookie: session=xyz; lastViewedProduct=1" \
     -d '{"email":"pwned@evil.com"}'

# Test CORS misconfiguration
curl -H "Origin: https://attacker.com" -I "https://target.com/profile"
```

### 6.2 Key DOM XSS Sinks & Sources
- **Sources:** `location.search`, `location.hash`, `document.cookie`, `document.referrer`, `window.name`
- **Sinks:** `document.write()`, `element.innerHTML`, `element.outerHTML`, `eval()`, `setTimeout()`, `location.href`
- **DOM Clobbering Payloads:**
  ```html
  <form id="x" tabindex="1" onfocus="print()"><input id="attributes"></form>
  ```
- **Clickjacking Iframe Wrapper:**
  ```html
  <iframe src="https://target.com" style="opacity:0.0001; position:absolute; top:100px; left:50px; z-index:2;"></iframe>
  ```
