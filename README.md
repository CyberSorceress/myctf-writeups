# My CTF Learning Portfolio & Cybersecurity Knowledge Base

[![CTF-Writeups](https://img.shields.io/badge/CTF-Learning%20Portfolio-red.svg?style=for-the-badge&logo=target)](https://github.com/)
[![Domains](https://img.shields.io/badge/Domains-Crypto%20%7C%20Forensics%20%7C%20Pwn%20%7C%20Reversing%20%7C%20Web-blue.svg?style=for-the-badge)](https://github.com/)
[![Author](https://img.shields.io/badge/Author-Vedavalli-brightgreen.svg?style=for-the-badge)](mailto:cybersorceresspixie@gmail.com)
[![Status](https://img.shields.io/badge/Status-Actively%20Maintained-success.svg?style=for-the-badge)](https://github.com/)

Welcome to my **Capture The Flag (CTF) Learning Portfolio and Cybersecurity Master Knowledge Base**!  
This repository goes beyond traditional, flag-only writeups: it provides **generalized, topic-wise security engineering guides**, deep theoretical mechanics, reproducible solver scripts, and defensive takeaways across all major CTF disciplines.

---

##  About the Author

- **Name:** Vedavalli  
- **Focus:** Digital Forensics & Incident Response (DFIR), Applied Cryptography, Binary Exploitation, Reverse Engineering, and Web Application Security  
- **Contact:** [cybersorceresspixie@gmail.com](mailto:cybersorceresspixie@gmail.com)  
- **Portfolio Purpose:** Serving as a reproducible technical resource for security researchers, interview preparation, and CTF competitors.

---

## 🎯 Educational Philosophy: Generalized Solutions

In competitive security, capturing a flag is merely the proof of concept. The true value lies in extracting **generalized mental models**:
1. **Understand First Principles:** Why does the mathematical property ($A \oplus K \oplus K = A$, modular congruence, or BIP-39 checksum) work?
2. **Systematic Methodology:** What repeatable playbook isolates the vulnerability regardless of the specific CTF platform?
3. **Dual Perspective (Attacker & Defender):** How does this attack manifest in real enterprise incidents, and how do we harden production systems against it?
4. **Challenge Engineering:** Understanding how vulnerabilities are engineered makes breaking them intuitive.

---

## 📂 Master Topic Index & Curriculum

```
myctf-writeups/
├── 01-Cryptography/               # Classical ciphers, XOR, Base58Check, BIP-39, RSA, ECC
├── 02-Digital-Forensics/          # Image forensics, Draw.io XML extraction, File carving
├── 03-Windows-Forensics/          # Event ID 4624 analysis, PowerShell Script Block Logging
├── 04-Reverse-Engineering/        # Control flow tracing, Binary Ninja decompiler idioms
├── 05-Binary-Exploitation-Pwn/    # Array out-of-bounds, ret2win stack hijacking
├── 06-Programming-CTF/            # O(N) modular arithmetic, parallel combinatorial search
├── 07-Web-Security/               # DOM XSS, DOM clobbering, Clickjacking UI redressing
├── 08-Challenge-Development/      # ACN-CTF track design, Mnemonic Trap authoring
└── 09-Cheatsheets-and-Templates/  # 10-point writeup template, master tool cheat sheets
```

### 1. [Cryptography & Encoding](./01-Cryptography/)
- [01-Base64-and-Multi-Layer-Encoding.md](./01-Cryptography/01-Base64-and-Multi-Layer-Encoding.md): Base64 mechanics, padding, entropy, unpeeling nested encodings, and intermediate Caesar shift analysis (`wpjvJAM{...}`).
- [02-XOR-and-Byte-Manipulation.md](./01-Cryptography/02-XOR-and-Byte-Manipulation.md): Bitwise XOR properties, repeating-key cryptanalysis, Known-Plaintext Attacks (KPA), and solving `XORnado` (`womp`).
- [03-Bitcoin-and-Blockchain-Crypto.md](./01-Cryptography/03-Bitcoin-and-Blockchain-Crypto.md): Base58Check decoding, double-SHA256 checksums, Satoshi conversion (`0x05F5E100`), and `Bitcoin Whisper`.
- [04-Mnemonic-Recovery-and-BIP39.md](./01-Cryptography/04-Mnemonic-Recovery-and-BIP39.md): BIP-39 architecture, PBKDF2 seed derivation, combinatorial search space ($n^k$), and the `Mnemonic Trap` case study.
- [05-Classical-Ciphers.md](./01-Cryptography/05-Classical-Ciphers.md): Substitution, Vigenère, Index of Coincidence ($IoC$), Kasiski examination, and ACN-CTF classical tracks (`Thunder Morse`, `Forecast Grid`, `Monk Cipher`).
- [06-Public-Key-and-Advanced-Crypto.md](./01-Cryptography/06-Public-Key-and-Advanced-Crypto.md): RSA parameter leakage (small $e$, close $p, q$ Fermat factorization, Wiener's small-$d$), ECDSA nonce reuse, and timing channels.

### 2. [Digital Forensics & Steganography](./02-Digital-Forensics/)
- [01-Image-Forensics-and-Steganography.md](./02-Digital-Forensics/01-Image-Forensics-and-Steganography.md): PNG/JPEG specifications, magic bytes, LSB steganography, Error Level Analysis (ELA), and trailing overlay carving (`RICK`).
- [02-Document-and-Diagram-Forensics.md](./02-Digital-Forensics/02-Document-and-Diagram-Forensics.md): Embedded XML in Draw.io PNGs (`tEXt`/`zTXt` chunks), deflate streams, and harvesting cell values (`mne{leaky_stuff_in_this_file}`).
- [03-File-Analysis-and-Carving-Playbook.md](./02-Digital-Forensics/03-File-Analysis-and-Carving-Playbook.md): Master file signature table, repairing corrupted headers, and raw binary carving.

### 3. [Windows Forensics & Threat Hunting](./03-Windows-Forensics/)
- [01-Windows-Security-Logon-Analysis-EventID-4624.md](./03-Windows-Forensics/01-Windows-Security-Logon-Analysis-EventID-4624.md): Windows Logon Types (2, 3, 5, 10), correlating Logon IDs, and solving the mystery of `Workstation Name: -` (`mne{HOSTNAME}`).
- [02-PowerShell-Threat-Hunting-Script-Block-Logging.md](./03-Windows-Forensics/02-PowerShell-Threat-Hunting-Script-Block-Logging.md): Event ID 4104 Script Block Logging, hunting persistence via clustered tasks (`Set-ClusteredScheduledTask`), and AMSI deobfuscation.

### 4. [Reverse Engineering](./04-Reverse-Engineering/)
- [01-Control-Flow-and-Execution-Tracing.md](./04-Reverse-Engineering/01-Control-Flow-and-Execution-Tracing.md): Control Flow Graphs (CFG), branch inversion, code instrumentation, and path navigation in `WINDING ROADS` (`flag{GGCIKNAKOEDKSTCK}`).
- [02-Static-Analysis-and-Decompilation.md](./04-Reverse-Engineering/02-Static-Analysis-and-Decompilation.md): Decompiler architectures (Binary Ninja / Ghidra), compiler optimizations (`& 3` for `% 4`), and stack variable recovery.

### 5. [Binary Exploitation (Pwn)](./05-Binary-Exploitation-Pwn/)
- [01-Array-Out-of-Bounds-and-Control-Hijack.md](./05-Binary-Exploitation-Pwn/01-Array-Out-of-Bounds-and-Control-Hijack.md): Process memory anatomy, stack frame layout, negative array indexing, GDB disassembly, and redirecting control flow to `shell()` in `HackIndex` (`flag{klKib5Bm0czV}`).

### 6. [Programming & Algorithmic CTFs](./06-Programming-CTF/)
- [01-Modular-Arithmetic-and-Data-Streaming.md](./06-Programming-CTF/01-Modular-Arithmetic-and-Data-Streaming.md): Streaming I/O, $O(N)$ remainder frequency maps, socket automation, and `INFERNO CTF - Level 1: LIMBO` (6,028 pairs divisible by 67).
- [02-Combinatorial-Search-and-Optimization.md](./06-Programming-CTF/02-Combinatorial-Search-and-Optimization.md): State space calculation ($n^k$), early constraint pruning, and parallel Python multiprocessing.

### 7. [Web Application Security Labs](./07-Web-Security/)
- [01-DOM-Based-Vulnerabilities-and-Cookie-Manipulation.md](./07-Web-Security/01-DOM-Based-Vulnerabilities-and-Cookie-Manipulation.md): DOM XSS sources and sinks, client-side cookie manipulation (`lastViewedProduct`), and exploit server delivery.
- [02-DOM-Clobbering-and-Sanitizer-Bypasses.md](./07-Web-Security/02-DOM-Clobbering-and-Sanitizer-Bypasses.md): Browser named property resolution, clobbering `.attributes`, bypassing HTML filters, and autofocus triggering via `#x`.
- [03-Clickjacking-and-UI-Redressing.md](./07-Web-Security/03-Clickjacking-and-UI-Redressing.md): Transparent `<iframe>` CSS overlays, URL prefilling (`pwned@evil.com`), CSP `frame-ancestors`, and anti-framing defenses.

### 8. [CTF Challenge Development](./08-Challenge-Development/)
- [01-CTF-Track-Architecture-and-Design.md](./08-Challenge-Development/01-CTF-Track-Architecture-and-Design.md): Educational challenge design, difficulty progression, anti-guesswork principles, and automated CI/CD solver harnesses.
- [02-Designing-Mnemonic-Trap-and-Bitcoin-Whisper.md](./08-Challenge-Development/02-Designing-Mnemonic-Trap-and-Bitcoin-Whisper.md): Case study on authoring deterministic blockchain and mnemonic challenges without fragile third-party dependencies.

### 9. [Cheatsheets & Templates](./09-Cheatsheets-and-Templates/)
- [01-Universal-CTF-Writeup-Template.md](./09-Cheatsheets-and-Templates/01-Universal-CTF-Writeup-Template.md): The standardized 10-point writeup model for documenting future challenges.
- [02-Cybersecurity-Tools-and-Commands-Cheatsheet.md](./09-Cheatsheets-and-Templates/02-Cybersecurity-Tools-and-Commands-Cheatsheet.md): Command cheatsheet covering GDB, pwntools, binwalk, exiftool, PowerShell EVTX, Hashcat, and CyberChef.

---

## 📊 Consolidated Challenge & Topic Inventory

| # | Challenge / Lab | Primary Domain | Core Concepts | Documented Status |
| :---: | :--- | :--- | :--- | :---: |
| 1 | **Double Base64 Decoding** | Encoding | Multi-layer Base64, Padding, Caesar shift detection | [Analyzed](./01-Cryptography/01-Base64-and-Multi-Layer-Encoding.md) |
| 2 | **Bitcoin Whisper** | Blockchain / Crypto | Base58Check payload decode, XOR with 100M satoshis | [Solved](./01-Cryptography/03-Bitcoin-and-Blockchain-Crypto.md) |
| 3 | **Mnemonic Trap** | Crypto / Brute Force | BIP-39 entropy, PBKDF2, $20^3$ combinatorial search | [Engineered](./01-Cryptography/04-Mnemonic-Recovery-and-BIP39.md) |
| 4 | **XORnado** | Crypto / Reverse Eng | Binary Ninja, repeating XOR (`womp`), modulo optimization | [Solved](./Crypto/XORnado.md) |
| 5 | **Thunder Morse** | Classical Crypto | Audio signal timing, dit/dah pulse interpretation | [Designed](./01-Cryptography/05-Classical-Ciphers.md) |
| 6 | **Forecast Grid** | Classical Crypto | Vigenère polyalphabetic substitution, narrative clues | [Designed](./01-Cryptography/05-Classical-Ciphers.md) |
| 7 | **Monk Cipher** | Classical Crypto | Cistercian / Trithemius medieval numeric substitution | [Designed](./01-Cryptography/05-Classical-Ciphers.md) |
| 8 | **Layered Encryption** | Cryptography | Multi-pass reversible encryption pipelines | [Designed](./08-Challenge-Development/01-CTF-Track-Architecture-and-Design.md) |
| 9 | **Stego + Crypto** | Forensics / Crypto | Multi-stage steganographic extraction & cryptanalysis | [Designed](./08-Challenge-Development/01-CTF-Track-Architecture-and-Design.md) |
| 10 | **RSA Leakage** | Public-Key Crypto | Small $e$, Fermat close prime factorization, Wiener attack | [Analyzed](./01-Cryptography/06-Public-Key-and-Advanced-Crypto.md) |
| 11 | **ECC / RNG / Timing** | Applied Crypto | ECDSA nonce reuse ($k_1 = k_2$), timing side-channels | [Analyzed](./01-Cryptography/06-Public-Key-and-Advanced-Crypto.md) |
| 12 | **RICK** | Digital Forensics | PNG magic bytes, FotoForensics ELA, trailing overlay data | [Solved](./02-Digital-Forensics/01-Image-Forensics-and-Steganography.md) |
| 13 | **Draw.io Embedded XML** | File Forensics | PNG `tEXt` chunks, deflate inflation, XML DOM traversal | [Solved](./02-Digital-Forensics/02-Document-and-Diagram-Forensics.md) |
| 14 | **Windows Event Logs** | Windows Forensics | Event ID 4624, Logon Type 5, correlating attacker hostname | [Analyzed](./03-Windows-Forensics/01-Windows-Security-Logon-Analysis-EventID-4624.md) |
| 15 | **PowerShell Script Logging** | Threat Hunting | Event ID 4104, clustered scheduled task backdoors | [Analyzed](./03-Windows-Forensics/02-PowerShell-Threat-Hunting-Script-Block-Logging.md) |
| 16 | **WINDING ROADS** | Reverse Engineering | ZIP extraction, CFG tracing, dynamic instrumentation | [Solved](./04-Reverse-Engineering/01-Control-Flow-and-Execution-Tracing.md) |
| 17 | **Hack Index** | Binary Exploitation | x86 stack layout, negative index OOB write, ret2win | [Solved](./pwn/HackIndex.md) |
| 18 | **LIMBO (INFERNO CTF)** | Competitive Coding | Streaming I/O, $O(N)$ modular arithmetic ($(a+b)\%67==0$) | [Solved](./06-Programming-CTF/01-Modular-Arithmetic-and-Data-Streaming.md) |
| 19 | **DOM Cookie Manipulation** | Web Security Lab | Source-to-sink data flow, `document.write`, exploit server | [Solved](./07-Web-Security/01-DOM-Based-Vulnerabilities-and-Cookie-Manipulation.md) |
| 20 | **DOM Clobbering Filter Bypass** | Web Security Lab | Named property resolution, clobbering `.attributes`, `#x` | [Solved](./07-Web-Security/02-DOM-Clobbering-and-Sanitizer-Bypasses.md) |
| 21 | **Clickjacking Prefilled Form** | Web Security Lab | Transparent iframe redressing, CSS z-index, anti-framing | [Solved](./07-Web-Security/03-Clickjacking-and-UI-Redressing.md) |

---

## 🛠️ The 10-Point Writeup Standard

Every writeup in this repository follows a rigorous 10-point standard to ensure clarity, rigor, and reproducibility:
1. **Problem Statement:** Exact prompt, points, and constraints.
2. **Initial Observations & Triage:** File signatures, `checksec`, hexdumps, network captures.
3. **Core Concepts:** Mathematical foundations and protocol specifications.
4. **Investigation & Methodology:** Chronological, reasoned walkthrough of the solution path.
5. **Errors & Dead Ends:** Diagnostic triage of failed attempts and invalid assumptions.
6. **Solution & Exploit Script:** Tested, clean Python or bash implementation.
7. **Flag:** Verified capture string.
8. **What I Learned:** Concrete, reusable technical takeaways.
9. **Defensive & Real-World Relevance:** Industry impact, MITRE ATT&CK mappings, and enterprise hardening.
10. **References:** Official RFCs, CVE links, and research papers.

---

##  Contributing & Collaboration

Feel free to open an **Issue** or submit a **Pull Request** if you have questions, notice potential optimizations in the solvers, or want to collaborate on upcoming CTF competitions!

---

## ⚠️ Disclaimer

All writeups, scripts, and demonstrations in this repository are for **educational and defensive research purposes only**. They are intended to assist students, defenders, and researchers in understanding vulnerabilities to secure systems. Unauthorized testing against systems without explicit prior consent is strictly illegal.

---

⭐ *If you find these guides and writeups helpful in your security journey, don't forget to star this repository on GitHub!*
