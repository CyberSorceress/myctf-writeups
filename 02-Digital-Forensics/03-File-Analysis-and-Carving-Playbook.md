# File Analysis, Signature Verification & Carving Playbook

- **Category:** Digital Forensics
- **Skill Level:** Intermediate
- **Primary Concepts:** Magic Bytes (File Signatures), Header-Footer Carving, Corrupted Header Reconstruction, CRC32 Checksum Validation, Forensic File Integrity
- **Applications:** Repairing Damaged Challenge Attachments & Memory Dump Artifact Extraction

---

## 1. Theoretical Foundations

### 1.1 Magic Bytes & File Signatures
Operating systems frequently rely on file extensions (`.png`, `.pdf`, `.zip`) to determine how to open a file. However, in digital forensics and CTFs, extensions are trivial to alter. Forensic tools determine file identity via **magic bytes** — fixed byte sequences at specific offsets (usually offset `0x00`).

### 1.2 Master File Signature Reference Table

| Format | Extension | Magic Bytes (Hex) | Trailer / Footer (Hex) | Offset |
| :--- | :--- | :--- | :--- | :--- |
| **PNG Image** | `.png` | `89 50 4E 47 0D 0A 1A 0A` | `49 45 4E 44 AE 42 60 82` | `0x00` |
| **JPEG Image** | `.jpg`, `.jpeg` | `FF D8 FF` | `FF D9` | `0x00` |
| **GIF Image** | `.gif` | `47 49 46 38 37 61` / `39 61` | `00 3B` | `0x00` |
| **PDF Document** | `.pdf` | `25 50 44 46` (`%PDF`) | `25 25 45 4F 46` (`%%EOF`) | `0x00` |
| **ZIP Archive** | `.zip`, `.docx`, `.jar` | `50 4B 03 04` | `50 4B 05 06` (EOCD) | `0x00` |
| **GZIP Stream** | `.gz` | `1F 8B 08` | N/A | `0x00` |
| **7-Zip Archive**| `.7z` | `37 7A BC AF 27 1C` | N/A | `0x00` |
| **Linux ELF** | binary | `7F 45 4C 46` (`.ELF`) | N/A | `0x00` |
| **Windows PE** | `.exe`, `.dll` | `4D 5A` (`MZ` header) | N/A | `0x00` |
| **PCAP Network**| `.pcap` | `D4 C3 B2 A1` / `A1 B2 C3 D4` | N/A | `0x00` |
| **PCAP-NG** | `.pcapng` | `0A 0D 0D 0A` | N/A | `0x00` |

### 1.3 The Corrupted Header CTF Vector
Challenge authors often deliberately tamper with the first few bytes of a file to make it appear broken or unopenable. For example:
- Replacing PNG magic bytes `89 50 4E 47` with `00 00 00 00` or `DE AD BE EF`.
- Altering PNG `IHDR` height values to crop out the bottom half containing the flag while causing a CRC32 error in strict viewers.

---

## 2. Systematic Methodology

```
[ Unknown / Damaged File ]
            │
            ▼
[ Step 1: Hex Inspection ]
  • Run: `xxd -l 32 unknown_file`
  • Inspect first 16 bytes for corrupted signatures or hints.
            │
            ▼
[ Step 2: Search for Embedded Signatures ]
  • Run: `binwalk unknown_file`
  • Look for compressed archives (ZIP/GZIP/7z) or images embedded at inner offsets.
            │
            ▼
[ Step 3: Repair Header (If Corrupted) ]
  • If file ends with `IEND`, write correct PNG header: `89 50 4E 47 0D 0A 1A 0A`.
  • If file ends with `%%EOF`, write correct PDF header: `25 50 44 46`.
  • If file contains `PK\x03\x04`, write ZIP header.
            │
            ▼
[ Step 4: Carving Payload ]
  • Use `dd` or Python to carve from header start to footer end:
    `dd if=memory.raw of=carved.png bs=1 skip=<START_OFFSET> count=<LENGTH>`
```

---

## 3. Reusable Python Header Repair & Carving Tool

```python
#!/usr/bin/env python3
"""
file_carver.py
Detects corrupted headers, fixes damaged magic bytes, and carves files by signature.
"""

import sys
import os

SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n", b"\x49\x45\x4E\x44\xAE\x42\x60\x82"),
    "jpeg": (b"\xFF\xD8\xFF", b"\xFF\xD9"),
    "pdf": (b"%PDF-", b"%%EOF"),
    "zip": (b"PK\x03\x04", b"PK\x05\x06")
}

def repair_png_header(file_path: str):
    """Repairs a damaged PNG file whose header was scrubbed or corrupted."""
    with open(file_path, "rb") as f:
        data = f.read()

    # Check if file has IHDR chunk near the start
    ihdr_pos = data.find(b"IHDR")
    if ihdr_pos in (12, 16):
        print(f"[*] IHDR chunk found at offset {ihdr_pos}. Fixing PNG magic bytes...")
        fixed_data = SIGNATURES["png"][0] + data[8:]
        out_name = file_path + ".fixed.png"
        with open(out_name, "wb") as out:
            out.write(fixed_data)
        print(f"[+] Repaired PNG written to: {out_name}")
        return True

    print("[-] Could not identify definitive PNG structure.")
    return False

def carve_embedded_files(raw_path: str):
    """Carves all PNG and JPEG images from a raw binary stream."""
    with open(raw_path, "rb") as f:
        blob = f.read()

    print(f"[*] Scanning {len(blob):,} bytes for embedded files...")

    # Carve PNGs
    header, footer = SIGNATURES["png"]
    start = 0
    carve_count = 0
    while True:
        h_pos = blob.find(header, start)
        if h_pos == -1:
            break
        f_pos = blob.find(footer, h_pos)
        if f_pos != -1:
            end = f_pos + len(footer)
            carved = blob[h_pos:end]
            carve_name = f"carved_{carve_count}.png"
            with open(carve_name, "wb") as out:
                out.write(carved)
            print(f"  [+] Carved PNG ({len(carved):,} bytes) -> {carve_name}")
            carve_count += 1
            start = end
        else:
            start = h_pos + len(header)

    print(f"[*] Finished. Carved {carve_count} files.")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        carve_embedded_files(sys.argv[1])
    else:
        print("Usage: python file_carver.py <raw_blob_or_corrupted_file>")
```

---

## 4. Defensive & Incident Response Relevance

- **Memory Dump Forensics:** In incident investigations, malware often unhooks itself or deletes its drop file from disk. Forensic analysts carve executables, loaded DLLs, and in-memory screenshots directly from unallocated RAM using Volatility and custom file carvers.
- **Ransomware & Disk Recovery:** File carving is the primary tool for recovering unfragmented documents when file system metadata (such as the NTFS $MFT or Master Boot Record) has been wiped by wiper malware (e.g., HermeticWiper, NotPetya).
- **Anti-Forensic Detection:** Adversaries change executable headers to bypass basic security controls (e.g., prepending fake GIF headers to web shells). SOC analysts use signature validation to flag MIME-type discrepancies immediately.
