# Image Forensics & Steganography Playbook

- **Category:** Digital Forensics & Steganography
- **Skill Level:** Beginner to Intermediate
- **Primary Concepts:** Image File Structures, Magic Bytes, Trailing Data (Overlay Carving), Least Significant Bit (LSB) Steganography, Error Level Analysis (ELA), Metadata Extraction
- **Case Study:** `RICK` — Corrupted Image Forensics & Trailing Byte Recovery (`flag{n3v3r_g0nn4_g1v3_y0u_up}`)

---

## 1. Theoretical Foundations

### 1.1 Image Architecture & File Signatures
An image file is fundamentally a structured binary stream governed by strict specifications:

#### PNG (Portable Network Graphics) Specification
- **Magic Header (8 Bytes):** `89 50 4E 47 0D 0A 1A 0A` (`.PNG\r\n\x1a\n`)
- Composed of modular chunks: `[Length (4B)] + [Chunk Type (4B)] + [Chunk Data (NB)] + [CRC32 (4B)]`
- **Critical Chunks:**
  - `IHDR`: Image header (width, height, bit depth, color type).
  - `IDAT`: Compressed image raster data (zlib/deflate stream).
  - `IEND`: Fixed end-of-file chunk: `00 00 00 00 49 45 4E 44 AE 42 60 82`.

#### JPEG (Joint Photographic Experts Group) Specification
- **Start of Image (SOI):** `FF D8 FF`
- **End of Image (EOI):** `FF D9`

### 1.2 Common Steganographic Mechanisms
1. **Appended Data / File Overlay:** Any data appended *after* the `IEND` marker (in PNG) or `FF D9` (in JPEG) is ignored by standard image viewers, but remains fully present on disk.
2. **LSB (Least Significant Bit) Insertion:** The lowest bit of color channels (R, G, B, A) is overwritten with secret bits. Modifying the lowest bit creates imperceptible color variance ($\Delta < 0.4\%$).
3. **Metadata Leaks (EXIF):** Strings hidden in EXIF fields (`UserComment`, `Artist`, `Copyright`, `Make`).
4. **Color Palette / Alpha Channel Manipulation:** Hiding data in transparency layers or unused palette indexes.

---

## 2. Systematic Forensic Methodology

```
[ Suspicious Image File ]
           │
           ▼
[ Step 1: File Integrity & Magic Byte Check ]
  • Run: `file image.png`
  • Run: `xxd image.png | head -n 2`
  • Verify magic bytes match file extension. If header is corrupted, repair it.
           │
           ▼
[ Step 2: Metadata Inspection ]
  • Run: `exiftool image.png`
  • Check comments, camera models, GPS tags, copyright fields for encoded text.
           │
           ▼
[ Step 3: Trailing Data & Embedded File Carving ]
  • Run: `binwalk -e image.png`
  • Check for embedded ZIP, 7z, or secondary images.
  • Search for content beyond EOF: compare file size against chunk lengths.
           │
           ▼
[ Step 4: Visual & Error Level Analysis (ELA) ]
  • Inspect channels in FotoForensics or GIMP.
  • ELA highlights non-uniform compression levels (altered regions).
           │
           ▼
[ Step 5: LSB Steganography Extraction ]
  • Run: `zsteg -a image.png` (PNG/BMP)
  • Run: `steghide extract -sf image.jpg` (JPEG password-based stego)
```

---

## 3. Case Study: RICK Image Forensics

### Challenge Summary
- **Target:** Given an image appearing corrupted or visually distorted, recover the hidden flag.
- **Tools Used:** FotoForensics, Hex Editor, `binwalk`, Python.
- **Recovered Flag:** `flag{n3v3r_g0nn4_g1v3_y0u_up}`

### Investigation Walkthrough
1. **Initial Visual & ELA Triage:**
   - Loading the file into **FotoForensics** revealed unusual pixel intensity anomalies and high error rate discrepancies across specific sectors.
2. **Hexdump & File Signature Audit:**
   - Inspecting the raw bytes confirmed that while the file presented itself as an image, trailing data was appended past the legitimate termination marker (`IEND` chunk in PNG).
3. **Payload Extraction:**
   - Carving the bytes past the termination offset revealed an embedded plaintext string:
     ```text
     flag{n3v3r_g0nn4_g1v3_y0u_up}
     ```
4. **Key Takeaway:** Image renderers terminate immediately upon encountering the official EOF marker; investigators must always audit the delta between the filesystem size and the format's logical end.

---

## 4. Reusable Image Forensic & Extraction Script

```python
#!/usr/bin/env python3
"""
image_forensics.py
Analyzes PNG/JPEG structures, identifies trailing overlay data past EOF, and carves hidden payloads.
"""

import sys
import os

PNG_IEND = b"\x49\x45\x4E\x44\xAE\x42\x60\x82"
JPEG_EOI = b"\xFF\xD9"

def analyze_image(file_path: str):
    if not os.path.exists(file_path):
        print(f"[-] File not found: {file_path}")
        return

    with open(file_path, "rb") as f:
        data = f.read()

    file_size = len(data)
    print(f"[*] Analyzing: {file_path} ({file_size:,} bytes)")

    # 1. Check Magic Bytes
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        print("[+] Valid PNG signature detected.")
        iend_pos = data.find(PNG_IEND)
        if iend_pos != -1:
            eof_offset = iend_pos + len(PNG_IEND)
            print(f"[+] IEND marker found at byte {iend_pos:,}. Expected EOF: {eof_offset:,}")
            if eof_offset < file_size:
                overlay_len = file_size - eof_offset
                print(f"[★] SUSPICIOUS OVERLAY DETECTED! {overlay_len:,} trailing bytes found past IEND.")
                overlay = data[eof_offset:]
                carve_path = file_path + ".overlay.bin"
                with open(carve_path, "wb") as out:
                    out.write(overlay)
                print(f"[+] Trailing data carved to: {carve_path}")
                # Check for strings
                printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in overlay[:200])
                print(f"    Preview: {printable}")
            else:
                print("[-] No trailing overlay data.")
    elif data.startswith(b"\xFF\xD8\xFF"):
        print("[+] Valid JPEG signature detected.")
        eoi_pos = data.rfind(JPEG_EOI)
        if eoi_pos != -1:
            eof_offset = eoi_pos + len(JPEG_EOI)
            if eof_offset < file_size:
                print(f"[★] SUSPICIOUS OVERLAY! {file_size - eof_offset:,} bytes past EOI marker.")
            else:
                print("[-] Clean JPEG file boundaries.")
    else:
        print("[!] Unrecognized or corrupted image header.")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        analyze_image(sys.argv[1])
    else:
        print("Usage: python image_forensics.py <image_path>")
```

---

## 5. Defensive & Real-World Relevance

- **Stegware & Covert Channels:** Malware authors (e.g., StegLoader, Duqu) embed encrypted second-stage shellcode and configuration files inside innocuous corporate logos and website banners hosted on public CDNs.
- **DLP (Data Loss Prevention) Evasion:** Disgruntled employees or adversaries conceal intellectual property, credentials, or proprietary source code within JPEG/PNG image files before uploading them to cloud storage or personal webmail.
- **Security Operations Center (SOC) Detection:** Defending networks requires automated deep packet inspection (DPI) and content disarm & reconstruction (CDR) tools that inspect chunk integrity, strip trailing overlays, and re-compress images to sanitize embedded payloads.
