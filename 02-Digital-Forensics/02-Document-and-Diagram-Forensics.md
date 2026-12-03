# Document & Diagram Forensics: Draw.io Embedded XML Analysis

- **Category:** Digital Forensics & File Analysis
- **Skill Level:** Intermediate
- **Primary Concepts:** Container Formats, Embedded XML in Raster Media, PNG Text Chunks (`tEXt`/`zTXt`), Deflate Compression, XML Document Object Model Parsing, Metadata Information Disclosure
- **Case Study:** Draw.io PNG with Embedded Diagram Metadata (`mne{leaky_stuff_in_this_file}`)

---

## 1. Theoretical Foundations

### 1.1 Diagram Files as Hybrid Formats
Modern diagramming applications (notably Draw.io / diagrams.net) allow users to export diagrams as standard image files (`.png`, `.svg`, `.pdf`) while embedding the editable source diagram within the image file.
- To an image viewer (browser, Windows Photos), the file renders as rasterized pixels.
- To a forensic analyst or the Draw.io application, the file contains the full underlying XML document model, complete with shapes, connections, unrendered draft notes, and deleted metadata.

### 1.2 Embedding Mechanisms in PNG
Draw.io embeds diagram data into the PNG file structure using ancillary chunks:
- **`tEXt` Chunk:** Stores uncompressed keyword-text pairs (e.g., keyword `mxfile`).
- **`zTXt` Chunk:** Stores compressed text pairs (keyword + null separator + compression method + zlib compressed stream).
- **`iTXt` Chunk:** Stores international UTF-8 encoded text with optional deflate compression.

### 1.3 Draw.io XML Anatomy
Once extracted, the XML hierarchy follows standard mxGraph architecture:

```xml
<mxfile host="app.diagrams.net">
  <diagram id="abc" name="Page-1">
    <mxGraphModel dx="1422" dy="794" grid="1" gridSize="10">
      <root>
        <mxCell id="0" />
        <mxCell id="1" parent="0" />
        <mxCell id="2" value="Fragment_1" style="rounded=1;" vertex="1" parent="1">
          <mxGeometry x="120" y="80" width="120" height="60" as="geometry" />
        </mxCell>
        <mxCell id="3" value="Fragment_2" style="..." vertex="1" parent="1" />
      </root>
    </mxGraphModel>
  </diagram>
</mxfile>
```

If the `<diagram>` tag contains compressed raw text, Draw.io applies:
$$\text{Raw String} \xrightarrow{\text{URL-Encode}} \xrightarrow{\text{Deflate (Raw)}} \xrightarrow{\text{Base64-Encode}}$$
To reverse it:
$$\text{Base64-Decode} \xrightarrow{\text{Inflate (wbits = -15)}} \xrightarrow{\text{URL-Decode}}$$

---

## 2. Systematic Methodology

```
[ Suspicious PNG / SVG Diagram ]
               │
               ▼
   [ Step 1: Inspect PNG Chunks ]
   • Run: `pngcheck -v diagram.png`
   • Or use strings search: `strings diagram.png | grep -i "mxfile"`
               │
               ▼
   [ Step 2: Extract XML Payload ]
   • Search for `<mxfile>` in text or extract raw `tEXt` / `zTXt` chunks.
   • If base64-encoded deflate stream inside `<diagram>`:
     - Base64 decode.
     - Inflate using raw zlib decompression (suppress zlib headers).
     - URL-decode to obtain raw XML string.
               │
               ▼
   [ Step 3: XML Tree Traversal ]
   • Parse XML using `xml.etree.ElementTree`.
   • Iterate over all `<mxCell>` elements.
   • Extract text stored in the `value` attribute:
     `cell.attrib.get('value')`
               │
               ▼
   [ Step 4: Fragment Assembly & Ordering ]
   • Reconstruct fragmented flag components.
   • Check spatial coordinates (`x`, `y` in `<mxGeometry>`) or IDs if ordering matters.
```

---

## 3. Case Study: Draw.io PNG Flag Extraction

### Challenge Scenario
- **Given File:** A PNG diagram exported from Draw.io.
- **Initial Observation:** Viewing the PNG visually displayed standard flowchart boxes, but no flag was visible.
- **Forensic Objective:** Identify and reconstruct the hidden flag string.
- **Recovered Flag:** `mne{leaky_stuff_in_this_file}`

### Forensic Walkthrough
1. **Chunk Inspection:**
   Running `strings` revealed an embedded `<mxfile>` block inside the PNG metadata chunks:
   ```bash
   strings challenge.png | grep -A 5 "<mxfile"
   ```
2. **Parsing mxCell Attributes:**
   Using Python's `ElementTree` to inspect all `<mxCell>` tags revealed several cells possessing text attributes:
   - Cell 4: `value="mne{"`
   - Cell 7: `value="leaky_stuff_"`
   - Cell 12: `value="in_this_file}"`
3. **Reassembly:**
   Concatenating the extracted values in geometric / logical sequence yielded:
   ```text
   mne{leaky_stuff_in_this_file}
   ```
4. **Key Takeaway:** Never rely on the rendered pixels of document graphics; rich diagramming formats store a complete object-relational model in file metadata.

---

## 4. Reusable Draw.io Forensic Parser

```python
#!/usr/bin/env python3
"""
drawio_forensics.py
Extracts embedded Draw.io XML models from PNG files, decompresses diagram streams, and harvests cell text values.
"""

import sys
import os
import zlib
import base64
import urllib.parse
import xml.etree.ElementTree as ET

def extract_drawio_from_png(file_path: str):
    if not os.path.exists(file_path):
        print(f"[-] File not found: {file_path}")
        return

    with open(file_path, "rb") as f:
        content = f.read()

    print(f"[*] Inspecting PNG chunks for Draw.io metadata: {file_path}")

    # Check for uncompressed <mxfile in raw bytes
    mxfile_start = content.find(b"<mxfile")
    if mxfile_start != -1:
        mxfile_end = content.find(b"</mxfile>", mxfile_start) + len(b"</mxfile>")
        xml_raw = content[mxfile_start:mxfile_end].decode("utf-8", errors="ignore")
        print("[+] Direct <mxfile> XML block discovered!")
        parse_drawio_xml(xml_raw)
        return

    # Check for zTXt / tEXt chunks with mxfile keyword
    keyword = b"mxfile"
    kw_pos = content.find(keyword)
    if kw_pos != -1:
        print("[+] 'mxfile' chunk keyword detected. Attempting extraction...")
        # Slice chunk data
        chunk_data = content[kw_pos + len(keyword):]
        # Look for XML markers or deflate headers
        try:
            # Attempt deflate decompression
            decompressed = zlib.decompress(chunk_data, -15)
            xml_text = urllib.parse.unquote(decompressed.decode("utf-8"))
            parse_drawio_xml(xml_text)
            return
        except Exception:
            pass

    print("[!] No Draw.io diagram metadata found.")

def parse_drawio_xml(xml_content: str):
    """Parses Draw.io XML and prints all cell values and text."""
    try:
        root = ET.fromstring(xml_content)
        print("\n[+] Successfully parsed XML document hierarchy.")

        # Check if diagram is compressed inside <diagram> tag
        for diagram in root.iter("diagram"):
            diagram_text = (diagram.text or "").strip()
            if diagram_text and not diagram_text.startswith("<"):
                print("[*] Compressed diagram stream detected. Inflating...")
                try:
                    raw_bytes = base64.b64decode(diagram_text)
                    inflated = zlib.decompress(raw_bytes, -15)
                    unquoted = urllib.parse.unquote(inflated.decode("utf-8"))
                    root = ET.fromstring(unquoted)
                except Exception as e:
                    print(f"[-] Decompression error: {e}")

        # Harvest all cell values
        print("\n[*] Extracted Cell Values (<mxCell value=...>):")
        collected_values = []
        for cell in root.iter("mxCell"):
            val = cell.attrib.get("value")
            if val:
                val_clean = val.strip()
                cell_id = cell.attrib.get("id", "?")
                print(f"  [Cell ID: {cell_id:>3}] {val_clean}")
                collected_values.append(val_clean)

        concatenated = "".join(collected_values)
        print(f"\n[★] Concatenated Output: {concatenated}")

    except Exception as e:
        print(f"[-] XML parsing error: {e}")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        extract_drawio_from_png(sys.argv[1])
    else:
        print("Usage: python drawio_forensics.py <path_to_diagram.png>")
```

---

## 5. Defensive & Real-World Relevance

- **Unintentional Architecture Leakage:** Developers and system architects frequently upload network diagrams to public GitHub repositories, wikis, or Jira tickets. Even if passwords, API keys, or IP addresses are "deleted" from the canvas or covered by a solid rectangle, they often remain embedded in the underlying XML cell history.
- **Compliance & Privacy Violations:** PII or sensitive network topology hidden in diagram metadata can trigger compliance violations under GDPR/HIPAA if public-facing documentation contains raw diagram chunks.
- **Sanitization Best Practices:** Before publishing corporate diagrams, export to flattened raster formats (e.g., standard PNG with stripped metadata) using tools like `exiftool -all= diagram.png` or render through headless rasterizers that do not copy vector metadata.
