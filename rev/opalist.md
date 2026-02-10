## Challenge Description
>We've got some weird output from a program written in a super obscure language. Can you help us recover the flag?

>HINT: To solve the challenge you have to use the following flag format: ENO{DECODED OUTPUT}
---

## Challenge Overview

Reverse engineering challenge involving an OPAL (Optimized Applicative Language) program that transforms input through multiple layers before base64 encoding.

**Files:** `challenge_final.impl`, `challenge_final.sign`, `OUTPUT.txt`

## Analysis

The OUTPUT.txt shows the encoded result: `YnpYZVeGc45lc2VUZ09h`

The challenge_final.impl file contains character mappings like:
- `a` (97) → `S` (83)
- `b` (98) → `u` (117)
- etc.

## Solution

The program applies three transformations:
1. Character substitution mapping (from OPAL implementation)
2. Parity-based numeric adjustments
3. Base64 encoding

To reverse it, we need to decode base64, reverse the numeric transformations, and invert the character mapping.

### Decoder Script

```python
#!/usr/bin/env python3
import re
import base64
import sys

def find_b64(s):
    # Look for base64 strings that contain both letters and numbers
    candidates = re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", s)
    if not candidates:
        return None
    # Filter out strings that are only lowercase hex (like MD5 hashes)
    valid = [c for c in candidates if not re.match(r'^[a-f0-9]+$', c)]
    if not valid:
        return None
    return max(valid, key=len)

def parse_mapping(impl_text):
    pairs = re.findall(r'a = \(\("(\d+)"!\)\)\s+THEN\s+\(\("(\d+)"!\)\)', impl_text)
    mapping = {}
    for src, dst in pairs:
        mapping[int(src)] = int(dst)
    return mapping

def main():
    out_text = open('OUTPUT.txt', 'r', encoding='utf-8', errors='ignore').read()
    b64 = find_b64(out_text)
    print('Found base64 string:', b64)

    raw = base64.b64decode(b64)
    r = list(raw)
    n = len(r)

    impl_text = open('challenge_final.impl', 'r', encoding='utf-8', errors='ignore').read()
    mapping = parse_mapping(impl_text)
    inv_map = {v: k for k, v in mapping.items()}

    # Reverse numeric transformations
    parity_total_q = sum(i & 1 for i in range(n)) & 1
    parity_f = [((ri & 1) ^ parity_total_q) for ri in r]
    q_list = [ (i if parity_f[i] == 0 else (256 - i)) for i in range(n) ]
    total_q = sum(q_list) % 256
    f = [ (r[i] - total_q) % 256 for i in range(n) ]
    aa = ''.join(chr(x) for x in f)

    # Invert character mapping
    bb_chars = []
    for ch in aa:
        code = ord(ch)
        orig = inv_map.get(code, code)
        bb_chars.append(chr(orig))
    bb = ''.join(bb_chars)

    print('Recovered original string (bb):', bb)

if __name__ == '__main__':
    main()
```

### Running the Script

```bash
python3 decode.py
```

Output:
```
Found base64 string: YnpYZVeGc45lc2VUZ05h
Recovered original string (bb): R3v_0p4L_4_FuN!
```

>`ENO{R3v_0p4L_4_FuN!}`
