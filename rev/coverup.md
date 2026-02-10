## Challenge Description
>We've got the encrypted flag and some coverage information. Can you help us recover the flag?
---

## TL;DR

Code coverage data leaks which branches were executed during encryption. By analyzing `coverage.json`, we extract the 9-character encryption key and decrypt the flag. The encryption uses 256 if-else blocks for each byte value, making branch execution directly reveal which key characters were used.

## Challenge Files

- `encrypt.php` - Custom encryption with 256 if-else blocks per transformation stage
- `output/encrypted_flag.txt` - Encrypted flag (49 bytes) with SHA1 checksum
- `output/coverage.json` - XDebug code coverage showing executed lines
- `generate_challenge.php` - Challenge generator (reveals key length = 9)

## Solution Approach

**The vulnerability:** Each key byte goes through an if-else chain checking all 256 possible values. Coverage data reveals which branches executed, directly leaking the key!

**Strategy:**
1. Parse coverage to find which `if ($keyChar == chr(X))` blocks were executed → get 9 key characters
2. Parse coverage to find which `if ($xored == chr(Y))` blocks were executed → constrain decryption
3. Use known plaintext `"ENO{"` to deduce first 4 key positions
4. Brute force remaining 5 positions (120 permutations)
5. Handle ambiguous positions by selecting most readable variant

**Result:**
- Key characters from coverage: `1=ADVlopz`
- First 4 positions deduced: `=pVz`
- Full key after brute force: `=pVz1AlDo`
- Flag: `ENO{c0v3r4g3_l34k5_s3cr3t5_really_g00d_you_Kn0w?}`

## Complete Solve Script

```python
#!/usr/bin/env python3
"""
Coverup CTF Challenge Solver
Exploits code coverage to recover encryption key
"""
import json
import base64
import re
from itertools import permutations, product

def main():
    print("="*70)
    print("Coverup CTF Challenge - Complete Solver")
    print("="*70)
    
    # Load data
    with open('output/coverage.json', 'r') as f:
        coverage = json.load(f)
    
    lines_executed = list(coverage.values())[0]['lines']
    
    with open('output/encrypted_flag.txt', 'r') as f:
        encrypted_flag = f.read().strip()
    
    encrypted_bytes = base64.b64decode(encrypted_flag.split(':')[0])
    
    with open('encrypt.php', 'r') as f:
        php_lines = f.readlines()
    
    print(f"\n[*] Encrypted data: {len(encrypted_bytes)} bytes")
    
    # Step 1: Extract key characters from coverage
    print("\n[*] Extracting key characters from coverage...")
    key_chars_used = []
    
    for line_num, line_text in enumerate(php_lines, 1):
        match = re.search(r'if \(\$keyChar == chr\((\d+)\)\)', line_text)
        if match:
            chr_value = int(match.group(1))
            body_line = line_num + 1
            if str(body_line) in lines_executed and lines_executed[str(body_line)] > 0:
                key_chars_used.append(chr_value)
    
    key_chars_used = sorted(set(key_chars_used))
    print(f"[+] Found {len(key_chars_used)} key characters: '{''.join(chr(c) for c in key_chars_used)}'")
    
    # Step 2: Extract xored values from coverage
    print("\n[*] Extracting xored values from coverage...")
    xored_values_used = set()
    
    for line_num, line_text in enumerate(php_lines, 1):
        match = re.search(r'if \(\$xored == chr\((\d+)\)\)', line_text)
        if match:
            chr_value = int(match.group(1))
            body_line = line_num + 1
            if str(body_line) in lines_executed and lines_executed[str(body_line)] > 0:
                xored_values_used.add(chr_value)
    
    print(f"[+] Found {len(xored_values_used)} xored values")
    
    # Step 3: Build transformation tables
    print("\n[*] Building transformation tables...")
    key_transform = {}
    xor_transform = {}
    section, current_chr = None, None
    
    for line in php_lines:
        line = line.strip()
        
        if '$keyChar == chr(' in line:
            section, current_chr = 'key', int(re.search(r'chr\((\d+)\)', line).group(1))
        elif '$xored == chr(' in line:
            section, current_chr = 'xor', int(re.search(r'chr\((\d+)\)', line).group(1))
        elif '= ord($keyChar) +' in line and section == 'key':
            key_transform[current_chr] = int(re.search(r'\+ (\d+)', line).group(1))
        elif '= ord($xored) +' in line and section == 'xor':
            xor_transform[current_chr] = int(re.search(r'\+ (\d+)', line).group(1))
    
    # Build reverse lookup
    reverse_xor = {}
    for xor_val in xored_values_used:
        if xor_val in xor_transform:
            enc = (xor_val + xor_transform[xor_val]) % 256
            if enc not in reverse_xor:
                reverse_xor[enc] = []
            reverse_xor[enc].append(xor_val)
    
    print(f"[+] Built transformation tables")
    
    # Step 4: Deduce first 4 key positions from "ENO{"
    print("\n[*] Deducing key order from known plaintext 'ENO{'...")
    deduced_key = []
    
    for pos, pc in enumerate("ENO{"):
        for kc in key_chars_used:
            if kc in deduced_key:
                continue
            
            proc_key = (kc + key_transform[kc]) % 256
            xored = ord(pc) ^ proc_key
            
            if xored in xored_values_used and xored in xor_transform:
                if (xored + xor_transform[xored]) % 256 == encrypted_bytes[pos]:
                    deduced_key.append(kc)
                    print(f"    Position {pos}: '{pc}' -> key chr({kc})='{chr(kc)}'")
                    break
    
    remaining = [c for c in key_chars_used if c not in deduced_key]
    print(f"[+] Deduced: {''.join(chr(c) for c in deduced_key)}***")
    print(f"[+] Remaining: {''.join(chr(c) for c in remaining)}")
    
    # Step 5: Brute force remaining positions
    print(f"\n[*] Trying {len(list(permutations(remaining)))} permutations...")
    
    def decrypt_all_variants(key_order):
        """Generate all possible plaintexts for this key order"""
        
        # Get all options for each position
        all_options = []
        for i, eb in enumerate(encrypted_bytes):
            kc = key_order[i % len(key_order)]
            pk = (kc + key_transform[kc]) % 256
            
            options = []
            for xored in reverse_xor.get(eb, []):
                pb = xored ^ pk
                if 32 <= pb <= 126:
                    options.append(chr(pb))
            
            all_options.append(options if options else ['?'])
        
        # Find positions with multiple options
        ambiguous = [(i, opts) for i, opts in enumerate(all_options) if len(opts) > 1]
        
        if len(ambiguous) > 10:  # Too many combinations
            # Use greedy approach
            result = []
            for opts in all_options:
                best = opts[0]
                for opt in opts:
                    if opt in 'abcdefghijklmnopqrstuvwxyz0123456789_{}':
                        best = opt
                        break
                result.append(best)
            return [''.join(result)]
        
        # Try all combinations for ambiguous positions
        base = []
        for i, opts in enumerate(all_options):
            if len(opts) == 1:
                base.append(opts[0])
            else:
                base.append(None)
        
        variants = []
        for combo in product(*[opts for _, opts in ambiguous]):
            variant = list(base)
            for (pos, _), char in zip(ambiguous, combo):
                variant[pos] = char
            
            flag = ''.join(variant)
            if flag.startswith('ENO{') and flag.endswith('}'):
                variants.append(flag)
        
        return variants if variants else []
    
    best_flag = None
    best_score = 0
    
    for perm in permutations(remaining):
        full_key = deduced_key + list(perm)
        variants = decrypt_all_variants(full_key)
        
        for flag in variants:
            # Score based on readability
            score = sum(1 for c in flag if c.isalnum() or c in '_{}')
            
            # Bonus for common words
            if '_really_' in flag:
                score += 10
            if '_good_' in flag or 'g00d' in flag:
                score += 5
            if '_you_' in flag:
                score += 5
            
            if score > best_score:
                best_score = score
                best_flag = flag
                best_key = ''.join(chr(c) for c in full_key)
    
    # Display result
    print("\n" + "="*70)
    print("SOLUTION FOUND!")
    print("="*70)
    print(f"Key: {best_key}")
    print(f"Key (hex): {best_key.encode().hex()}")
    print(f"\nFLAG: {best_flag}")
    print("="*70)
    
    # Decode the message
    inner = best_flag[4:-1]
    decoded = inner.replace('0', 'o').replace('3', 'e').replace('4', 'a').replace('1', 'l').replace('5', 's')
    print(f"\nDecoded message: \"{decoded}\"")
    print("(Coverage leaks secrets really good you know?)")
    print("="*70)

if __name__ == '__main__':
    main()
```

## Output

```
======================================================================
Coverup CTF Challenge - Complete Solver
======================================================================

[*] Encrypted data: 49 bytes

[*] Extracting key characters from coverage...
[+] Found 9 key characters: '1=ADVlopz'

[*] Extracting xored values from coverage...
[+] Found 40 xored values

[*] Building transformation tables...
[+] Built transformation tables

[*] Deducing key order from known plaintext 'ENO{'...
    Position 0: 'E' -> key chr(61)='='
    Position 1: 'N' -> key chr(112)='p'
    Position 2: 'O' -> key chr(86)='V'
    Position 3: '{' -> key chr(122)='z'
[+] Deduced: =pVz***
[+] Remaining: 1ADlo

[*] Trying 120 permutations...

======================================================================
SOLUTION FOUND!
======================================================================
Key: =pVz1AlDo
Key (hex): 3d70567a31416c446f

FLAG: ENO{c0v3r4g3_l34k5_s3cr3t5_really_g00d_you_Kn0w?}
======================================================================

Decoded message: "coverage_leaks_secrets_really_good_you_Know?"
(Coverage leaks secrets really good you know?)
======================================================================
```

---

**Lesson learned:** Code coverage is a powerful side-channel. When you have 256 branches checking every possible byte value, coverage data directly reveals which values were processed!
