## Challenge Description
>We've found this binary in an super old backup of a super old system. It outputs some hashes, but maybe there's more to it?
---

### Challenge Overview
The `challenge_final` binary reads a string from stdin (minimum 15 characters) and outputs MD5-like hashes for each prefix of the input:
- Line 0: Constant hash for empty prefix
- Line i: Hash for the first i bytes of input

The file `OUTPUT.txt` contains the hash output for the correct (unknown) flag.

### Solution Approach

Since we have the target hash for every prefix, we can recover the flag **one byte at a time** using an oracle brute-force attack:

1. Start with empty recovered flag
2. For each position i:
   - Try candidate byte values
   - Build test input: `recovered_prefix + candidate_byte + padding`
   - Run the binary and compare output hash at position i+1 with expected hash
   - When match found, add byte to recovered flag
3. Repeat until all bytes are recovered

### Key Insights
- Each hash **depends on all previous characters being correct**
- Only position 1 can be brute-forced independently
- Padding with any character (A, x, etc.) works as long as minimum length is met
- The charset should prioritize common flag characters: `{}_`, alphanumeric, and special chars

### Solver Script

```python
#!/usr/bin/env python3
import subprocess
import string
import re

# Read target hashes from OUTPUT.txt
with open("OUTPUT.txt") as f:
    lines = f.readlines()
expected = [line.strip() for line in lines[1:] if re.match(r'^[0-9a-f]{32}$', line.strip())]

print(f"Total hashes to match: {len(expected)}")

# Candidate bytes to try (ordered by likelihood)
charset = (
    list(b"{}_") +
    list(string.ascii_lowercase.encode()) +
    list(string.ascii_uppercase.encode()) +
    list(string.digits.encode()) +
    list(b"-.!@#$%^&*()+=[]|:;<>?,/~`'\" ") +
    [10]  # newline
)

recovered = b""
binary = "./challenge_final"

for i in range(len(expected) - 1):
    target_hash = expected[i + 1]
    found = False
    
    print(f"\n[{i+1}/{len(expected)-1}] Target: {target_hash}")
    
    for byte_val in charset:
        # Build test input: recovered + candidate byte + padding
        test_input = recovered + bytes([byte_val])
        if len(test_input) < 15:
            test_input += b"A" * (15 - len(test_input))
        
        # Run binary
        try:
            result = subprocess.run(
                [binary],
                input=test_input,
                capture_output=True,
                timeout=2
            )
            output_lines = result.stdout.decode('utf-8', errors='ignore').strip().split('\n')
            
            # Check if hash at position i+1 matches
            if len(output_lines) > i + 1 and output_lines[i + 1] == target_hash:
                recovered += bytes([byte_val])
                char_display = chr(byte_val) if 32 <= byte_val < 127 else f"\\x{byte_val:02x}"
                print(f"✓ Found: '{char_display}'")
                print(f"  Flag so far: {recovered.decode('utf-8', errors='replace')}")
                found = True
                break
        except Exception as e:
            pass
    
    if not found:
        print(f"✗ Failed to find byte at position {i+1}")
        break

print(f"\n{'='*60}")
print(f"FINAL FLAG: {recovered.decode('utf-8', errors='replace')}")
print(f"{'='*60}")

# Verify the complete flag
print("\nVerifying complete flag...")
result = subprocess.run([binary], input=recovered, capture_output=True)
output_hashes = result.stdout.decode('utf-8').strip().split('\n')
if output_hashes == expected:
    print("✓✓✓ Verification SUCCESS! All hashes match!")
else:
    print("✗ Verification failed")
```

>`ENO{MD2_1S_S00_0ld_B3tter_Implement_S0m3Th1ng_ElsE!!}`