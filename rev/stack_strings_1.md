## Challenge Description
>Nothing to see here part 1

---
### File Analysis
```bash
file stackstrings_med
# ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked

strings stackstrings_med | head -20
# Shows standard library functions but no visible flag or strings
```

This indicates heavy use of **stack string obfuscation** - strings are encrypted in the binary and decoded at runtime using XOR operations.

## Decompilation with Ghidra MCP

Using Ghidra's Model Context Protocol integration, we decompiled the main function `FUN_00101180`:

### Key Observations

1. **Memory Mapping:** The binary allocates 0xbd bytes of executable memory via `mmap()`
2. **XOR Decryption:** Multiple XOR operations decrypt strings at runtime
3. **Encrypted Buffer:** Data copied from `DAT_001020d0` (file offset 0x20d0)
4. **XOR Keys:** Located at offset 0x2010-0x20cf

### Validation Algorithm

The decompiled code reveals the input validation:

```c
// Expected input length stored at offset 0xb8
expected_length = encrypted_buffer[0xb8] ^ 0x36;  // Result: 35 bytes

// Validation keys from buffer
bVar1 = encrypted_buffer[0xb9];  // 0x8a
bVar2 = encrypted_buffer[0xba];  // 0xeb
bVar3 = encrypted_buffer[0xbb];  // 0x9e
uVar10 = encrypted_buffer[0xbc]; // 0xc2

// Two XOR streams validate input
for (i = 0; i < expected_length; i++) {
    // Stream 1 (counter-based)
    uVar12 = 0x9e3779b9 + 0x9e3779b9 * i;
    bVar5 = i & 7;
    uVar13 = rotate_left(uVar12 ^ 0xc19ef49e, bVar5);
    uVar13 = (uVar13 >> 0x10) ^ uVar13;
    
    // Stream 2 (key-based)
    uVar11 = 0xa97288ed + 0x85ebca6b * i;
    key_val = ((uVar10 ^ 10) << 24) | ((bVar3 ^ 199) << 16) | 
              ((bVar2 ^ 0x95) << 8) | (bVar1 ^ 0x19);
    uVar14 = rotate_left(uVar11 ^ key_val, (i * 3) & 7);
    uVar14 = (uVar14 >> 0xf) ^ uVar14;
    
    // Validation check
    input_xor = ((uVar14 >> 7) ^ uVar14) & 0xff;
    target = ((uVar13 >> 8) ^ uVar13 ^ encrypted_input[i]) & 0xff;
    
    if (input_byte ^ input_xor != target) {
        fail();
    }
}
```

## Solution Approach

### Step 1: Extract Encrypted Data

```bash
xxd -s 0x2010 -l 0x100 stackstrings_med
```

This gives us:
- XOR keys (0x2010-0x20cf)
- Encrypted buffer (0x20d0-0x218c)

### Step 2: Reverse the Algorithm

The validation can be reversed algebraically:

```
input_byte = stream2_byte ^ stream1_byte ^ encrypted_byte
```

Where:
- `stream1_byte` = output of first XOR stream (counter-based)
- `stream2_byte` = output of second XOR stream (key-based)
- `encrypted_byte` = encrypted comparison byte from offset 0x95

### Step 3: Python Solver

```python
#!/usr/bin/env python3
import struct

# Read binary
with open('stackstrings_med', 'rb') as f:
    data = f.read()

encrypted_buffer = data[0x20d0:0x20d0+0xbd]
xor_keys = data[0x2010:0x20d0]

# Get parameters
expected_length = encrypted_buffer[0xb8] ^ 0x36  # 35
bVar1 = encrypted_buffer[0xb9]  # 0x8a
bVar2 = encrypted_buffer[0xba]  # 0xeb
bVar3 = encrypted_buffer[0xbb]  # 0x9e
uVar10 = encrypted_buffer[0xbc] # 0xc2

encrypted_input = encrypted_buffer[0x95:0x95+expected_length]

# Build constant key
key_val = ((uVar10 ^ 10) << 24) | ((bVar3 ^ 199) << 16) | \
          ((bVar2 ^ 0x95) << 8) | (bVar1 ^ 0x19)

flag = bytearray()

for i in range(expected_length):
    # Stream 1
    bVar5 = i & 7
    uVar12 = 0x9e3779b9 + 0x9e3779b9 * i
    uVar12 &= 0xffffffff
    uVar13 = ((uVar12 ^ 0xc19ef49e) << bVar5) | \
             ((uVar12 ^ 0xc19ef49e) >> (32 - bVar5))
    uVar13 &= 0xffffffff
    uVar13 = ((uVar13 >> 0x10) ^ uVar13) & 0xffffffff
    stream1_byte = ((uVar13 >> 8) ^ uVar13) & 0xff
    
    # Stream 2
    bVar7 = i * 3
    uVar11 = 0xa97288ed + 0x85ebca6b * i
    uVar11 &= 0xffffffff
    uVar14 = (uVar11 ^ key_val) & 0xffffffff
    rot_amt = bVar7 & 7
    uVar14 = ((uVar14 << rot_amt) | (uVar14 >> (32 - rot_amt))) & 0xffffffff
    uVar14 = ((uVar14 >> 0xf) ^ uVar14) & 0xffffffff
    stream2_byte = ((uVar14 >> 7) ^ uVar14) & 0xff
    
    # Solve for input
    target = (stream1_byte ^ encrypted_input[i]) & 0xff
    input_byte = (stream2_byte ^ target) & 0xff
    flag.append(input_byte)

print(flag.decode('ascii'))
```

### Step 4: Execute and Verify

```bash
python3 solve.py
# Output: ENO{1_L0V3_R3V3R51NG_5T4CK_5TR1NG5}

echo 'ENO{1_L0V3_R3V3R51NG_5T4CK_5TR1NG5}' | ./stackstrings_med
# *whirr* *clack*
# ACCESS GRANTED.
```

## Key Techniques

1. **Stack String Obfuscation:** Strings encrypted with XOR and decoded at runtime
2. **Dual-Stream Validation:** Two independent XOR streams create the validation pattern
3. **Bit Rotation:** Left rotation adds complexity to the algorithm
4. **XOR Inverse Property:** `a ^ b ^ b = a` allows reversing the validation

## Tools Used

- **Ghidra MCP:** For decompilation and analysis
- **WSL/Linux:** For running the ELF binary
- **Python 3:** For implementing the solver
- **xxd:** For hex dump analysis

## Flag

```
ENO{1_L0V3_R3V3R51NG_5T4CK_5TR1NG5}
```

**Translation:** "ENO{I LOVE REVERSING STACK STRINGS}"
