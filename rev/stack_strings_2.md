## Challenge Description
>Nothing to see here part 2
---

This binary builds upon Part 1 but adds a **substitution cipher** layer, making direct algebraic reversal impossible.

### Complexity Increase

Compared to Part 1:
- **Input length:** 41 bytes (vs 35)
- **Validation streams:** 3 instead of 2
- **Substitution cipher:** Input bytes are permuted before validation
- **State dependency:** Each validation depends on previous substituted bytes

## Decompilation

The main validation function `FUN_00101180` reveals critical differences:

### Key Observations

1. **Memory Mapping:** 0xfa bytes allocated (larger than Part 1)
2. **Three XOR Streams:** Added a third validation stream
3. **Substitution Table:** At offset 0xa2 (41 bytes)
4. **State Variable:** `bVar11` changes each iteration based on substituted input

### Validation Algorithm

```c
// Expected length
expected_length = encrypted_buffer[0xf4] ^ 0xa7;  // 41 bytes

// Validation keys
bVar6 = encrypted_buffer[0xf5];   // 0xa7
bVar2 = encrypted_buffer[0xf6];   // 0xa1
bVar3 = encrypted_buffer[0xf7];   // 0xa1
uVar13 = encrypted_buffer[0xf8];  // 0xef

// Substitution table and encrypted comparison
sub_table = encrypted_buffer[0xa2:0xa2+41];
encrypted_cmp = encrypted_buffer[0xcb:0xcb+41];

// Initial state
bVar11 = encrypted_buffer[0xf9] ^ 0x77;  // 0xdc

// Validation loop
for (i = 0; i < expected_length; i++) {
    // Stream 1 (for substitution index)
    uVar16 = rotate_left((uVar14 ^ 0xec8804a0), i & 7);
    uVar16 = (uVar16 >> 0x10) ^ uVar16;
    stream1_byte = (uVar16 >> 8) ^ uVar16;
    
    // Stream 3 (new comparison stream)
    uVar17 = rotate_left((uVar14 ^ 0x19e0463b), i & 7);
    uVar17 = (uVar17 >> 0x10) ^ uVar17;
    stream3_byte = (uVar17 >> 8) ^ uVar17;
    
    // Stream 2 (similar to Part 1)
    uVar18 = rotate_left(uVar15 ^ key_val, (i * 3) & 7);
    uVar18 = (uVar18 >> 0xf) ^ uVar18;
    stream2_byte = (uVar18 >> 7) ^ uVar18;
    
    // THE SUBSTITUTION CIPHER
    sub_idx = stream1_byte ^ sub_table[i];
    substituted_input = input[sub_idx];  // Permutation!
    
    // Validation with state
    rotated_bVar11 = (bVar11 << 1) | (bVar11 >> 7);  // Rotate left
    left_side = rotated_bVar11 + (stream2_byte ^ substituted_input);
    right_side = stream3_byte ^ encrypted_cmp[i];
    
    if (left_side != right_side) {
        fail();
    }
    
    // Update state for next iteration
    bVar11 = substituted_input;
}
```

## The Substitution Cipher Problem

### Why Direct Reversal Fails

At position `i`, the validation depends on `input[sub_idx]` where `sub_idx` is calculated from position `i`:

```
Position 0: uses input[27]
Position 1: uses input[15]
Position 2: uses input[9]
...
```

This creates **circular dependencies** - we can't solve for one byte without knowing others. Each byte affects multiple validation equations.

### Substitution Index Analysis

```bash
python3 check_indices.py
```

Output shows the permutation:
```
Pos  0: sub_idx =  27
Pos  1: sub_idx =  15
Pos  2: sub_idx =   9
Pos  3: sub_idx =  34
...
```

All indices are valid (< 41), forming a complete permutation of the input.

## Solution Approach

Since algebraic reversal is impossible due to the substitution cipher, we use **constraint satisfaction** with the Z3 theorem prover.


```python
#!/usr/bin/env python3
from z3 import *
import struct

# Read binary and extract data
with open('stackstrings_hard', 'rb') as f:
    data = f.read()

encrypted_buffer = data[0x20e0:0x20e0+0xfa]

# Extract parameters
expected_length = encrypted_buffer[0xf4] ^ 0xa7  # 41
bVar6 = encrypted_buffer[0xf5]
bVar2 = encrypted_buffer[0xf6]
bVar3 = encrypted_buffer[0xf7]
uVar13 = encrypted_buffer[0xf8]

sub_table = encrypted_buffer[0xa2:0xa2+expected_length]
encrypted_cmp = encrypted_buffer[0xcb:0xcb+expected_length]

key_val = ((uVar13 ^ 0x13) << 24) | ((bVar3 ^ 0x4b) << 16) | \
          ((bVar2 ^ 0xd3) << 8) | (bVar6 ^ 0x3a)

bVar11_init = encrypted_buffer[0xf9] ^ 0x77

# Create Z3 solver
s = Solver()

# Create 41 symbolic input bytes
input_bytes = [BitVec(f'input_{i}', 8) for i in range(expected_length)]

# Constrain to printable ASCII
for b in input_bytes:
    s.add(And(b >= 32, b <= 126))

# Build validation constraints
bVar11_values = [BitVecVal(bVar11_init, 8)]

for pos in range(expected_length):
    # Calculate streams (constants)
    bVar5 = pos & 7
    uVar14 = (0x9e3779b9 + 0x9e3779b9 * pos) & 0xffffffff
    uVar15 = (0xa97288ed + 0x85ebca6b * pos) & 0xffffffff
    
    # Stream 1
    uVar16 = ((uVar14 ^ 0xec8804a0) << bVar5) | \
             ((uVar14 ^ 0xec8804a0) >> (32 - bVar5))
    uVar16 &= 0xffffffff
    uVar16 = ((uVar16 >> 0x10) ^ uVar16) & 0xffffffff
    stream1_byte = ((uVar16 >> 8) ^ uVar16) & 0xff
    
    # Stream 3
    uVar17 = ((uVar14 ^ 0x19e0463b) << bVar5) | \
             ((uVar14 ^ 0x19e0463b) >> (32 - bVar5))
    uVar17 &= 0xffffffff
    uVar17 = ((uVar17 >> 0x10) ^ uVar17) & 0xffffffff
    stream3_byte = ((uVar17 >> 8) ^ uVar17) & 0xff
    
    # Stream 2
    bVar10 = (pos * 3) & 0xff
    uVar18 = (uVar15 ^ key_val) & 0xffffffff
    rot_amt = bVar10 & 7
    uVar18 = ((uVar18 << rot_amt) | (uVar18 >> (32 - rot_amt))) & 0xffffffff
    uVar18 = ((uVar18 >> 0xf) ^ uVar18) & 0xffffffff
    stream2_byte = ((uVar18 >> 7) ^ uVar18) & 0xff
    
    # Substitution (symbolic)
    sub_idx = stream1_byte ^ sub_table[pos]
    subst_input = input_bytes[sub_idx]  # Z3 symbolic array access!
    
    # Current state
    bVar11 = bVar11_values[pos]
    
    # Rotate left: (x << 1) | (x >> 7)
    # Use Z3 bit operations for clean semantics
    rotated = Concat(Extract(6, 0, bVar11), Extract(7, 7, bVar11))
    
    # Build constraint
    left_side = rotated + (stream2_byte ^ subst_input)
    right_side = stream3_byte ^ encrypted_cmp[pos]
    
    # Add constraint to solver
    s.add((left_side & 0xff) == right_side)
    
    # Update state for next iteration
    bVar11_values.append(subst_input)

# Solve!
print("Solving...")
if s.check() == sat:
    m = s.model()
    flag = bytearray()
    for i in range(expected_length):
        val = m[input_bytes[i]].as_long()
        flag.append(val)
    print(f"FLAG: {flag.decode('ascii')}")
else:
    print("No solution!")
```

### Key Z3 Techniques

1. **Symbolic Array Access:** `input_bytes[sub_idx]` where `sub_idx` varies per position
2. **Bit Vector Operations:** `Concat()` and `Extract()` for clean bit manipulation
3. **Constraint Chaining:** Each position's constraint builds on previous state
4. **8-bit BitVec:** Represents bytes with proper overflow semantics

### Critical Insight: Bit Rotation

Initial attempts failed because of incorrect rotation representation. The correct Z3 expression:

```python
# WRONG (doesn't model rotation correctly):
rotated = ((bVar11 << 1) | If(bVar11 >= 0x80, BitVecVal(1, 8), BitVecVal(0, 8)))

# CORRECT (proper bit extraction):
rotated = Concat(Extract(6, 0, bVar11), Extract(7, 7, bVar11))
```

This extracts bits 0-6 and bit 7, then concatenates them in rotated order.


>`ENO{W0W_D1D_1_JU5T_UNLUCK_4_N3W_SK1LL???}`