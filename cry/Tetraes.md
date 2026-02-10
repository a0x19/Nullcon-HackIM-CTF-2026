## Challenge Description
> I decided to use an encryption scheme that is suitable for critical infrastructure, so it must be secure, right?

> 52.59.124.14:5103 

---

### Initial Analysis

Looking at the challenge code, we see a modified AES implementation with several key differences from standard AES:

1. **Modified S-box**: The first byte is changed from `0x63` to `0x64`. Checking the full S-box reveals that `S[0x00] = 0x64` and `S[0x8C] = 0x64` - a collision! The S-box is no longer bijective.

2. **Simplified key schedule**: Instead of proper AES key expansion, round keys are just byte rotations of the original key: `rotate(key, r+1)` for round `r`.

3. **16 rounds instead of 10**

4. **Extra tweak**: In the `ark()` function, `state[0][0] ^= r ^ 42` is applied.

The challenge gives us:
- The ciphertext of `encrypt(key, key)` (self-encryption)
- An encryption oracle where we can encrypt any plaintext
- Goal: recover the secret 16-byte key

### The Vulnerability

The S-box collision at positions `0x00` and `0x8C` is the critical weakness. If two plaintexts differ only at one byte position by value `0x8C`, and after the initial `AddRoundKey` that byte becomes either `0x00` or `0x8C`, both will pass through `SubBytes` with the same output. Since all subsequent operations are identical, they'll encrypt to the same ciphertext.

After the first `AddRoundKey`: `state[i] = plaintext[i] ^ key[i]` (with position 0 having an extra `^ 42`).

A collision occurs when:
- `plaintext[i] ^ key[i] = 0x00` → `key[i] = plaintext[i]`
- `plaintext[i] ^ key[i] = 0x8C` → `key[i] = plaintext[i] ^ 0x8C`

### Attack Strategy

For each of the 16 byte positions:
1. Send 256 queries with plaintexts that vary only at that position (other bytes are zero)
2. Look for pairs `(v, v ^ 0x8C)` that produce identical ciphertexts
3. This reveals that `key[pos]` is either `v` or `v ^ 0x8C` (accounting for the `^ 42` tweak at position 0)

This reduces the keyspace from `2^128` to `2^16` possibilities (2 candidates per byte × 16 bytes).

Then brute force all 65,536 combinations by checking which key satisfies `encrypt(key, key) = known_ciphertext`.

### Solution Script

```python
from pwn import *

S = (
    0x64, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

def rotate(l, k):
    k %= len(l)
    return l[k:] + l[:k]

def cross(m, s):
    res = 0
    for i in range(4):
        if m[i] == 1:
            res ^= s[i]
        elif m[i] == 2:
            if s[i] < 128:
                res ^= s[i] << 1
            else:
                res ^= (s[i] << 1) ^ 0x11b
        else:
            res ^= s[i]
            if s[i] < 128:
                res ^= s[i] << 1
            else:
                res ^= (s[i] << 1) ^ 0x11b
    return res

def mix_column(state):
    cols = [[state[i][j] for i in range(4)] for j in range(4)]
    base_m = [2, 3, 1, 1]
    res = [[cross(rotate(base_m, -j), cols[i]) for j in range(4)] for i in range(4)]
    state = [[res[i][j] for i in range(4)] for j in range(4)]
    return state

def ark(state, round_key, r):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[4 * i + j]
    state[0][0] ^= r ^ 42
    return state

def aes(message, key):
    state = [
        [c for c in message[:4]],
        [c for c in message[4:8]],
        [c for c in message[8:12]],
        [c for c in message[12:]]
    ]
    state = ark(state, key, 0)
    for r in range(16):
        state = [[S[c] for c in row] for row in state]
        state = [rotate(state[i], i) for i in range(4)]
        state = mix_column(state)
        state = ark(state, rotate(key, r + 1), r + 1)
    return b''.join(bytes(row) for row in state)

def encrypt(message, key):
    if len(message) % 16 != 0:
        message = message + b'\x00' * (16 - len(message) % 16)
    cipher = b''
    for i in range(0, len(message), 16):
        cipher += aes(message[i:i + 16], key)
    return cipher

r = remote('52.59.124.14', 5103)
first_line = r.recvline().decode().strip()
self_encrypted = bytes.fromhex(first_line.split("'")[1])
r.recvuntil(b'message to encrypt: ')

# Find key candidates using S-box collision
key_pairs = []
for pos in range(16):
    ciphertext_map = {}
    
    for val in range(256):
        plaintext = b'\x00' * pos + bytes([val]) + b'\x00' * (15 - pos)
        r.sendline(plaintext.hex().encode())
    
    for val in range(256):
        line = r.recvline().decode().strip()
        while 'cipher.hex()' not in line:
            line = r.recvline().decode().strip()
        ct = line.split("'")[1]
        ciphertext_map[val] = ct
        r.recvuntil(b'message to encrypt: ')
    
    for val in range(256):
        if ciphertext_map[val] == ciphertext_map[val ^ 0x8C]:
            if pos == 0:
                k1, k2 = val ^ 42, (val ^ 0x8C) ^ 42
            else:
                k1, k2 = val, val ^ 0x8C
            key_pairs.append((k1, k2))
            break

r.sendline(b'end')

# Brute force 2^16 key combinations
for attempt in range(2**16):
    key = bytes([key_pairs[i][(attempt >> i) & 1] for i in range(16)])
    if encrypt(key, list(key)) == self_encrypted:
        r.sendlineafter(b'key in hex? ', key.hex().encode())
        print(r.recvall(timeout=3).decode())
        break

r.close()
```

>`ENO{a1l_cop5_ar3_br0adca5t1ng_w1th_t3tra}`