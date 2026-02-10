## Challenge Description
>I wanted to implement post-quantum-cryptography and I am quite sure I made no error.

>52.59.124.14:5101 
---

### Overview

Matrix-based affine cipher with chosen-plaintext oracle. Encryption: `c = (A × m + b) mod 65` where A is 16×16 matrix, messages are base64-encoded first.

### Vulnerability

**MOD = 65 = 5 × 13** is composite (not prime). This breaks standard matrix operations in ℤ/65ℤ but enables Chinese Remainder Theorem attack:
- Solve system in GF(5) and GF(13) separately
- Combine solutions using CRT
- Recover full key through chosen-plaintext queries

### Attack

1. **Get reference:** Query `000000000000000000000000` → base64 `AAAAAAAAAAAAAAAA` (all index 26)
2. **Recover matrix A:** For each column j, craft message changing one base64 position by +1, subtract reference to get column
3. **Recover vector b:** `b = ref_cipher - A × [26]*16 mod 65`
4. **Decrypt flag:** Solve `A × x = (cipher - b) mod 65` using CRT (solve mod 5 and mod 13, then combine)

### Solution Script

```python
#!/usr/bin/env python3
from pwn import *
import base64
import json

ALPHABET = b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='
MOD = 65  # = 5 * 13
BLOCK_SIZE = 16

def gauss_solve_gf(matrix, target, prime):
    """Solve matrix * x = target in GF(prime) using Gaussian elimination"""
    size = len(matrix)
    aug = [[matrix[i][j] % prime for j in range(size)] + [target[i] % prime] for i in range(size)]
    
    for col in range(size):
        # Find pivot
        pivot = next((r for r in range(col, size) if aug[r][col] % prime != 0), None)
        assert pivot is not None, f"Singular in GF({prime})"
        aug[col], aug[pivot] = aug[pivot], aug[col]
        
        # Normalize pivot row
        inv = pow(aug[col][col], prime - 2, prime)
        aug[col] = [(x * inv) % prime for x in aug[col]]
        
        # Eliminate column
        for row in range(size):
            if row != col:
                factor = aug[row][col]
                aug[row] = [(aug[row][j] - factor * aug[col][j]) % prime for j in range(size + 1)]
    
    return [aug[i][size] for i in range(size)]

def chinese_remainder(r1, m1, r2, m2):
    """CRT: x ≡ r1 (mod m1), x ≡ r2 (mod m2)"""
    m1_inv = pow(m1, m2 - 2, m2)
    return (r1 + m1 * ((r2 - r1) * m1_inv % m2)) % (m1 * m2)

def solve_crt(A, target):
    """Solve A*x = target (mod 65) via CRT"""
    x5 = gauss_solve_gf(A, target, 5)
    x13 = gauss_solve_gf(A, target, 13)
    return [chinese_remainder(x5[i], 5, x13[i], 13) for i in range(len(target))]

def craft_message(col):
    """Craft 12-byte message changing base64 position col from A to B"""
    msg = bytearray(12)
    g, p = col // 4, col % 4
    if p == 0: msg[3*g] = 0x04
    elif p == 1: msg[3*g + 1] = 0x10
    elif p == 2: msg[3*g + 2] = 0x40
    else: msg[3*g + 2] = 0x01
    return msg

def main():
    conn = remote('52.59.124.14', 5101)
    flag_cipher = json.loads(conn.recvline().decode().strip())
    
    query = lambda h: json.loads(conn.recvline() if conn.sendlineafter(b'(in hex): ', h.encode() if isinstance(h, str) else h) is None else conn.recvline().decode().strip())
    
    # Get reference (all zeros -> all 'A' in base64)
    ref = query('000000000000000000000000')[:BLOCK_SIZE]
    
    # Recover matrix A column-by-column
    A = [[0]*BLOCK_SIZE for _ in range(BLOCK_SIZE)]
    for col in range(BLOCK_SIZE):
        test = query(craft_message(col).hex())[:BLOCK_SIZE]
        for row in range(BLOCK_SIZE):
            A[row][col] = (test[row] - ref[row]) % MOD
    
    # Recover b = ref - A*[26]*16
    b = [(ref[i] - sum(A[i][j] * 26 for j in range(BLOCK_SIZE))) % MOD for i in range(BLOCK_SIZE)]
    
    # Decrypt flag
    decrypted = []
    for blk in range(len(flag_cipher) // BLOCK_SIZE):
        block = flag_cipher[blk*BLOCK_SIZE:(blk+1)*BLOCK_SIZE]
        rhs = [(block[i] - b[i]) % MOD for i in range(BLOCK_SIZE)]
        decrypted.extend(solve_crt(A, rhs))
    
    # Decode base64
    b64 = bytes([ALPHABET[i] for i in decrypted]).rstrip(b'=')
    b64 += b'=' * ((4 - len(b64) % 4) % 4)
    flag = base64.b64decode(b64).decode()
    
    print(f"[+] FLAG: {flag}")
    conn.sendlineafter(b'(in hex): ', b'exit')
    conn.close()

if __name__ == '__main__':
    main()
```


>`ENO{l1ne4r_alg3br4_i5_ev3rywh3re}`
