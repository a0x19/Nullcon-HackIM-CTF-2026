## Challenge Description
>Whenever I try to get the flag, I only get some checksum. I feel like I'm going in circles.

> 52.59.124.14:5100 

---
### Overview
The server performs `reduce(flag, f)` where `f` is a random 32-bit polynomial. The reduce function does `a ^= f << (l - BITS)` which is polynomial division in GF(2)[x] - this is how CRC works. Each connection gives us `flag mod f` for different random `f`.



Since we get the same flag modulo different polynomials, we can apply Chinese Remainder Theorem in GF(2)[x]. Collect ~50 samples from the server, implement polynomial arithmetic (division, GCD, extended GCD), then use CRT to combine all congruences. When the combined modulus exceeds the flag's bit length, we recover the complete flag.

```python
#!/usr/bin/env python3
import socket
import time

# GF(2) polynomial arithmetic operations
def gf2_divmod(a, b):
    """Division and modulo in GF(2)[x]"""
    if b == 0:
        raise ZeroDivisionError
    q = 0
    deg_b = b.bit_length() - 1
    while a.bit_length() - 1 >= deg_b:
        shift = a.bit_length() - 1 - deg_b
        q ^= (1 << shift)
        a ^= (b << shift)
    return q, a

def gf2_mul(a, b):
    """Multiplication in GF(2)[x]"""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        b >>= 1
    return result

def gf2_gcd(a, b):
    """GCD in GF(2)[x]"""
    while b:
        a, b = b, gf2_divmod(a, b)[1]
    return a

def gf2_egcd(a, b):
    """Extended GCD in GF(2)[x] - returns (gcd, s, t) where gcd = s*a + t*b"""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    
    while r:
        q, remainder = gf2_divmod(old_r, r)
        old_r, r = r, remainder
        old_s, s = s, old_s ^ gf2_mul(q, s)
        old_t, t = t, old_t ^ gf2_mul(q, t)
    
    return old_r, old_s, old_t

def chinese_remainder_gf2(r1, m1, r2, m2):
    """CRT for GF(2)[x]"""
    # Extended GCD to get Bezout coefficients
    g, s, t = gf2_egcd(m1, m2)
    
    # For CRT, we need m1 and m2 to be coprime
    if g != 1:
        return None, None
    
    # CRT formula: x = r1 * t * m2 + r2 * s * m1 (mod m1*m2)
    # where s*m1 + t*m2 = 1
    lcm = gf2_mul(m1, m2)
    term1 = gf2_mul(gf2_mul(r1, t), m2)
    term2 = gf2_mul(gf2_mul(r2, s), m1)
    result = term1 ^ term2
    result = gf2_divmod(result, lcm)[1]
    
    return result, lcm

def get_sample():
    """Get one sample from the server"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(('52.59.124.14', 5100))
        data = s.recv(1024).decode().strip()
        s.close()
        
        parts = data.split()
        remainder = int(parts[0])
        modulus = int(parts[1])
        
        # The reduce function stops at bit_length > 32, so we need actual remainder
        remainder = gf2_divmod(remainder, modulus)[1]
        
        return remainder, modulus
    except Exception as e:
        print(f"Error: {e}")
        return None, None

# Collect samples from server
print("[*] Collecting samples from server...")
samples = []
for i in range(60):
    r, m = get_sample()
    if r is not None:
        samples.append((r, m))
        print(f"[+] Sample {i+1}: r={r}, m={m}")
    time.sleep(0.05)

print(f"\n[*] Collected {len(samples)} samples")

# Apply CRT to reconstruct the flag
print("[*] Applying Chinese Remainder Theorem in GF(2)[x]...")
current_r, current_m = samples[0]

for i in range(1, len(samples)):
    r2, m2 = samples[i]
    
    # Remove common factors
    g = gf2_gcd(current_m, m2)
    if g != 1:
        m2_new = gf2_divmod(m2, g)[0]
        if m2_new > 1:
            r2_new = gf2_divmod(r2, m2_new)[1]
            result, new_mod = chinese_remainder_gf2(current_r, current_m, r2_new, m2_new)
            if result is not None:
                current_r, current_m = result, new_mod
    else:
        result, new_mod = chinese_remainder_gf2(current_r, current_m, r2, m2)
        if result is not None:
            current_r, current_m = result, new_mod
    
    print(f"[*] Progress: {i+1}/{len(samples)}, modulus bits: {current_m.bit_length()}")

# Convert result to flag
print(f"\n[*] Final result bits: {current_r.bit_length()}")
flag_bytes = current_r.to_bytes((current_r.bit_length() + 7) // 8, byteorder='big')

try:
    flag = flag_bytes.decode()
    print(f"\n[+] Flag: {flag}")
except:
    print(f"\n[?] Raw bytes: {flag_bytes}")
```

>`ENO{CRC_is_just_some_modular_remainder}`
