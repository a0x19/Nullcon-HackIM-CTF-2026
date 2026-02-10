## Challenge Description
>Welcome to my TLS 0.1 encryption protocol. It features a hybrid encryption scheme while managing a good coding style.

> 52.59.124.14:5104 
---
### Analyzing the Source Code

Looking at `chall.py`, we see a hybrid encryption scheme:

```python
def encrypt(message : str, pubkey):
    key = bytes(8) + os.urandom(8)  # ← First 8 bytes are ZERO!
    encrypter = AES.new(key, AES.MODE_CBC)
    enc_message = encrypter.encrypt(pad(message.encode()))
    enc_key = pow(bytes_to_long(key), pubkey.e, pubkey.n)
    return len(enc_message).to_bytes(4) + encrypter.iv + enc_message + long_to_bytes(enc_key)
```

**Key Discovery #1**: The AES key is only 64 bits! First 8 bytes are always zero, only last 8 bytes are random.

The decryption function has an interesting check:

```python
if key > 1<<128:
    raise Exception('Error in key decryption')
```

**Key Discovery #2**: The server tells us if the decrypted key exceeds 2^128!

The server also provides different error messages:
- `"invalid padding"` - bad padding
- `"something else went wrong"` - key too large OR other errors
- `"That's the right start"` - plaintext starts with "ENO"

### Finding the Vulnerability

The RSA encryption has a **homomorphic property**: 
```
RSA(m1) × RSA(m2) ≡ RSA(m1 × m2) (mod n)
```

This means if we multiply the encrypted key by `factor^e mod n`, the server will decrypt to `original_key × factor`.

Combined with the threshold check, we have an **oracle** that tells us if `key × factor > 2^128`!

### The Attack Plan

We can use this to perform a **binary search**:

1. Start with range: `[0, 2^64)` (since only 64 bits are random)
2. For each iteration, test the midpoint `mid`:
   - Calculate `factor = 2^128 / mid`
   - Multiply encrypted key: `new_enc_key = enc_key × factor^e mod n`
   - Send modified ciphertext to server
   - Check response:
     - Error ("something else went wrong") → `key × factor >= 2^128` → `key >= mid` → search upper half
     - No error → `key × factor < 2^128` → `key < mid` → search lower half
3. Repeat until range is small enough to brute force

### Building the Exploit

First, let's connect and parse the encrypted flag:

```python
import socket
from Crypto.Cipher import AES
from Crypto.Util.number import bytes_to_long, long_to_bytes
import time

HOST = "52.59.124.14"
PORT = 5104

# Connect and get initial data
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))

data = b""
while b"input cipher (hex):" not in data:
    data += s.recv(4096)

lines = data.decode().strip().split('\n')
n = int(lines[0])
enc_flag = bytes.fromhex(lines[1].strip())

# Parse the ciphertext structure: [4:length][16:IV][variable:enc_msg][variable:RSA(key)]
l = bytes_to_long(enc_flag[:4])
iv = enc_flag[4:20]
enc_msg = enc_flag[20:20+l]
enc_key_orig = bytes_to_long(enc_flag[20+l:])

print(f"[+] Got RSA modulus n ({n.bit_length()} bits)")
print(f"[+] Encrypted AES key: {enc_key_orig}")
```

Now implement the binary search oracle attack:

```python
def send_cipher(s, cipher_hex):
    s.sendall((cipher_hex + '\n').encode())
    time.sleep(0.05)
    response = b""
    s.settimeout(1)
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk or b"input cipher (hex):" in chunk:
                break
            response += chunk
        except socket.timeout:
            break
    return response.decode()

def unpad(msg: bytes):
    try:
        pad_byte = msg[-1]
        if pad_byte == 0 or pad_byte > 16:
            return None
        for i in range(1, pad_byte + 1):
            if msg[-i] != pad_byte:
                return None
        return msg[:-pad_byte]
    except:
        return None

# Binary search using RSA oracle
e = 65537
lower = 0
upper = (1 << 64)
threshold = 1 << 128

print("\n[*] Starting binary search oracle attack...")

for iteration in range(64):
    mid = (lower + upper) // 2
    
    if upper - lower <= 1000:
        print(f"[+] Narrowed to {upper - lower} candidates after {iteration} iterations")
        break
    
    # Calculate factor such that: key * factor ≈ 2^128 when key = mid
    factor = threshold // (mid if mid > 0 else 1)
    
    if factor >= n:
        lower = mid
        continue
    
    # Multiply encrypted key by factor^e mod n
    modified_enc_key = (enc_key_orig * pow(factor, e, n)) % n
    test_cipher = long_to_bytes(l, 4) + iv + enc_msg + long_to_bytes(modified_enc_key)
    
    response = send_cipher(s, test_cipher.hex())
    
    if "something else went wrong" in response:
        # key * factor >= 2^128, so key >= mid
        lower = mid
        print(f"[{iteration+1}] Key >= {hex(mid)}")
    else:
        # key * factor < 2^128, so key < mid
        upper = mid
        print(f"[{iteration+1}] Key < {hex(mid)}")

s.close()
```

### Running the Exploit

After running the binary search for 56 iterations:

```
[1] Key < 0x8000000000000000
[2] Key >= 0x4000000000000000
[3] Key < 0x6000000000000000
...
[54] Key >= 0x405effb9bf31b400
[55] Key >= 0x405effb9bf31b600
[56] Key < 0x405effb9bf31b800
[+] Narrowed to 512 candidates after 56 iterations
```

Now we brute force the remaining 512 keys:

```python
print("\n[*] Brute-forcing the narrowed range...")
for candidate in range(lower, upper):
    key_bytes = candidate.to_bytes(16, 'big')
    
    try:
        decrypter = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
        msg_raw = decrypter.decrypt(enc_msg)
        msg = unpad(msg_raw)
        
        if msg and b'ENO' in msg:
            print(f"\n{'='*70}")
            print(f"[+] SUCCESS! Key: {hex(candidate)}")
            print(f"[+] Key bytes: {key_bytes.hex()}")
            print(f"[+] FLAG: {msg.decode()}")
            print(f"{'='*70}")
            break
    except:
        pass
```


>`ENO{Y4y_a_f4ctor1ng_0rac13}`
