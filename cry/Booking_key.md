## Challenge Description
>Books have always been a beautiful place to hide information, sometimes in plain sight.

>52.59.124.14:5102 
---

### Initial Reconnaissance

We're given two files: `chal.txt` (Alice in Wonderland text) and `chall.py` (the server code). Looking at the server code reveals a book cipher challenge:

```python
def encrypt(message, book, start):
    current = start
    cipher = []
    for char in message:
        count = 0
        while book[current] != char:
            current = (current + 1) % len(book)
            count += 1
        cipher.append(count)
    return cipher
```

The server generates a random 32-character password using only letters that exist in the book, encrypts it from a random starting position, and sends us the cipher (list of step counts). We must decrypt 3 passwords correctly to get the flag.

### Understanding the Cipher

The encryption walks through the book character-by-character. For each password character, it counts steps forward from the current position until finding that character. The count becomes the cipher value, and the position stays at the found character for the next iteration.

Key insight: Given a cipher and starting position, decryption is deterministic - we just follow the steps. The challenge is finding the correct starting position among 50,000+ possibilities.

### Solution Approach

Since we don't know the starting position, we try all possible positions and filter candidates:

1. **Validity check**: All 32 decrypted characters must be letters (the server only uses letters from the book)

2. **Violation check**: For the correct starting position, each cipher value represents the first occurrence of that character. If we're at the wrong position, a character might appear earlier than the cipher indicates - these are "violations". The correct password has 0 violations.

3. **Statistical scoring**: Random passwords from 51 chars (26 lowercase + 25 uppercase) should have ~50% uppercase. We prefer candidates with uppercase count close to 16.

The actual book used by the server is Project Gutenberg #19033, constructed as:
- Header: "Produced by..." with specific newlines
- Body: Content between `*** START ***` and `*** END ***` markers  
- Trailing newline

**Script:**

```python
#!/usr/bin/env python3
from pwn import *
import string

# Load PG #19033 and construct book
with open('19033-0.txt', 'r') as f:
    pg = f.read()

start_idx = pg.index('*** START OF THE PROJECT GUTENBERG EBOOK 19033 ***\n') + 52
end_idx = pg.index('\n*** END OF THE PROJECT GUTENBERG EBOOK 19033 ***')
pg_body = pg[start_idx:end_idx]

header = ("Produced by Jason Isbell, Irma Spehar, and the Online\n"
          "Distributed Proofreading Team at http://www.pgdp.net\n"
          "\n\n\n\n\n\n\n\n\n")

BOOK = header + pg_body + "\n"
valid_chars = set(c for c in string.ascii_letters if c in BOOK)

def decrypt_from_position(cipher, start):
    pos = start
    password = []
    for step in cipher:
        pos = (pos + step) % len(BOOK)
        password.append(BOOK[pos])
    return ''.join(password)

def check_violations(cipher, start):
    pos, violations, password = start, 0, []
    for step in cipher:
        target_pos = (pos + step) % len(BOOK)
        target_char = BOOK[target_pos]
        # Check if char appears before cipher indicates
        for i in range(1, step):
            if BOOK[(pos + i) % len(BOOK)] == target_char:
                violations += 1
                break
        password.append(target_char)
        pos = target_pos
    return violations, ''.join(password)

def find_password(cipher):
    candidates = []
    for start in range(len(BOOK)):
        pwd = decrypt_from_position(cipher, start)
        if all(c in valid_chars for c in pwd):
            violations, _ = check_violations(cipher, start)
            upper_count = sum(1 for c in pwd if c.isupper())
            upper_diff = abs(upper_count - 16)
            candidates.append((violations, upper_diff, pwd))
    
    candidates.sort()  # Sort by violations, then uppercase deviation
    return candidates[0][2]

r = remote('52.59.124.14', 5102)
r.recvline()

for _ in range(3):
    cipher = eval(r.recvline().decode().strip())
    password = find_password(cipher)
    r.recvuntil(b'password: ')
    r.sendline(password.encode())
    r.recvline()

print(r.recvline().decode().strip())
r.close()
```

>`ENO{y0u_f1nd_m4ny_th1ng5_in_w0nd3r1and}`

