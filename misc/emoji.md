
## Challenge

A `README.md` file containing a single visible emoji: 💯

But the file is 117 bytes - way too large for just one emoji!

---

## Solution

The emoji is followed by **28 invisible Unicode characters** from the Variation Selectors Supplement block (U+E0100–U+E01EF).

### Decoding Formula

```
ASCII_value = (codepoint - 0xE0100) + 16
```

### Solve Script

```python
data = open('README.md', 'r').read().strip()

# Skip visible emoji, decode hidden characters
flag = ''
for char in data[1:]:
    ascii_val = (ord(char) - 0xE0100) + 16
    flag += chr(ascii_val)

print(flag)  # ENO{EM0J1S_UN1COD3_1S_MAG1C}
```

>`ENO{EM0J1S_UN1COD3_1S_MAG1C}`

