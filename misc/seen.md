## Description
> Well this LOOKS like its an easy one :)
---
## Solution

Opening `index.html` reveals a client-side JavaScript flag checker with:

- An encoded string using Unicode variation selectors (U+FE00 range)
- A custom PRNG-based verification algorithm

```python
#!/usr/bin/env python3

def solve():
    # Encoded string using Unicode variation selectors
    s = "︍︃︁️︇︁︋︂︌︅︀︀︁︄︀︆︇︃︋︅︄︂︎︈︆︌︅︅︁︆︍︎︎︉︌︃︂︄︌︇️︅️︈︂︎︍︉︋︋︁︍︂︋︇︍︋︄︆︀︀︄︎︎︇︀︋︍︍︍︈︇︌︈︅︁︍︉︆︍️︅︁︀︉︂︀︈️︄︆︆︎︍︁︇︉︎︁︋️︇︆︎️︌︀︄︀︂️︌︆︎️︅︇︈︈︇︁︎︈︌︀︊️︅︇︃︈︍︀︎︈︄︇︀︉︌︇︈︍︀"
    vs = 0xFE00
    
    # Decode the string into byte array
    t = []
    for i in range(0, len(s), 2):
        byte = ((ord(s[i]) - vs) << 4) | (ord(s[i + 1]) - vs)
        t.append(byte)
    
    flag_length = len(t) // 2
    expected_outputs = t[flag_length:]
    
    print(f"Flag length: {flag_length}")
    
    # Brute force each byte of the flag
    flag = []
    
    for pos in range(flag_length):
        found = False
        
        # Try printable ASCII first (32-126), then all bytes (0-255)
        try_ranges = [(32, 127), (0, 256)]
        
        for start, end in try_ranges:
            for char_code in range(start, end):
                # Test with this character at current position
                test_flag = flag + [char_code]
                
                # Run the generator algorithm
                gen = 0x10231048
                matches = True
                
                for i in range(len(test_flag)):
                    gen = ((gen ^ 0xA7012948 ^ test_flag[i]) + 131203) & 0xFFFFFFFF
                    gen_byte = (gen % 256 + 256) % 256
                    
                    if expected_outputs[i] != gen_byte:
                        matches = False
                        break
                
                if matches:
                    flag.append(char_code)
                    char = chr(char_code) if 32 <= char_code <= 126 else f"\\x{char_code:02x}"
                    print(f"Position {pos:2d}: '{char}' ({char_code})")
                    found = True
                    break
            
            if found:
                break
        
        if not found:
            print(f"Position {pos}: No valid character found!")
            break
    
    # Convert to string
    flag_string = ''.join(chr(c) for c in flag)
    print(f"\n{flag_string}")
    return flag_string

if __name__ == "__main__":
    solve()

```

> `ENO{W0W_1_D1DN'T_533_TH4T_C0M1NG!!!}`
>