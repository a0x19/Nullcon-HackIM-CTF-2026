## Challenge Description
>Check out our new secure pastebin service! We rolled our own cryptographic signatures to protect paste access - after all, why trust those boring standard libraries when you can build something custom?

>Can you prove that our homebrewed crypto isn't as secure as we think and get access to the 'flag' paste?

> 52.59.124.14:5005 
---

### Overview

A paste service that generates signatures for paste IDs. Goal: forge a signature for `id=flag` to read the flag.

### Vulnerability

The signature scheme uses a custom XOR-based algorithm:

1. `H = SHA256(paste_id)` split into 4 blocks (H0..H3, 8 bytes each)
2. Secret key material `m = SHA256(key)[0:24]` split into 3 blocks (M0, M1, M2, 8 bytes each)
3. For each block i: select `Ci = M[Hi[0] % 3]`
4. Generate signature:
   - `S0 = H0 ⊕ C0`
   - `Si = Hi ⊕ Ci ⊕ S(i-1)` for i > 0

**Critical flaw:** XOR is reversible. Since H is known (computed from paste_id), we can recover the M blocks:

```
C0 = H0 ⊕ S0
Ci = Hi ⊕ Si ⊕ S(i-1)
```

Each Ci is one of {M0, M1, M2}. With 2-3 sample pastes, we recover all three M blocks.

### Exploitation

```bash
# 1. Create sample pastes, extract (id, sig) pairs
curl -X POST -d "content=$(openssl rand -hex 12)" http://52.59.124.14:5005/create.php -i

# 2. For each paste: compute H, reverse XOR to extract M blocks
H = SHA256(paste_id)
for each block i: Ci = Hi ⊕ Si ⊕ S(i-1)

# 3. Once M0, M1, M2 recovered, forge signature for "flag"
# 4. Retrieve flag
curl "http://52.59.124.14:5005/view.php?id=flag&sig=<forged_sig>"
```

### Exploit Script

```bash
#!/bin/bash

BASE_URL="http://52.59.124.14:5005"

# Function to XOR two hex strings (8 bytes each)
xor_hex() {
    local hex1=$1
    local hex2=$2
    local result=""
    
    for ((i=0; i<16; i+=2)); do
        local byte1=$((16#${hex1:$i:2}))
        local byte2=$((16#${hex2:$i:2}))
        local xored=$(printf "%02x" $((byte1 ^ byte2)))
        result="${result}${xored}"
    done
    
    echo "$result"
}

# Function to create a paste and extract id and sig
create_paste() {
    local content=$1
    local response=$(curl -s -X POST -d "content=$content" -i "$BASE_URL/create.php" 2>/dev/null)
    local location=$(echo "$response" | grep -i "Location:" | cut -d' ' -f2 | tr -d '\r')
    local url_param=$(echo "$location" | grep -oP 'url=\K[^&]+' | sed 's/%3A/:/g; s/%2F/\//g; s/%3F/?/g; s/%3D/=/g; s/%26/\&/g')
    local paste_id=$(echo "$url_param" | grep -oP 'id=\K[^&]+')
    local sig=$(echo "$url_param" | grep -oP 'sig=\K[^&]+')
    echo "$paste_id:$sig"
}

# Function to derive M segments from paste id and signature
derive_segments() {
    local paste_id=$1
    local sig=$2
    local h=$(echo -n "$paste_id" | openssl sha256 | awk '{print $2}')
    
    for i in {0..3}; do
        local offset=$((i * 16))
        local hi=${h:$offset:16}
        local si=${sig:$offset:16}
        
        if [ $i -eq 0 ]; then
            local ci=$(xor_hex "$hi" "$si")
        else
            local prev_offset=$(((i-1) * 16))
            local prev=${sig:$prev_offset:16}
            local temp=$(xor_hex "$hi" "$si")
            local ci=$(xor_hex "$temp" "$prev")
        fi
        
        local h_byte=$((16#${h:$offset:2}))
        local seg_idx=$((h_byte % 3))
        echo "$seg_idx:$ci"
    done
}

# Function to compute signature for a given paste_id and M blocks
compute_signature() {
    local paste_id=$1
    local m0=$2
    local m1=$3
    local m2=$4
    local h=$(echo -n "$paste_id" | openssl sha256 | awk '{print $2}')
    local sig=""
    local prev="0000000000000000"
    
    for i in {0..3}; do
        local offset=$((i * 16))
        local hi=${h:$offset:16}
        local h_byte=$((16#${h:$offset:2}))
        local seg_idx=$((h_byte % 3))
        
        local ci=""
        case $seg_idx in
            0) ci="$m0" ;;
            1) ci="$m1" ;;
            2) ci="$m2" ;;
        esac
        
        if [ $i -eq 0 ]; then
            local si=$(xor_hex "$hi" "$ci")
        else
            local temp=$(xor_hex "$hi" "$ci")
            local si=$(xor_hex "$temp" "$prev")
        fi
        
        sig="${sig}${si}"
        prev="$si"
    done
    
    echo "$sig"
}

# Main attack: Create pastes until we recover all 3 M segments
declare -A segments
attempt=0

while [ ${#segments[@]} -lt 3 ] && [ $attempt -lt 10 ]; do
    attempt=$((attempt + 1))
    random_content=$(openssl rand -hex 12)
    result=$(create_paste "$random_content")
    paste_id=$(echo "$result" | cut -d':' -f1)
    sig=$(echo "$result" | cut -d':' -f2-)
    
    [ -z "$paste_id" ] && continue
    
    last_id="$paste_id"
    last_sig="$sig"
    
    while IFS=: read -r idx value; do
        [ -z "${segments[$idx]}" ] && segments[$idx]="$value"
    done < <(derive_segments "$paste_id" "$sig")
done

# Verify recovery
computed=$(compute_signature "$last_id" "${segments[0]}" "${segments[1]}" "${segments[2]}")
[ "$computed" != "$last_sig" ] && echo "Verification failed!" && exit 1

# Forge signature for "flag" and retrieve it
flag_sig=$(compute_signature "flag" "${segments[0]}" "${segments[1]}" "${segments[2]}")
response=$(curl -s "$BASE_URL/view.php?id=flag&sig=$flag_sig")
echo "$response" | grep -oP 'ENO\{[^}]+\}'
```
>`ENO{cr3at1v3_cr7pt0_c0nstruct5_cr4sh_c4rd5}`