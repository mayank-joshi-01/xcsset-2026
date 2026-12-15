#!/usr/bin/env python3
"""Decode XCSSET string obfuscation in a module. Text processing only; nothing is executed.
Each module carries its own decoder handler (random name, keyed 52-char alphabet, shift).
This finds that handler automatically and replaces every call with the decoded literal.
Usage: python3 -I deobfuscate_strings.py <module.applescript> <out.applescript>
"""
import re, sys
src = open(sys.argv[1], encoding='utf-8', errors='replace').read()
m = re.search(r'on (\w+)\((\w+)\)\s*\n\s*considering case.*?set \w+ to "([A-Za-z]{52})".*?set \w+ to (\d+)', src, re.S)
if not m: sys.exit('[-] decoder handler not found')
FN, K, S = m.group(1), m.group(3), int(m.group(4)) or 1
H = len(K) // 2
def dec(s):
    o = []
    for c in s:
        j = K.find(c) + 1
        if j <= 0: o.append(c); continue
        if j <= H:
            v = (j - S) % H
            if v <= 0: v += H
        else:
            v = ((j - H - S) % H) + H
            if v <= H: v += H
        o.append(K[v - 1])
    return ''.join(o)
out = re.sub(FN + r'\("((?:[^"\\]|\\.)*)"\)', lambda x: '"' + dec(x.group(1)) + '"', src)
open(sys.argv[2], 'w').write(out)
print(f'[+] decoder={FN} alphabet={K} shift={S}; wrote {sys.argv[2]}')
if __name__ == '__main__' and len(sys.argv) > 3:   # optional: decode a raw string
    print(dec(sys.argv[3]))
