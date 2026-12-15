#!/usr/bin/env python3
"""Decrypt the XCSSET stage-4 argument (what /tmp/yr does), without running anything.
Usage: XCSSET_KEY_PREFIX=<62 hex chars> python3 -I decrypt_stage4_blob.py <stage4_file> [MM]
  XCSSET_KEY_PREFIX: the fixed key prefix from the hidden shell command that /tmp/yr builds
                     (not published here; recover it from your own sample's disassembly).
  stage4_file: the AppleScript returned by /s/xffw (contains '$cmd /tmp/yr <ARG>')
  MM: UTC month the payload was served (key suffix). Default: try all 12.
Requires: pip install cryptography
"""
import re, sys, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os
KEY_PREFIX = os.environ.get('XCSSET_KEY_PREFIX', '')  # + "$(date -u +%m)"
if not re.fullmatch(r'[0-9a-fA-F]{62}', KEY_PREFIX):
    sys.exit('[-] set XCSSET_KEY_PREFIX to the 62-hex-char prefix from your sample')
t = open(sys.argv[1], errors='replace').read()
arg = re.search(r'\$cmd " & \w+ & " (\S+) >/dev/null', t).group(1)
iv, ct = bytes.fromhex(arg[:32]), base64.b64decode(arg[32:])
months = [sys.argv[2]] if len(sys.argv) > 2 else [f'{m:02d}' for m in range(1, 13)]
for mm in months:
    pt = Cipher(algorithms.AES(bytes.fromhex(KEY_PREFIX + mm)), modes.CBC(iv)).decryptor().update(ct)
    p = pt[-1]
    if 1 <= p <= 16 and pt[-p:] == bytes([p]) * p and pt[:1] == b'{':   # padding alone gives false positives
        rec = pt[:-p].decode('utf-8', 'replace')
        open('decrypted_record.txt', 'w').write(rec)
        m = re.search(r'\ba:\s*"([A-Za-z0-9+/=]+)"', rec)
        if m:
            open('main_module.applescript', 'w').write(base64.b64decode(m.group(1)).decode('utf-8', 'replace'))
            print(f'[+] month {mm}: wrote decrypted_record.txt and main_module.applescript')
        else:
            print(f'[+] month {mm}: wrote decrypted_record.txt (no {{a:...}} field; inspect it)')
        break
else:
    print('[-] no month key worked')
