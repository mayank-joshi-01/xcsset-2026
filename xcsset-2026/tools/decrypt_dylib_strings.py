#!/usr/bin/env python3
"""Statically decrypt the XOR-obfuscated strings of the XCSSET Safari dylib ("Merlin",
hoxQngnyoDkhox). Nothing is executed or loaded: bytes are read and XORed, nothing more.

How the sample obfuscates strings
  * Every sensitive string lives in __TEXT,__cstring as raw XOR ciphertext (no NUL between blobs).
  * The decryptor (+[_vAimAek _cAPZcAqwaABeeXw:]) XORs byte i with key[i % len(key)].
  * The key is the first CFString constant (__DATA_CONST,__cfstring entry #0). The tool finds it automatically.
  * Each call site loads the blob address (adrp+add) and its length (mov w3,#N) before
    dataWithBytes:length:, so the (address, length) pairs are recovered from the arm64 disassembly.

Usage
  python3 -I decrypt_dylib_strings.py <dylib.bin> [-o out.tsv] [--key KEY] [--cfstring-index N]
                                       [--arch arm64]

Requires: macOS `otool` (Xcode command line tools) for the call-site pairing step. Python 3 stdlib only.
Handles universal (fat) binaries; the arm64 slice is analysed by default.
"""
import argparse, os, re, struct, subprocess, sys, tempfile

CPU = {'arm64': 0x0100000C, 'x86_64': 0x01000007}


# ---------- container / Mach-O parsing ----------
def thin_slice(data, arch):
    """Return the bytes of the requested architecture (handles fat and thin files)."""
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):                      # fat32 / fat64 (big-endian)
        fat64 = magic == 0xCAFEBABF
        n = struct.unpack_from('>I', data, 4)[0]
        for i in range(n):
            if fat64:
                cpu, _, off, size, _, _ = struct.unpack_from('>iiQQII', data, 8 + i * 32)
            else:
                cpu, _, off, size, _ = struct.unpack_from('>iiIII', data, 8 + i * 20)
            if (cpu & 0xFFFFFFFF) == CPU[arch]:
                return data[off:off + size]
        sys.exit(f'[-] no {arch} slice in fat file')
    if struct.unpack_from('<I', data, 0)[0] != 0xFEEDFACF:
        sys.exit('[-] not a 64-bit Mach-O')
    return data


def parse_macho(b):
    """Return (segments, sections). segment: (name, vmaddr, vmsize, fileoff, filesize)
    section: {(segname, sectname): (addr, size, fileoff)}"""
    ncmds = struct.unpack_from('<I', b, 16)[0]
    off, segs, sects = 32, [], {}
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', b, off)
        if cmd == 0x19:                                         # LC_SEGMENT_64
            name = b[off + 8:off + 24].split(b'\0')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', b, off + 24)
            nsects = struct.unpack_from('<I', b, off + 64)[0]
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
            s = off + 72
            for _ in range(nsects):
                sn = b[s:s + 16].split(b'\0')[0].decode()
                sg = b[s + 16:s + 32].split(b'\0')[0].decode()
                addr, ssize = struct.unpack_from('<QQ', b, s + 32)
                foff = struct.unpack_from('<I', b, s + 48)[0]
                sects[(sg, sn)] = (addr, ssize, foff)
                s += 80
        off += size
    return segs, sects


def vm_to_off(segs, vm):
    for _, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vm < vmaddr + vmsize:
            return fileoff + (vm - vmaddr)
    return None


# ---------- key recovery ----------
def get_key(b, segs, sects, index):
    addr, size, off = sects[('__DATA_CONST', '__cfstring')]
    isa, flags, ptr, length = struct.unpack_from('<QQQQ', b, off + 32 * index)
    target = ptr & 0xFFFFFFFFF                                  # strip chained-fixup high bits (36-bit target)
    fo = vm_to_off(segs, target)
    if fo is None:
        sys.exit('[-] cannot resolve CFString pointer')
    return b[fo:fo + length]


# ---------- call-site recovery from disassembly ----------
def disassemble(slice_bytes, arch):
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, 'slice')
        open(p, 'wb').write(slice_bytes)
        r = subprocess.run(['otool', '-tV', p], capture_output=True, text=True)
        if r.returncode:
            sys.exit('[-] otool failed: ' + r.stderr.strip())
        return r.stdout.splitlines()


def call_sites(dis, cs_lo, cs_hi):
    """Yield (function, addr, length) for adrp/add address loads inside __cstring followed by mov w3,#len."""
    func = '?'
    seen = set()
    for i, ln in enumerate(dis):
        if ln.endswith(':') and not ln[:1].isdigit():
            func = ln[:-1]
            continue
        m = re.search(r'adrp\s+(x\d+), \d+ ; (0x[0-9a-f]+)', ln)
        if not m:
            continue
        reg, page = m.group(1), int(m.group(2), 16)
        addr = None
        j = i + 1
        for j in range(i + 1, min(i + 4, len(dis))):
            a = re.search(r'add\s+' + reg + r', ' + reg + r', #(0x[0-9a-f]+)', dis[j])
            if a:
                addr = page + int(a.group(1), 16)
                break
        if addr is None or not (cs_lo <= addr < cs_hi):
            continue
        n = None
        for k in range(j + 1, min(j + 4, len(dis))):
            mm = re.search(r'mov\s+w3, #(0x[0-9a-f]+|\d+)', dis[k])
            if mm:
                n = int(mm.group(1), 0)
                break
        if n is None or (addr, n) in seen:
            continue
        seen.add((addr, n))
        yield func, addr, n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dylib')
    ap.add_argument('-o', '--out', help='write TSV (function<TAB>address<TAB>plaintext)')
    ap.add_argument('--key', help='override XOR key (default: read CFString constant)')
    ap.add_argument('--cfstring-index', type=int, default=0, help='which CFString holds the key (default 0)')
    ap.add_argument('--arch', default='arm64', choices=['arm64'], help='slice to analyse (arm64 only)')
    a = ap.parse_args()

    raw = open(a.dylib, 'rb').read()
    b = thin_slice(raw, a.arch)
    segs, sects = parse_macho(b)
    key = a.key.encode() if a.key else get_key(b, segs, sects, a.cfstring_index)
    print(f'[+] key = {key!r}')

    cs_addr, cs_size, _ = sects[('__TEXT', '__cstring')]
    dis = disassemble(b, a.arch)
    rows = []
    for func, addr, n in call_sites(dis, cs_addr, cs_addr + cs_size):
        fo = vm_to_off(segs, addr)
        ct = b[fo:fo + n]
        pt = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
        rows.append((func, addr, pt.decode('utf-8', 'replace')))
    for func, addr, s in rows:
        print(f'{func[:55]:55} 0x{addr:x}  {s!r}')
    print(f'[+] decrypted {len(rows)} strings')
    if a.out:
        with open(a.out, 'w') as f:
            for func, addr, s in rows:
                f.write(f'{func}\t0x{addr:x}\t{s!r}\n')
        print(f'[+] wrote {a.out}')


if __name__ == '__main__':
    main()
