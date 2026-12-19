#!/usr/bin/env python3
"""List PE imports as 'IAT_VA DLL!Function' (32/64-bit). usage: peimports.py FILE"""
import struct, sys
d = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]
nsec, optsz = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0]
opt = pe + 24; magic = struct.unpack_from('<H', d, opt)[0]; is64 = magic == 0x20b
base = struct.unpack_from('<Q' if is64 else '<I', d, opt + (24 if is64 else 28))[0]
ddir = opt + (112 if is64 else 96)
imp_rva = struct.unpack_from('<I', d, ddir + 8)[0]
secs = [struct.unpack_from('<8sIIII', d, opt + optsz + 40 * i) for i in range(nsec)]
def off(rva):
    for _, vs, va, rs, ro in secs:
        if va <= rva < va + max(vs, rs): return rva - va + ro
    raise ValueError(hex(rva))
def cstr(o): return d[o:d.index(b'\0', o)].decode()
o = off(imp_rva)
while True:
    ilt, _, _, name, iat = struct.unpack_from('<IIIII', d, o)
    if not name: break
    dll = cstr(off(name)); t = off(ilt or iat); i = 0
    while True:
        e = struct.unpack_from('<Q' if is64 else '<I', d, t)[0]
        if not e: break
        hi = 1 << (63 if is64 else 31)
        fn = f'#{e & 0xffff}' if e & hi else cstr(off(e & 0x7fffffff) + 2)
        print(f'{base + iat + i * (8 if is64 else 4):#x} {dll}!{fn}')
        t += 8 if is64 else 4; i += 1
    o += 20
