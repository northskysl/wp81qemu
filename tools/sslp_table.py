#!/usr/bin/env python3
"""Dump the cipher-suite table of an x86 NCRYPTSSLP.DLL (0x58-byte records)."""
import struct, sys
d = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]; nsec = struct.unpack_from('<H', d, pe+6)[0]
optsz = struct.unpack_from('<H', d, pe+20)[0]; base = struct.unpack_from('<I', d, pe+52)[0]
secs = [struct.unpack_from('<8sIIII', d, pe+24+optsz+40*i) for i in range(nsec)]
def off(v):
    r = v - base
    for _, vs, va, rs, ro in secs:
        if va <= r < va + max(vs, rs): return r - va + ro
def s(v):
    o = off(v) if v > base else None
    if o is None: return f'{v:#x}'
    e = o
    while d[e:e+2] != b'\0\0': e += 2
    t = d[o:e].decode('utf-16le', 'replace')
    return t if t.isprintable() and t else f'{v:#x}'
REC = 0x58
# find table start: walk back from first c02b record while records look like suites
o = d.find(struct.pack('<I', 0xc02b))
while True:
    p = o - REC
    sid = struct.unpack_from('<I', d, p)[0]
    if not (0 < sid <= 0xffff and off(struct.unpack_from('<I', d, p+4)[0] or 1) is not None): break
    o = p
start = o; n = 0
while True:
    f = struct.unpack_from('<22I', d, o)
    if not (0 < f[0] <= 0xffff) or off(f[1]) is None: break
    print(f'{o:#06x} {f[0]:#06x} {s(f[1]):50s} ciph={s(f[2])}/{f[3]:#x} bits={f[4]} key={f[5]} blk={f[6]} mode={f[7]} '
          f'[8]={s(f[8])} [9]={s(f[9])} mac={f[10]:#x}/{f[11]} [12]={f[12]} [13]={s(f[13])} proto={f[14]:#x} '
          f'kx={f[15]}/{f[16]} [17]={s(f[17])} [18]={f[18]} curve={f[19]} prf={s(f[20])} [21]={f[21]:#x}')
    o += REC; n += 1
print(f'table at file {start:#x}, {n} records, ends {o:#x}; next dwords:', ' '.join(f'{x:08x}' for x in struct.unpack_from('<8I', d, o)))
