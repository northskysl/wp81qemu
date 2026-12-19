#!/usr/bin/env python3
"""Minimal read-only Windows registry hive (regf) reader.
usage: regread.py HIVE 'Path\\To\\Key' [-r depth]
Prints values and subkeys of the key (path is case-insensitive)."""
import struct, sys

class Hive:
    def __init__(self, path):
        self.d = open(path, 'rb').read()
        assert self.d[:4] == b'regf'
        self.root = struct.unpack_from('<I', self.d, 0x24)[0]

    def cell(self, off):
        return 4096 + off + 4  # skip cell size field

    def nk(self, off):
        o = self.cell(off)
        assert self.d[o:o+2] == b'nk', hex(off)
        flags, = struct.unpack_from('<H', self.d, o+2)
        nsub, = struct.unpack_from('<I', self.d, o+0x14)
        subl, = struct.unpack_from('<I', self.d, o+0x1c)
        nval, = struct.unpack_from('<I', self.d, o+0x24)
        vall, = struct.unpack_from('<I', self.d, o+0x28)
        nl, = struct.unpack_from('<H', self.d, o+0x48)
        raw = self.d[o+0x4c:o+0x4c+nl]
        name = raw.decode('latin1') if flags & 0x20 else raw.decode('utf-16le')
        return dict(name=name, nsub=nsub, subl=subl, nval=nval, vall=vall)

    def subkeys(self, off):
        k = self.nk(off)
        if not k['nsub']:
            return []
        return [self.nk(x) | {'off': x} for x in self._list(k['subl'])]

    def _list(self, off):
        o = self.cell(off)
        sig = self.d[o:o+2]
        n, = struct.unpack_from('<H', self.d, o+2)
        if sig in (b'lf', b'lh'):
            return [struct.unpack_from('<I', self.d, o+4+8*i)[0] for i in range(n)]
        if sig == b'li':
            return [struct.unpack_from('<I', self.d, o+4+4*i)[0] for i in range(n)]
        if sig == b'ri':
            out = []
            for i in range(n):
                out += self._list(struct.unpack_from('<I', self.d, o+4+4*i)[0])
            return out
        raise ValueError(sig)

    def values(self, off):
        k = self.nk(off)
        out = []
        if not k['nval']:
            return out
        lo = self.cell(k['vall'])
        for i in range(k['nval']):
            vo = self.cell(struct.unpack_from('<I', self.d, lo+4*i)[0])
            nl, ds, do, ty, fl = struct.unpack_from('<HIIIH', self.d, vo+2)
            raw = self.d[vo+0x14:vo+0x14+nl]
            name = (raw.decode('latin1') if fl & 1 else raw.decode('utf-16le')) or '(default)'
            if ds & 0x80000000:
                data = struct.pack('<I', do)[:ds & 0x7fffffff]
            else:
                data = self._data(do, ds)
            out.append((name, ty, data))
        return out

    def _data(self, off, size):
        o = self.cell(off)
        if self.d[o:o+2] == b'db' and size > 16344:
            n, lst = struct.unpack_from('<HI', self.d, o+2)
            lo = self.cell(lst); buf = b''
            for i in range(n):
                so = self.cell(struct.unpack_from('<I', self.d, lo+4*i)[0])
                sz = -struct.unpack_from('<i', self.d, so-4)[0] - 4
                buf += self.d[so:so+sz]
            return buf[:size]
        return self.d[o:o+size]

    def find(self, path):
        off = self.root
        for part in [p for p in path.split('\\') if p]:
            for sk in self.subkeys(off):
                if sk['name'].lower() == part.lower():
                    off = sk['off']; break
            else:
                raise KeyError(part)
        return off

def fmt(ty, data):
    if ty in (1, 2):
        return repr(data.decode('utf-16le', 'replace').rstrip('\0'))
    if ty == 7:
        return repr([s for s in data.decode('utf-16le', 'replace').split('\0') if s])
    if ty == 4 and len(data) >= 4:
        v = struct.unpack('<I', data[:4])[0]; return f'0x{v:x} ({v})'
    if ty == 11 and len(data) >= 8:
        return hex(struct.unpack('<Q', data[:8])[0])
    return f'bin[{len(data)}] ' + data[:48].hex()

def dump(h, off, path, depth):
    print(f'[{path}]')
    for name, ty, data in h.values(off):
        print(f'  {name} (type {ty}) = {fmt(ty, data)}')
    subs = h.subkeys(off)
    if depth <= 0:
        for sk in subs:
            print(f'  <{sk["name"]}>')
        return
    for sk in subs:
        dump(h, sk['off'], path + '\\' + sk['name'], depth - 1)

if __name__ == '__main__':
    h = Hive(sys.argv[1]); path = sys.argv[2] if len(sys.argv) > 2 else ''
    depth = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[3] == '-r' else 0
    dump(h, h.find(path), path or '\\', depth)
