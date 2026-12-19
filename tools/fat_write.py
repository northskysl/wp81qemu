#!/usr/bin/env python3
"""Replace a file's contents in a FAT12/16/32 image, growing/shrinking its
cluster chain as needed (same geometry, both FATs kept in sync).
usage: fat_write.py IMG /path/to/file SRCFILE
Only short (8.3) names are matched, uppercased.
"""
import struct, sys

def main():
    img, path, src = sys.argv[1], sys.argv[2], sys.argv[3]
    d = bytearray(open(img, 'rb').read())
    bps = struct.unpack_from('<H', d, 11)[0]; spc = d[13]
    resv = struct.unpack_from('<H', d, 14)[0]; nfat = d[16]
    rootent = struct.unpack_from('<H', d, 17)[0]
    spf = struct.unpack_from('<H', d, 22)[0] or struct.unpack_from('<I', d, 36)[0]
    tot = struct.unpack_from('<H', d, 19)[0] or struct.unpack_from('<I', d, 32)[0]
    is32 = rootent == 0
    fat0 = resv * bps
    nclus = (tot - (resv + nfat * spf + (rootent * 32 + bps - 1) // bps)) // spc + 2
    fat16 = nclus < 0xFFF5
    END = 0xFFFF if fat16 else 0x0FFFFFFF
    rootdir = fat0 + nfat * spf * bps
    data = rootdir + ((rootent * 32 + bps - 1) // bps) * bps
    csz = spc * bps

    def get(c):
        o = fat0 + c * (2 if fat16 else 4)
        return struct.unpack_from('<H' if fat16 else '<I', d, o)[0] & (0xFFFF if fat16 else 0x0FFFFFFF)
    def setf(c, v):
        for n in range(nfat):
            o = fat0 + n * spf * bps + c * (2 if fat16 else 4)
            struct.pack_into('<H' if fat16 else '<I', d, o, v & (0xFFFF if fat16 else 0x0FFFFFFF))
    def cloff(c):
        return data + (c - 2) * csz
    def chain(c):
        r = []
        while 2 <= c < END - 10:
            r.append(c); c = get(c)
        return r

    def read_dir(entries_off_list):
        # entries_off_list: list of absolute byte offsets holding 32-byte entries
        for off in entries_off_list:
            yield off, d[off:off + 32]

    def dir_entry_offsets(start_cluster, is_root):
        if is_root and not is32:
            for i in range(rootent):
                yield rootdir + i * 32
        else:
            for c in chain(start_cluster):
                base = cloff(c)
                for i in range(csz // 32):
                    yield base + i * 32

    def find(entry_offsets, name):
        name = name.upper()
        lfn = {}  # seq -> 13 chars, for the pending long name
        for off in entry_offsets:
            e = d[off:off + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn = {}
                continue
            if e[11] == 0x0F:  # LFN fragment
                seq = e[0] & 0x1F
                chars = b''.join(e[i:i + 2] for i in (1, 3, 5, 7, 9, 14, 16, 18, 20, 24, 28, 30))
                # offsets per spec: 1-10, 14-25, 28-31 (12 UCS-2 at 1,3,5,7,9,14,16,18,20,22,24,28,30)
                raw = e[1:11] + e[14:26] + e[28:32]
                s = raw.decode('utf-16le', 'ignore')
                s = s.split('￿')[0].split('\x00')[0]
                lfn[seq] = s
                continue
            longname = ''.join(lfn[k] for k in sorted(lfn)) if lfn else ''
            lfn = {}
            nm = e[0:8].rstrip(b' ').decode('latin1')
            ext = e[8:11].rstrip(b' ').decode('latin1')
            short = nm + ('.' + ext if ext else '')
            if short.upper() == name or longname.upper() == name:
                clus = struct.unpack_from('<H', e, 26)[0] | (struct.unpack_from('<H', e, 20)[0] << 16 if is32 else 0)
                size = struct.unpack_from('<I', e, 28)[0]
                return off, clus, size
        return None

    parts = [p for p in path.split('/') if p]
    cur_start, is_root = 0, True
    ent = None
    for i, p in enumerate(parts):
        ent = find(dir_entry_offsets(cur_start, is_root), p)
        if not ent:
            sys.exit(f'not found: {p}')
        off, clus, size = ent
        if i < len(parts) - 1:
            cur_start, is_root = clus, False
    off, start, oldsize = ent
    newdata = open(src, 'rb').read()
    need = max(1, (len(newdata) + csz - 1) // csz)
    old = chain(start)
    if need > len(old):
        free = [c for c in range(2, nclus) if get(c) == 0 and c not in old]
        if len(free) < need - len(old):
            sys.exit('not enough free clusters')
        newch = old + free[:need - len(old)]
    else:
        for c in old[need:]:
            setf(c, 0)
        newch = old[:need]
    for i, c in enumerate(newch):
        setf(c, newch[i + 1] if i + 1 < len(newch) else END)
    pad = newdata.ljust(need * csz, b'\0')
    for i, c in enumerate(newch):
        o = cloff(c)
        d[o:o + csz] = pad[i * csz:(i + 1) * csz]
    struct.pack_into('<I', d, off + 28, len(newdata))
    struct.pack_into('<H', d, off + 26, newch[0] & 0xFFFF)
    if is32:
        struct.pack_into('<H', d, off + 20, (newch[0] >> 16) & 0xFFFF)
    open(img, 'wb').write(d)
    print(f'{path}: {oldsize}->{len(newdata)} bytes, {len(old)}->{len(newch)} clusters '
          f'(start {start}->{newch[0]})')

if __name__ == '__main__':
    main()
