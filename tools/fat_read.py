#!/usr/bin/env python3
"""Read a file from a FAT12/16/32 image. usage: fat_read.py IMG /path [OUTFILE]
Writes to OUTFILE or stdout. Companion reader for fat_write.py (same geometry code)."""
import struct, sys

def main():
    img, path = sys.argv[1], sys.argv[2]
    out = sys.argv[3] if len(sys.argv) > 3 else None
    d = open(img, 'rb').read()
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

    def cloff(c):
        return data + (c - 2) * csz

    def chain(c):
        r = []
        while 2 <= c < END - 10:
            r.append(c); c = get(c)
        return r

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
        lfn = {}
        for off in entry_offsets:
            e = d[off:off + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn = {}
                continue
            if e[11] == 0x0F:
                raw = e[1:11] + e[14:26] + e[28:32]
                s = raw.decode('utf-16le', 'ignore').split('\uffff')[0].split('\x00')[0]
                lfn[e[0] & 0x1F] = s
                continue
            longname = ''.join(lfn[k] for k in sorted(lfn)) if lfn else ''
            lfn = {}
            nm = e[0:8].rstrip(b' ').decode('latin1')
            ext = e[8:11].rstrip(b' ').decode('latin1')
            short = nm + ('.' + ext if ext else '')
            if short.upper() == name or longname.upper() == name:
                clus = struct.unpack_from('<H', e, 26)[0] | (struct.unpack_from('<H', e, 20)[0] << 16 if is32 else 0)
                size = struct.unpack_from('<I', e, 28)[0]
                attr = e[11]
                return off, clus, size, attr
        return None

    parts = [p for p in path.split('/') if p]
    cur_start, is_root = 0, True
    ent = None
    for i, p in enumerate(parts):
        ent = find(dir_entry_offsets(cur_start, is_root), p)
        if not ent:
            sys.exit(f'not found: {p}')
        off, clus, size, attr = ent
        if i < len(parts) - 1 and not (attr & 0x10):
            sys.exit(f'not a directory: {p}')
        if i < len(parts) - 1:
            cur_start, is_root = clus, False
    off, start, fsize, attr = ent
    buf = b''
    for c in chain(start):
        buf += d[cloff(c):cloff(c) + csz]
    buf = buf[:fsize]
    if out:
        open(out, 'wb').write(buf)
        print(f'{path}: {fsize} bytes -> {out}', file=sys.stderr)
    else:
        sys.stdout.buffer.write(buf)

if __name__ == '__main__':
    main()
