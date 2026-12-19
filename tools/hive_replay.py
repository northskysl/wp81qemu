#!/usr/bin/env python3
"""Replay a Windows 8.1+ registry transaction log (HvLE entries) into a hive.
usage: hive_replay.py PRIMARY LOG OUT
Applies every log entry whose sequence number is >= the primary's seq2 (in
order, consecutive), then marks the hive clean and fixes the header checksum.
"""
import struct, sys

def checksum(base):
    x = 0
    for i in range(0, 0x1fc, 4):
        x ^= struct.unpack_from('<I', base, i)[0]
    if x == 0xffffffff:
        x = 0xfffffffe
    elif x == 0:
        x = 1
    return x

def main(prim_path, log_path, out_path):
    hive = bytearray(open(prim_path, 'rb').read())
    log = open(log_path, 'rb').read()
    assert hive[:4] == b'regf' and log[:4] == b'regf'
    seq1, seq2 = struct.unpack_from('<II', hive, 4)
    print(f'primary seq1={seq1} seq2={seq2}')
    o, want, applied, last_bins = 512, seq2, 0, None
    while o + 40 <= len(log) and log[o:o+4] == b'HvLE':
        size, flags, seq, bins, npages = struct.unpack_from('<IIIII', log, o + 4)
        if seq < want:
            o += size
            continue
        if seq != want:
            print(f'gap: expected seq {want}, found {seq}; stopping')
            break
        refs = [struct.unpack_from('<II', log, o + 40 + 8 * i) for i in range(npages)]
        data = o + 40 + 8 * npages
        need = 4096 + bins
        if len(hive) < need:
            hive.extend(b'\0' * (need - len(hive)))
        for off, sz in refs:
            assert off + sz <= bins, (hex(off), hex(sz), hex(bins))
            hive[4096 + off:4096 + off + sz] = log[data:data + sz]
            data += sz
        assert data <= o + size, 'page data overruns entry'
        print(f'applied entry seq {seq}: {npages} pages, bins size {bins:#x}')
        applied += 1
        last_bins = bins
        want += 1
        o += size
    if last_bins is not None:
        struct.pack_into('<I', hive, 0x28, last_bins)
        del hive[4096 + last_bins:]
    struct.pack_into('<II', hive, 4, want, want)
    struct.pack_into('<I', hive, 0x1fc, checksum(hive))
    open(out_path, 'wb').write(hive)
    print(f'{applied} entries applied; wrote {out_path} (seq {want}/{want}, {len(hive)} bytes)')

if __name__ == '__main__':
    main(*sys.argv[1:4])
