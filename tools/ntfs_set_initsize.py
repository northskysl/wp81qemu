#!/usr/bin/env python3
"""Raise the initialized size of a file's unnamed non-resident $DATA attribute
in an NTFS partition image (no other change).
usage: ntfs_set_initsize.py IMG MFT_RECORD NEW_INIT_SIZE MFT_LCN
Assumes $MFT is contiguous starting at MFT_LCN, 4 KiB clusters, 1 KiB records.
"""
import struct, sys

CLUSTER, RECSZ = 4096, 1024

def main():
    img, rec, new_init, mft_lcn = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0), int(sys.argv[4], 0)
    off = mft_lcn * CLUSTER + rec * RECSZ
    with open(img, 'r+b') as f:
        f.seek(off)
        raw = bytearray(f.read(RECSZ))
        assert raw[:4] == b'FILE', 'not a FILE record'
        usa_off, usa_cnt = struct.unpack_from('<HH', raw, 4)
        # validate fixups, work on a fixed-up copy for parsing
        usn = raw[usa_off:usa_off + 2]
        fixed = bytearray(raw)
        for i in range(1, usa_cnt):
            end = i * 512 - 2
            assert raw[end:end + 2] == usn, 'fixup mismatch'
            fixed[end:end + 2] = raw[usa_off + 2 * i:usa_off + 2 * i + 2]
        a = struct.unpack_from('<H', fixed, 0x14)[0]
        while True:
            atype, alen = struct.unpack_from('<II', fixed, a)
            if atype == 0xffffffff:
                sys.exit('no unnamed non-resident $DATA found')
            nonres, namelen = fixed[a + 8], fixed[a + 9]
            if atype == 0x80 and nonres == 1 and namelen == 0:
                alloc, size, init = struct.unpack_from('<QQQ', fixed, a + 0x28)
                print(f'record {rec}: $DATA at +{a:#x} alloc {alloc:#x} size {size:#x} init {init:#x}')
                field = a + 0x38
                assert field % 512 not in range(504, 512) or (field + 8) % 512 <= 504, 'field overlaps fixup'
                if not (init <= new_init <= size):
                    sys.exit(f'new init {new_init:#x} must be within [{init:#x}, {size:#x}]')
                struct.pack_into('<Q', raw, field, new_init)
                f.seek(off)
                f.write(raw)
                print(f'initialized size {init:#x} -> {new_init:#x}')
                return
            a += alen

if __name__ == '__main__':
    main()
