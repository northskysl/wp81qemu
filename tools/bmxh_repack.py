#!/usr/bin/env python3
r"""
bmxh_repack.py - splice a patched, decompressed bootmgr PE back into the
\BOOTMGR container (the final step of the boot-chain unlock, see
docs/ENGINEERING-LOG.md section 3).

\BOOTMGR (FAT root of the EFIESP partition) is a 16-bit stub + a resource-only
PE, then the real bootmgr.exe stored as an LZXPRESS-Huffman ([MS-XCA]) blob
described by a `BMXH` descriptor at file 0x68a0:

    0x68a0  'BMXH'
    0x68a4  u32  compressed length
    0x68a8  u32  decompressed length (== the real bootmgr.exe image size)
    0x88b0  the compressed blob

This tool takes the original \BOOTMGR (for the stub and the BMXH params) and a
patched decompressed bootmgr PE (as produced by xca_huff_decompress.py then
patch_bootchain.py). It:

  1. truncates the PE to the original decompressed length (xca_huff_decompress
     overshoots to a 64 KiB block boundary; the real image is exactly declen),
  2. recomputes that image's PE checksum (so the final boot image is valid),
  3. recompresses it with tools/xca_huff_compress.py,
  4. writes stub[:0x88b0] + blob and sets the BMXH compressed length, leaving
     the decompressed length unchanged (the stub allocates declen bytes).

The repacked file may differ in size from the original: the boot stub's load
buffer tolerates a somewhat larger compressed blob (confirmed by boot), so this
does NOT force the result to the original compressed size.

Deploy the result with tools/fat_replace.py (\BOOTMGR is a FAT *root* file) then
tools/push_partition.py on partition 1.

usage: bmxh_repack.py ORIG_BOOTMGR PATCHED_PE OUT_BOOTMGR
"""
import os, struct, subprocess, sys, tempfile

PAYLOAD_OFF = 0x88b0
BMXH_OFF = 0x68a0


def pe_checksum(buf):
    pe = struct.unpack_from('<I', buf, 0x3c)[0]
    field = pe + 24 + 64
    struct.pack_into('<I', buf, field, 0)
    s = 0
    for i in range(0, len(buf) - 1, 2):
        s += buf[i] | (buf[i + 1] << 8)
    if len(buf) & 1:
        s += buf[-1]
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    struct.pack_into('<I', buf, field, (s + len(buf)) & 0xffffffff)


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__.strip().splitlines()[-1])
    orig_path, pe_path, out_path = sys.argv[1:4]
    orig = open(orig_path, 'rb').read()
    if orig[BMXH_OFF:BMXH_OFF + 4] != b'BMXH':
        sys.exit(f'no BMXH descriptor at {BMXH_OFF:#x} - not a WP8.1 \\BOOTMGR')
    old_complen, declen = struct.unpack_from('<II', orig, BMXH_OFF + 4)
    print(f'BMXH: declen {declen:#x} ({declen}), old complen {old_complen:#x} ({old_complen})')

    pe = bytearray(open(pe_path, 'rb').read())
    if pe[:2] != b'MZ':
        sys.exit('patched PE is not an MZ image')
    if len(pe) < declen:
        sys.exit(f'patched PE ({len(pe)}) shorter than declen ({declen})')
    del pe[declen:]                    # drop decoder overshoot; keep the real image
    pe_checksum(pe)

    with tempfile.TemporaryDirectory() as td:
        pin, pout = os.path.join(td, 'pe'), os.path.join(td, 'blob')
        open(pin, 'wb').write(pe)
        comp = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'xca_huff_compress.py')
        r = subprocess.run([sys.executable, comp, pin, pout], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f'xca_huff_compress failed:\n{r.stderr}')
        print('  ' + r.stdout.strip())
        blob = open(pout, 'rb').read()

    out = bytearray(orig[:PAYLOAD_OFF])
    out += blob
    struct.pack_into('<I', out, BMXH_OFF + 4, len(blob))   # new compressed length
    # declen (BMXH_OFF+8) left unchanged
    open(out_path, 'wb').write(out)
    print(f'new complen {len(blob):#x} ({len(blob)}); wrote {out_path} '
          f'({len(out)} bytes; original {len(orig)})')
    if len(blob) > old_complen:
        print(f'  note: blob is {len(blob) - old_complen} bytes larger than the '
              f'original (boot-tested OK)')


if __name__ == '__main__':
    main()
