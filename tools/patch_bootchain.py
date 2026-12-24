#!/usr/bin/env python3
r"""
patch_bootchain.py - defeat a boot stage's load-time image validation so the
*next* modified stage loads, by neutralising `ImgpFilterValidationFailure`.

That function decides whether a hash/signature validation failure is fatal;
forcing it to return STATUS_SUCCESS (0) makes every failure non-fatal, so a
modified winload / ntoskrnl / ci.dll loads. It is only called *on* failure, so
valid images are unaffected. The function is x86 `__fastcall` and cleans 4 bytes
of stack, so the whole body is replaced by its entry with:

    33 c0            xor eax, eax        ; STATUS_SUCCESS
    c2 04 00         ret 4

Then the PE `OptionalHeader.CheckSum` (PE-header + 0x58) is recomputed - a
separate gate (`STATUS_IMAGE_CHECKSUM_MISMATCH`, 0xC0000221) that each stage
applies to the next and to itself.

Stages (this specific WP8.1 Update 1 build; entry located by the UTF-16 string
"*** Windows is unable to verify the signature of ... the file %s." and the
enclosing `cmp esi, 0xC0000428` / `ret 4`):

    winload.exe            entry @ file 0x360fd   (a raw PE on the MainOS NTFS)
    bootmgr.exe            entry @ file 0x19d5a   (the DECOMPRESSED bootmgr PE;
                                                   unpack \BOOTMGR first with
                                                   xca_huff_decompress.py, repack
                                                   with bmxh_repack.py)

ntoskrnl's *per-page* CI is a different patch - use tools/patch_kernel_ci.py.

Verifies the original bytes and refuses a build it does not recognise.
Idempotent (an already-patched entry is reported and left as-is).

usage: patch_bootchain.py IN_PE OUT_PE [--stage auto|winload|bootmgr] [--check]
"""
import struct, sys

PROLOGUE = bytes.fromhex('8bff558bec')         # mov edi,edi; push ebp; mov ebp,esp
PATCH = bytes.fromhex('33c0c20400')            # xor eax,eax; ret 4
STAGES = {'winload': 0x360fd, 'bootmgr': 0x19d5a}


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
    chk = (s + len(buf)) & 0xffffffff
    struct.pack_into('<I', buf, field, chk)
    return chk


def detect(buf):
    hits = [name for name, off in STAGES.items()
            if off + 5 <= len(buf) and buf[off:off + 5] in (PROLOGUE, PATCH)]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        sys.exit('no known ImgpFilterValidationFailure entry found at any stage '
                 'offset - wrong binary or build (pass --stage to force)')
    sys.exit(f'ambiguous: entry bytes present at multiple stages {hits}; pass --stage')


def main():
    a = sys.argv[1:]
    check = '--check' in a
    a = [x for x in a if x != '--check']
    stage = 'auto'
    if '--stage' in a:
        i = a.index('--stage'); stage = a[i + 1]; del a[i:i + 2]
    if len(a) < 2:
        sys.exit(__doc__.strip().splitlines()[-1])
    src, dst = a[0], a[1]
    buf = bytearray(open(src, 'rb').read())
    assert buf[:2] == b'MZ', 'not a PE image (decompress \\BOOTMGR first)'

    if stage == 'auto':
        stage = detect(buf)
    if stage not in STAGES:
        sys.exit(f'unknown stage {stage!r} (winload|bootmgr|auto)')
    off = STAGES[stage]
    cur = buf[off:off + 5]
    print(f'stage: {stage}  entry @ {off:#x}  bytes {cur.hex()}')

    if cur == PATCH:
        print('  [=] already patched')
    elif cur != PROLOGUE:
        sys.exit(f'  [!] expected prologue {PROLOGUE.hex()} or patch {PATCH.hex()}, '
                 f'found {cur.hex()} - refusing')
    elif check:
        print(f'  [ ] would patch {PROLOGUE.hex()} -> {PATCH.hex()}')
    else:
        buf[off:off + 5] = PATCH
        print(f'  [+] patched {PROLOGUE.hex()} -> {PATCH.hex()}')

    if check:
        return
    print(f'  PE checksum recomputed: {pe_checksum(buf):#x}')
    open(dst, 'wb').write(buf)
    print(f'wrote {dst} ({len(buf)} bytes)')


if __name__ == '__main__':
    main()
