#!/usr/bin/env python3
"""
patch_schannel.py - teach an x86 WP8.1 SCHANNEL.DLL to accept and correctly
drive the two new AEAD suites added to NCRYPTSSLP.DLL:

    0xC02F  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xC030  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384

Two hardcoded suite-ID gates reject / misroute these IDs today.  Both are
retargeted into a code cave (unreferenced zero padding inside .text), leaving
the original logic for every existing suite byte-for-byte unchanged.

--- Patch 1: TLS1.2 suite-range gate @ VA 0x5882bf3c ---
    sub eax,0xc027 ; cmp eax,5 ; ja <reject> ; movzbl ... ; jmp *table(,eax,4)
The `ja` (taken when eax>5, i.e. suite outside 0xc027..0xc02c) currently goes
straight to the global REJECT handler 0x58815a09.  We retarget only that `ja`
rel32 to caveA, which accepts exactly eax==8/9 (0xC02F/0xC030) and rejects
everything else - identical to the original for all other suites.  The
fall-through path (eax<=5) and the jump table are untouched.

--- Patch 2: PRF-hash switch @ VA 0x58818d3d ---
    mov eax,[ebx+4] ; cmp eax,0x9c/0x9e/0xc02b -> SHA256
                      cmp eax,0x9d/0x9f/0xc02c -> SHA384 ; <fall through>
eax holds the suite ID and is preserved across the whole compare chain.  We
overwrite the LAST compare, `cmp eax,0xc02c` @ 0x58818d63 (5 bytes, a pure
immediate - no relocation), with `jmp caveB`.  caveB re-does the c02c compare
(-> SHA384), adds c02f -> SHA256 and c030 -> SHA384, and otherwise jumps to the
original fall-through at 0x58818d6a.  Because the cave contains only relative
branches and immediate compares, NO .reloc edits are needed.

Everything is verified against the input bytes before anything is written; any
mismatch aborts with no output.

Usage: patch_schannel.py IN.DLL OUT.DLL
"""
import struct
import sys

# ---- target VAs (verified in the original DLL) ----
IMAGE_BASE   = 0x58800000
ACCEPT_VA    = 0x58815a47   # Patch1 accept handler (movl $0x33,0x30(esi); ret)
REJECT_VA    = 0x58815a09   # Patch1 reject handler (movl $0x2e,0x30(esi); ret)
SHA256_VA    = 0x58818da9   # Patch2 PRF -> SHA256 (mov esi,0x800c)
SHA384_VA    = 0x58818d9b   # Patch2 PRF -> SHA384 (mov esi,0x800d)
FALLTHRU_VA  = 0x58818d6a   # Patch2 original fall-through (mov eax,ds:0x5884d000)

CAVE_RVA     = 0x4bc43      # unreferenced zero run in .text (len 433)

# ---- patch sites: (file_off, expected_bytes) ----
JA_FILE      = 0x2b344                       # 0f 87 <rel32>  (ja reject)
JA_EXPECT    = bytes.fromhex('0f87bf9afeff')
CMP_FILE     = 0x18163                       # 3d 2c c0 00 00 (cmp eax,0xc02c)
CMP_EXPECT   = bytes.fromhex('3d2cc00000')


def die(msg):
    print(f'ERROR: {msg}', file=sys.stderr)
    sys.exit(1)


def rel32(src_end_va, dst_va):
    """little-endian rel32 for a branch whose next instruction is at src_end_va"""
    return struct.pack('<I', (dst_va - src_end_va) & 0xFFFFFFFF)


def main():
    if len(sys.argv) != 3:
        die('usage: patch_schannel.py IN.DLL OUT.DLL')
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, 'rb').read())

    pe = struct.unpack_from('<I', d, 0x3C)[0]
    if d[pe:pe + 4] != b'PE\0\0':
        die('not a PE')
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    optsz = struct.unpack_from('<H', d, pe + 20)[0]
    base = struct.unpack_from('<I', d, pe + 52)[0]
    if base != IMAGE_BASE:
        die(f'unexpected ImageBase {base:#x} (expected {IMAGE_BASE:#x})')
    secs = [struct.unpack_from('<8sIIII', d, pe + 24 + optsz + 40 * i)
            for i in range(nsec)]

    def rva2off(r):
        for _, vs, va, rs, ro in secs:
            if va <= r < va + max(vs, rs):
                return (r - va) + ro
        return None

    cave_off = rva2off(CAVE_RVA)
    cave_va = IMAGE_BASE + CAVE_RVA
    if cave_off is None:
        die('cave RVA not in any section')

    # ---- verify every byte we rely on ----
    if bytes(d[JA_FILE:JA_FILE + 6]) != JA_EXPECT:
        die(f'Patch1 site @ {JA_FILE:#x} = {bytes(d[JA_FILE:JA_FILE+6]).hex()}, '
            f'expected {JA_EXPECT.hex()}')
    if bytes(d[CMP_FILE:CMP_FILE + 5]) != CMP_EXPECT:
        die(f'Patch2 site @ {CMP_FILE:#x} = {bytes(d[CMP_FILE:CMP_FILE+5]).hex()}, '
            f'expected {CMP_EXPECT.hex()}')
    # the cave must be zero where we write
    CAVE_USED = 0x40
    if any(d[cave_off:cave_off + CAVE_USED]):
        die(f'cave @ file {cave_off:#x} is not all-zero for {CAVE_USED} bytes')
    # ---- build caveA (Patch 1) ----
    # entry: eax = suite - 0xc027, reached only when eax > 5
    A = cave_va
    a = bytearray()
    a += bytes.fromhex('83e808')          # sub eax,8
    a += bytes.fromhex('83f801')          # cmp eax,1
    a += bytes.fromhex('7605')            # jbe +5  -> accept jmp
    # jmp REJECT  (e9 rel32)
    off_rej = A + len(a)
    a += b'\xe9' + rel32(off_rej + 5, REJECT_VA)
    # accept: jmp ACCEPT
    off_acc = A + len(a)
    a += b'\xe9' + rel32(off_acc + 5, ACCEPT_VA)
    lenA = len(a)

    # ---- build caveB (Patch 2) ----
    # entry: eax = suite ID (preserved from top of PRF switch)
    B = cave_va + lenA
    b = bytearray()
    b += bytes.fromhex('3d2cc00000')      # cmp eax,0xc02c
    off = B + len(b)
    b += b'\x0f\x84' + rel32(off + 6, SHA384_VA)   # je SHA384
    b += bytes.fromhex('3d2fc00000')      # cmp eax,0xc02f
    off = B + len(b)
    b += b'\x0f\x84' + rel32(off + 6, SHA256_VA)   # je SHA256
    b += bytes.fromhex('3d30c00000')      # cmp eax,0xc030
    off = B + len(b)
    b += b'\x0f\x84' + rel32(off + 6, SHA384_VA)   # je SHA384
    off = B + len(b)
    b += b'\xe9' + rel32(off + 5, FALLTHRU_VA)     # jmp original fall-through
    lenB = len(b)

    total = lenA + lenB
    if total > CAVE_USED:
        die(f'cave code {total} bytes exceeds reserved {CAVE_USED}')

    # ---- write cave ----
    d[cave_off:cave_off + lenA] = a
    d[cave_off + lenA:cave_off + lenA + lenB] = b

    # ---- Patch 1: retarget the `ja` rel32 to caveA ----
    # ja instruction @ file JA_FILE, 6 bytes, operand at JA_FILE+2
    ja_va = IMAGE_BASE + (JA_FILE - 0x400 + 0x1000)   # .text: raw 0x400, VA 0x1000
    new_rel = rel32(ja_va + 6, A)
    d[JA_FILE + 2:JA_FILE + 6] = new_rel

    # ---- Patch 2: overwrite `cmp eax,0xc02c` with `jmp caveB` ----
    cmp_va = IMAGE_BASE + (CMP_FILE - 0x400 + 0x1000)
    d[CMP_FILE:CMP_FILE + 5] = b'\xe9' + rel32(cmp_va + 5, B)

    # ---- recompute PE checksum ----
    cksum_off = pe + 24 + 64
    saved = struct.unpack_from('<I', d, cksum_off)[0]
    struct.pack_into('<I', d, cksum_off, 0)
    s = 0
    for i in range(0, len(d) & ~1, 2):
        s += d[i] | (d[i + 1] << 8)
        s = (s & 0xFFFF) + (s >> 16)
    if len(d) & 1:
        s += d[-1]
        s = (s & 0xFFFF) + (s >> 16)
    s = (s + (len(d) & 0xFFFF)) & 0xFFFF
    s = (s + (len(d) >> 16)) & 0xFFFF
    struct.pack_into('<I', d, cksum_off, s)

    open(dst, 'wb').write(bytes(d))
    print(f'caveA (Patch1) @ VA {A:#x}  {lenA} bytes: {bytes(a).hex()}')
    print(f'caveB (Patch2) @ VA {B:#x}  {lenB} bytes: {bytes(b).hex()}')
    print(f'Patch1: ja  @ VA {ja_va:#x}  rel32 -> caveA {A:#x}')
    print(f'Patch2: jmp @ VA {cmp_va:#x} (was cmp eax,0xc02c) -> caveB {B:#x}')
    print(f'PE checksum: {saved:#010x} -> {s:#010x}')
    print(f'wrote {dst} ({len(d)} bytes)')


if __name__ == '__main__':
    main()
