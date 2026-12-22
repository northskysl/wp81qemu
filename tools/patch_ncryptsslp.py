#!/usr/bin/env python3
"""
patch_ncryptsslp.py — add TLS_ECDHE_RSA_WITH_AES_128/256_GCM_SHA256/384
(0xC02F / 0xC030) to an x86 WP8.1 NCRYPTSSLP.DLL by repurposing the rarely-used
ECDHE_RSA_*_CBC records in the cipher-suite table.

Strategy (surgical, in-place — the table is a fixed 33 x 0x58-byte array and
cannot grow):
  * 0xC027 records (ECDHE_RSA_AES_128_CBC_SHA256, P256/P384/P521)  -> 0xC02F
    (ECDHE_RSA_AES_128_GCM_SHA256)
  * 0xC028 records (ECDHE_RSA_AES_256_CBC_SHA384, P256/P384/P521)  -> 0xC030
    (ECDHE_RSA_AES_256_GCM_SHA384)

Per record only these fields change (everything else — AES, RSA signature,
ECDH curve, key-exchange strength, PRF, protocol mask — is already correct):
    f[0]  suite id      c027/c028 -> c02f/c030
    f[7]  mode          0 (CBC)   -> 4 (GCM)
    f[8]  chaining      <empty>   -> ptr "ChainingModeGCM"
    f[9]  mac hash      SHA256/384-> <empty sentinel>
    f[10] mac alg       0x800c/d  -> 0
    f[11] mac len       0x20/30   -> 0
    f[12] aead marker   2/3       -> 5
    name  "..._CBC_..." -> "..._GCM_..."  (same length, edited in place)

The GCM field values are read from the existing 0xC02B/0xC02C records so they
stay consistent with how this DLL already encodes GCM suites.

Usage: patch_ncryptsslp.py IN.DLL OUT.DLL
Exits non-zero (writing nothing) if any expected byte is not found.
"""
import struct
import sys

REC = 0x58
TABLE_OFF = 0x20B4
NREC = 33

# (suite_id_hex, label) of the GCM template records we copy field values from
GCM_TEMPLATE = {0xC02B: 0x2844,   # ECDHE_ECDSA_AES_128_GCM_SHA256_P256
                0xC02C: 0x294c}   # ECDHE_ECDSA_AES_256_GCM_SHA384_P384

# target records to repurpose: file offset -> (new_suite_id, template_suite_id)
TARGETS = {
    0x29FC: (0xC02F, 0xC02B),   # c027 P256 -> c02f
    0x2A54: (0xC02F, 0xC02B),   # c027 P384 -> c02f
    0x2AAC: (0xC02F, 0xC02B),   # c027 P521 -> c02f
    0x2B04: (0xC030, 0xC02C),   # c028 P256 -> c030
    0x2B5C: (0xC030, 0xC02C),   # c028 P384 -> c030
    0x2BB4: (0xC030, 0xC02C),   # c028 P521 -> c030
}

# expected old suite ids at those offsets (sanity)
EXPECT_OLD_ID = {0x29FC: 0xC027, 0x2A54: 0xC027, 0x2AAC: 0xC027,
                 0x2B04: 0xC028, 0x2B5C: 0xC028, 0x2BB4: 0xC028}


def die(msg):
    print(f'ERROR: {msg}', file=sys.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) != 3:
        die(__doc__.split('\n')[1])
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, 'rb').read())

    pe = struct.unpack_from('<I', d, 0x3C)[0]
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    optsz = struct.unpack_from('<H', d, pe + 20)[0]
    base = struct.unpack_from('<I', d, pe + 52)[0]
    secs = [struct.unpack_from('<8sIIII', d, pe + 24 + optsz + 40 * i) for i in range(nsec)]

    def rva2off(v):
        r = v - base
        for _, vs, va, rs, ro in secs:
            if va <= r < va + max(vs, rs):
                return r - va + ro
        return None

    def rdstr(o):
        e = o
        while e + 1 < len(d) and d[e:e + 2] != b'\0\0':
            e += 2
        return d[o:e].decode('utf-16le', 'replace')

    # --- sanity: table parses, template records are what we expect ---
    for sid, off in GCM_TEMPLATE.items():
        if struct.unpack_from('<I', d, off)[0] != sid:
            die(f'template @ {off:#x} is not suite {sid:#x}')
    tmpl = {}
    for sid, off in GCM_TEMPLATE.items():
        f = struct.unpack_from('<22I', d, off)
        tmpl[sid] = f
    # GCM field values that must be identical across both templates
    gcm_mode = tmpl[0xC02B][7]
    gcm_chain = tmpl[0xC02B][8]      # ptr -> "ChainingModeGCM"
    gcm_nmac = tmpl[0xC02B][9]       # empty sentinel
    if gcm_mode != 4:
        die(f'template mode != 4 (got {gcm_mode})')
    if rdstr(rva2off(gcm_chain)) != 'ChainingModeGCM':
        die('template f[8] is not ChainingModeGCM')
    if tmpl[0xC02B][10] or tmpl[0xC02B][11] or tmpl[0xC02B][12] != 5:
        die('template GCM mac/[12] unexpected')

    changes = 0
    for off, (new_id, tmpl_id) in TARGETS.items():
        old_id = struct.unpack_from('<I', d, off)[0]
        if old_id != EXPECT_OLD_ID[off]:
            die(f'@ {off:#x}: expected suite {EXPECT_OLD_ID[off]:#x}, found {old_id:#x}')
        f = list(struct.unpack_from('<22I', d, off))
        t = tmpl[tmpl_id]

        # name string: read pointer, verify old name, rewrite CBC->GCM in place
        name_ptr = f[1]
        noff = rva2off(name_ptr)
        if noff is None:
            die(f'@ {off:#x}: name ptr {name_ptr:#x} not resolvable')
        old_name = rdstr(noff)
        if 'CBC' not in old_name or 'RSA' not in old_name:
            die(f'@ {off:#x}: unexpected name {old_name!r}')
        new_name = old_name.replace('CBC', 'GCM')
        if len(new_name) != len(old_name):
            die(f'@ {off:#x}: name length changed ({len(old_name)}->{len(new_name)})')
        new_name_bytes = new_name.encode('utf-16le') + b'\0\0'
        old_name_bytes = old_name.encode('utf-16le') + b'\0\0'
        if bytes(d[noff:noff + len(old_name_bytes)]) != old_name_bytes:
            die(f'@ {off:#x}: name bytes mismatch at file {noff:#x}')
        d[noff:noff + len(new_name_bytes)] = new_name_bytes

        # apply field transforms (copy GCM values from template)
        f[0] = new_id
        f[7] = gcm_mode            # 4 = GCM
        f[8] = gcm_chain           # ChainingModeGCM
        f[9] = gcm_nmac            # empty (no MAC hash)
        f[10] = 0
        f[11] = 0
        f[12] = 5                  # AEAD
        # f[20] (PRF) intentionally left as-is: already correct per key size

        struct.pack_into('<22I', d, off, *f)
        changes += 1
        print(f'  {off:#06x}: {old_id:#06x} -> {new_id:#06x}  '
              f'{old_name}  =>  {new_name}')

    if changes != 6:
        die(f'expected 6 record changes, made {changes}')

    # --- recompute PE checksum (correctness; not strictly required for
    #     user-mode under TESTSIGNING, but do it right) ---
    cksum_off = pe + 24 + 64   # CheckSum field in optional header (PE32)
    saved = struct.unpack_from('<I', d, cksum_off)[0]
    struct.pack_into('<I', d, cksum_off, 0)
    total = 0
    for i in range(0, len(d) - 1, 2):
        total += d[i] | (d[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    # fold in the file length (standard PE checksum)
    total = (total + (len(d) & 0xFFFF)) & 0xFFFF
    total = (total + (len(d) >> 16)) & 0xFFFF
    struct.pack_into('<I', d, cksum_off, total)
    print(f'  PE checksum: {saved:#010x} -> {total:#010x}')

    open(dst, 'wb').write(bytes(d))
    print(f'wrote {dst} ({len(d)} bytes, {changes} records repurposed)')


if __name__ == '__main__':
    main()
