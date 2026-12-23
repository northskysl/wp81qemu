#!/usr/bin/env python3
"""
patch_kernel_ci.py - relax the x86 WP8.1 kernel's per-page code-integrity check
so a *packaged / app-container* process (e.g. IExplore.exe) can map a patched,
signed user-mode image page without a fatal in-page fault.

Background
----------
A patched system DLL page (here: the GCM cipher-suite page of NCRYPTSSLP.DLL)
no longer matches its signed catalog page hash.  ntoskrnl validates image pages
with two distinct paths that both return STATUS_INVALID_IMAGE_HASH (0xC0000428):

  1. MiValidateImagePages - the load-time / shared-section validator.  Services
     and lsass take this path; it is what lets the OS schannel client load the
     patched DLL.
  2. the on-demand prototype-PTE fault resolver (a separate function that calls
     MiValidateImagePages as a subroutine) - the path a packaged app's private,
     relocated image page takes on demand-fault.

Relaxing only (1) is why the OS client works but IE does not: IE faults the
patched page in through (2), hits its stock 0xC0000428 return, and the page is
left not-present -> STATUS_IN_PAGE_ERROR -> RaiseFailFastException -> the IE
process dies mid-handshake (RST before ClientKeyExchange, no TLS alert).  That
"full server flight, then silent teardown" looks like a certificate rejection
but is the process dying on a code-integrity fault.

Fix (both gates), each a single relative-branch redirect to the function's own
page-map / insertion success path - NOT a "return success" (returning success
without inserting the page re-faults forever):

  * gate 1  MiValidateImagePages: the `jne <insert>` taken when the hash check
            passes is forced unconditional (`75 xx` -> `eb xx`), so a failed
            page also takes the insert path.  This neutralises the two
            0xC0000428 returns inside the function.
  * gate 2  prototype-PTE resolver: the single unconditional `jmp <fail-handler>`
            that leads to the third 0xC0000428 return is retargeted to the
            map-success block instead.

Then recompute the PE OptionalHeader.CheckSum (PE-header + 0x58).  Loading the
modified kernel still requires the boot-chain binary unlock (see
docs/ENGINEERING-LOG.md section 3) - no BCD flag relaxes winload's kernel check.

This operates on one specific x86 WP8.1 Update 1 ntoskrnl.exe build; it verifies
the original bytes at each site and refuses to touch a build it does not match.
Idempotent: a site already in its patched form is reported and left as-is.

usage: patch_kernel_ci.py IN_NTOSKRNL OUT_NTOSKRNL [--check]
"""
import struct, sys

# (file offset, original bytes, patched bytes, label)
SITES = [
    # gate 1: MiValidateImagePages  test eax,eax / jne <insert>  ->  jmp <insert>
    (0x000ce9f6, bytes.fromhex('753f'), bytes.fromhex('eb3f'),
     'MiValidateImagePages hash-fail branch -> insert path'),
    # gate 2: proto-PTE resolver  jmp <0xC0000428 handler>  ->  jmp <map-success>
    (0x0005077d, bytes.fromhex('e9a5120d00'), bytes.fromhex('e9b9fdffff'),
     'prototype-PTE resolver fail divert -> map-success block'),
]
# the three STATUS_INVALID_IMAGE_HASH return sites, used only to confirm the build
HASH_RETURNS = (0x000cea06, 0x000cea29, 0x00121a8b)  # each: b8 28 04 00 c0


def pe_checksum(buf):
    pe = struct.unpack_from('<I', buf, 0x3c)[0]
    field = pe + 24 + 64  # OptionalHeader.CheckSum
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


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__.strip().splitlines()[-1])
    src, dst = sys.argv[1], sys.argv[2]
    check = '--check' in sys.argv[3:]
    buf = bytearray(open(src, 'rb').read())
    assert buf[:2] == b'MZ', 'not a PE image'

    for off in HASH_RETURNS:
        if buf[off:off + 5] != bytes.fromhex('b82804' + '00c0'):
            sys.exit(f'build mismatch: no mov eax,0xC0000428 at {off:#x} '
                     f'(found {buf[off:off+5].hex()}) - wrong ntoskrnl build')

    changed = False
    for off, orig, patched, label in SITES:
        cur = buf[off:off + len(orig)]
        if cur == patched:
            print(f'  [=] {off:#010x} already patched  ({label})')
            continue
        if cur != orig:
            sys.exit(f'  [!] {off:#010x} expected {orig.hex()} or {patched.hex()}, '
                     f'found {cur.hex()} - refusing ({label})')
        if check:
            print(f'  [ ] {off:#010x} would patch {orig.hex()} -> {patched.hex()}  ({label})')
            continue
        buf[off:off + len(orig)] = patched
        print(f'  [+] {off:#010x} {orig.hex()} -> {patched.hex()}  ({label})')
        changed = True

    if check:
        return
    chk = pe_checksum(buf)
    print(f'  PE checksum recomputed: {chk:#x}')
    open(dst, 'wb').write(buf)
    print(f'wrote {dst} ({len(buf)} bytes){"" if changed else " (no code change; checksum refreshed)"}')


if __name__ == '__main__':
    main()
