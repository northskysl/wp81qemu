#!/usr/bin/env python3
r"""
patch_sysreg.py - register the TLS_ECDHE_RSA AES-GCM cipher suites
(0xC02F / 0xC030) in a Windows Phone 8.1 x86 SYSTEM hive, so that schannel
OFFERS them in the ClientHello.

The offer is built from the registry, not from the NCRYPTSSLP record table:
schannel enumerates the cipher-suite names configured under
    ...\Control\Cryptography\Configuration
and resolves each one through BCryptQueryProviderRegistration. A suite is only
offered if its name appears in every one of these places. Stock WP8.1 ships the
unused ECDHE-RSA AES-CBC-SHA2 suites there but not their GCM equivalents, so
this tool renames the former to the latter -- CBC -> GCM, same string length --
in place, wherever each full suite name occurs:

  * the per-suite subkeys under
        Local\Default\00010002\<SuiteName>
    (6 subkeys, P256/P384/P521 for AES-128-SHA256 and AES-256-SHA384)
  * the Functions (REG_MULTI_SZ) preference lists under
        Local\Default\00010002   and   Local\SSL\00010002
    (the P256/P384 entries that stock actually enables)
  * the Functions lists of the provider registration under
        Providers\Microsoft SSL Protocol Provider\{KM,UM}\00010002
    (all six)

Because CBC and GCM are the same length, every edit is size-stable: the hive
file does not grow, so the result can be written straight back into the image
with ntfs_inplace.py. Renaming a subkey also invalidates its entry in the
parent 'lh' subkey list (an index of name hashes the kernel binary-searches),
so this tool recomputes those hashes and re-sorts the list, then recomputes the
regf base-block checksum.

Pair this with patch_ncryptsslp.py (repurposes the matching CBC records in
NCRYPTSSLP.DLL to 0xC02F/0xC030) and patch_schannel.py (retargets the suite-ID
gates in SCHANNEL.DLL). See docs/ENGINEERING-LOG.md section 7.

usage: patch_sysreg.py IN_SYSTEM OUT_SYSTEM
       patch_sysreg.py --check HIVE        (report current ECDHE-RSA state)
"""
import struct
import sys

# The six renames. CBC -> GCM is a same-length edit (both three ASCII chars).
# AES-128 uses SHA256, AES-256 uses SHA384; each has P256/P384/P521 variants.
RENAMES = []
for bits, sha in (("128", "SHA256"), ("256", "SHA384")):
    for curve in ("P256", "P384", "P521"):
        cbc = "TLS_ECDHE_RSA_WITH_AES_%s_CBC_%s_%s" % (bits, sha, curve)
        gcm = "TLS_ECDHE_RSA_WITH_AES_%s_GCM_%s_%s" % (bits, sha, curve)
        assert len(cbc) == len(gcm)
        RENAMES.append((cbc, gcm))

NEW_NAMES = {gcm for _, gcm in RENAMES}


# --- minimal regf reader (same cell layout as tools/regread.py) ---------------

class Hive:
    def __init__(self, data):
        self.d = bytearray(data)
        if self.d[:4] != b"regf":
            raise ValueError("not a regf hive")
        self.root = struct.unpack_from("<I", self.d, 0x24)[0]

    def cell(self, off):
        return 0x1000 + off + 4          # skip the 4-byte cell size field

    def nk(self, off):
        o = self.cell(off)
        if self.d[o:o + 2] != b"nk":
            raise ValueError("not an nk at %#x" % off)
        flags, = struct.unpack_from("<H", self.d, o + 2)
        nsub, = struct.unpack_from("<I", self.d, o + 0x14)
        subl, = struct.unpack_from("<I", self.d, o + 0x1c)
        nl, = struct.unpack_from("<H", self.d, o + 0x48)
        raw = self.d[o + 0x4c:o + 0x4c + nl]
        name = raw.decode("latin1") if flags & 0x20 else raw.decode("utf-16le")
        return dict(off=off, flags=flags, nsub=nsub, subl=subl, name=name)

    def list_off(self, subl):
        """Yield (list_cell_offset, sig, count) for an lh/lf/li/ri list,
        flattening ri indirection. Only direct lh/lf carry hashes to fix."""
        o = self.cell(subl)
        sig = bytes(self.d[o:o + 2])
        n, = struct.unpack_from("<H", self.d, o + 2)
        if sig == b"ri":
            for i in range(n):
                child, = struct.unpack_from("<I", self.d, o + 4 + 4 * i)
                yield from self.list_off(child)
        else:
            yield o, sig, n

    def subkey_offsets(self, subl):
        for o, sig, n in self.list_off(subl):
            step = 8 if sig in (b"lf", b"lh") else 4
            for i in range(n):
                koff, = struct.unpack_from("<I", self.d, o + 4 + step * i)
                yield koff

    def subkeys(self, off):
        k = self.nk(off)
        if not k["nsub"]:
            return []
        return [self.nk(x) for x in self.subkey_offsets(k["subl"])]

    def find(self, path):
        off = self.root
        for part in [p for p in path.split("\\") if p]:
            for sk in self.subkeys(off):
                if sk["name"].lower() == part.lower():
                    off = sk["off"]
                    break
            else:
                raise KeyError(part)
        return off


# --- lh hashing / list repair -------------------------------------------------

def lh_hash(name):
    h = 0
    for c in name.upper():
        h = (h * 37 + ord(c)) & 0xFFFFFFFF
    return h


def fix_lists(hive):
    """After the byte-level rename, walk the tree and repair every subkey list
    whose children include a renamed suite: recompute lh hashes and re-sort the
    list case-insensitively (the invariant the kernel's binary search relies
    on). lf lists keep their 4-char hint (unchanged by CBC->GCM) but are still
    re-sorted. Returns the number of lists repaired."""
    d = hive.d
    fixed = 0
    seen = set()
    stack = [hive.root]
    while stack:
        off = stack.pop()
        if off in seen:
            continue
        seen.add(off)
        k = hive.nk(off)
        if not k["nsub"]:
            continue
        children = [hive.nk(x) for x in hive.subkey_offsets(k["subl"])]
        for c in children:
            stack.append(c["off"])
        if not any(c["name"] in NEW_NAMES for c in children):
            continue
        # This list indexes a renamed subkey: rebuild every lh/lf run in it.
        for lo, sig, n in hive.list_off(k["subl"]):
            if sig not in (b"lf", b"lh"):
                continue
            entries = []
            for i in range(n):
                koff, = struct.unpack_from("<I", d, lo + 4 + 8 * i)
                nm = hive.nk(koff)["name"]
                if sig == b"lh":
                    hint = lh_hash(nm)
                else:                                   # lf: first 4 name chars
                    b = nm.encode("latin1", "replace")[:4].ljust(4, b"\0")
                    hint, = struct.unpack("<I", b)
                entries.append((nm.upper(), koff, hint))
            entries.sort(key=lambda e: e[0])
            for i, (_, koff, hint) in enumerate(entries):
                struct.pack_into("<II", d, lo + 4 + 8 * i, koff, hint)
            fixed += 1
    return fixed


def fix_checksum(d):
    csum = 0
    for i in range(0, 0x1FC, 4):
        csum ^= struct.unpack_from("<I", d, i)[0]
    if csum == 0:
        csum = 1
    elif csum == 0xFFFFFFFF:
        csum = 0xFFFFFFFE
    struct.pack_into("<I", d, 0x1FC, csum)
    # keep the two sequence numbers equal (hive stays "clean") and bump them
    seq = struct.unpack_from("<I", d, 0x4)[0]
    struct.pack_into("<I", d, 0x4, (seq + 1) & 0xFFFFFFFF)
    struct.pack_into("<I", d, 0x8, (seq + 1) & 0xFFFFFFFF)


# --- reporting ----------------------------------------------------------------

def report(data):
    hive = Hive(data)
    base = r"ControlSet001\Control\Cryptography\Configuration\Local"
    for ctx in ("Default", "SSL"):
        try:
            off = hive.find(base + "\\" + ctx + r"\00010002")
        except KeyError:
            continue
        subs = [s["name"] for s in hive.subkeys(off)
                if "ECDHE_RSA" in s["name"] and "GCM" in s["name"]]
        print("[Local\\%s\\00010002] ECDHE_RSA GCM subkeys: %d  %s"
              % (ctx, len(subs), sorted(subs)))


# --- main ---------------------------------------------------------------------

def patch(data):
    d = bytearray(data)
    total = 0
    for cbc, gcm in RENAMES:
        for enc in ("latin1", "utf-16le"):
            a, b = cbc.encode(enc), gcm.encode(enc)
            n = d.count(a)
            if n:
                d[:] = d.replace(a, b)
                total += n
    hive = Hive(d)
    lists = fix_lists(hive)
    fix_checksum(hive.d)
    print("renamed %d name occurrence(s); repaired %d subkey list(s)"
          % (total, lists))
    return bytes(hive.d)


def main(argv):
    if len(argv) == 3 and argv[1] == "--check":
        report(open(argv[2], "rb").read())
        return 0
    if len(argv) != 3:
        sys.exit(__doc__.strip())
    src = open(argv[1], "rb").read()
    out = patch(src)
    if len(out) != len(src):
        sys.exit("internal error: hive size changed (%d -> %d)"
                 % (len(src), len(out)))
    open(argv[2], "wb").write(out)
    print("wrote %s (%d bytes, size-stable)" % (argv[2], len(out)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
