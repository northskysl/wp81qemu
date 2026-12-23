#!/usr/bin/env python3
r"""
install_root.py - add one or more trusted root certificates to the machine ROOT
store of an offline WP8.1 SOFTWARE hive, so the phone's chain engine (and IE)
can validate a server whose root predates this 2014 image's compiled-in store.

Each cert is stored the way the registry cert store does:

    HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\<SHA1-THUMB>
        Blob = <property blob>   (REG_BINARY)

where the simplest valid blob is a single CERT_CERT_PROP_ID (0x20) property:

    <propid:u32=0x20> <encoding:u32=0x01> <len:u32> <DER certificate>

Servers send their intermediates in the handshake, so only the ROOT need be
added for a chain to validate (e.g. DigiCert Global Root G2 for the
iecvlist.microsoft.com RSA chain, G3 for the Azure-ECC discoveryservice chain).

With --revocation-off (default on) it also clears CertificateRevocation under
Internet Settings (machine + policy), handy for offline/local testing.

Note: adding a value can make hivex append a 4 KiB hbin and push the hive past
the file's NTFS initialized size.  If so, raise it with tools/ntfs_set_initsize.py
before deploying with tools/ntfs_inplace.py (see docs/ENGINEERING-LOG.md section 8).
Pass --max-bytes N to fail early if the edited hive would exceed the on-disk
allocation N (so you never produce an undeployable hive).

usage: install_root.py IN_SOFTWARE OUT_SOFTWARE CERT[.der|.pem] ... \
                       [--keep-revocation] [--max-bytes N]
"""
import hashlib, struct, subprocess, sys, os

try:
    import hivex
except ImportError:
    sys.exit('python3 hivex module required (pip install hivex / apt install python3-hivex)')


def to_der(path):
    raw = open(path, 'rb').read()
    if raw[:1] == b'\x30':            # already DER
        return raw
    out = subprocess.run(['openssl', 'x509', '-in', path, '-outform', 'DER'],
                         capture_output=True)
    if out.returncode != 0:
        sys.exit(f'{path}: not DER and openssl could not convert it')
    return out.stdout


def blob_for(der):
    return struct.pack('<III', 0x20, 0x01, len(der)) + der


def child(h, node, name):
    for c in h.node_children(node):
        if h.node_name(c).lower() == name.lower():
            return c
    return None


def path(h, parts, make=False):
    n = h.root()
    for p in parts:
        c = child(h, n, p) or (h.node_add_child(n, p) if make else None)
        if not c:
            sys.exit(f'missing key: {p}')
        n = c
    return n


def main():
    args = sys.argv[1:]
    keep_rev = '--keep-revocation' in args
    maxb = None
    if '--max-bytes' in args:
        i = args.index('--max-bytes')
        maxb = int(args[i + 1], 0)
        del args[i:i + 2]
    args = [a for a in args if a != '--keep-revocation']
    if len(args) < 3:
        sys.exit(__doc__.strip().splitlines()[-1])
    src, dst, certs = args[0], args[1], args[2:]

    if src != dst:
        open(dst, 'wb').write(open(src, 'rb').read())
    h = hivex.Hivex(dst, write=True)
    store = path(h, ['Microsoft', 'SystemCertificates', 'ROOT', 'Certificates'])
    for cert in certs:
        der = to_der(cert)
        thumb = hashlib.sha1(der).hexdigest().upper()
        node = child(h, store, thumb) or h.node_add_child(store, thumb)
        h.node_set_value(node, {'key': 'Blob', 't': 3, 'value': blob_for(der)})
        subj = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-noout', '-subject'],
                              input=der, capture_output=True).stdout.decode().strip()
        print(f'  + {thumb}  {subj or cert}')
    if not keep_rev:
        for p in (['Microsoft', 'Windows', 'CurrentVersion', 'Internet Settings'],
                  ['Policies', 'Microsoft', 'Windows', 'CurrentVersion', 'Internet Settings']):
            n = path(h, p, make=True)
            h.node_set_value(n, {'key': 'CertificateRevocation', 't': 4, 'value': struct.pack('<I', 0)})
        print('  revocation checking: off (machine + policy)')
    h.commit(None)
    sz = os.path.getsize(dst)
    print(f'wrote {dst} ({sz} bytes)')
    if maxb is not None and sz > maxb:
        sys.exit(f'edited hive {sz} > --max-bytes {maxb}: would not fit the on-disk '
                 f'allocation; free space in the hive or widen the file first')


if __name__ == '__main__':
    main()
