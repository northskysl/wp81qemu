#!/usr/bin/env python3
"""Overwrite an NTFS file's data in place inside a partition image, using the
runlist printed by `ntfsinfo -F PATH -v IMG` (no size change).
usage: ntfs_inplace.py IMG NTFS_PATH SRC|--zero [--max-bytes N]
The data written is truncated/zero-padded to min(initialized size, max-bytes).
"""
import re, subprocess, sys

CLUSTER = 4096

def runlist(img, path):
    out = subprocess.run(['ntfsinfo', '-F', path, '-v', img],
                         capture_output=True, text=True, check=True).stdout
    sect = out[out.index('Dumping attribute $DATA'):]
    init = int(re.search(r'Initialized size:\s+(\d+)', sect).group(1))
    runs = [(int(v, 16), int(l, 16), int(n, 16)) for v, l, n in
            re.findall(r'^\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s*$',
                       sect, re.M)]
    return init, runs

def main():
    img, path, src = sys.argv[1:4]
    limit = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[4] == '--max-bytes' else None
    init, runs = runlist(img, path)
    total = init if limit is None else min(init, limit)
    data = b'' if src == '--zero' else open(src, 'rb').read()
    if len(data) > init:
        sys.exit(f'source {len(data)} bytes > initialized size {init}; refusing')
    data = data.ljust(total, b'\0')[:total]
    with open(img, 'r+b') as f:
        for vcn, lcn, n in runs:
            start = vcn * CLUSTER
            if start >= total:
                break
            chunk = data[start:min(total, (vcn + n) * CLUSTER)]
            f.seek(lcn * CLUSTER)
            f.write(chunk)
    print(f'{path}: wrote {total} bytes over {len(runs)} runs (initialized {init})')

if __name__ == '__main__':
    main()
