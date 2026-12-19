#!/usr/bin/env python3
"""Write the 4 KiB blocks that differ between two partition images into a
qcow2 disk at the partition's offset, using qemu-io (VM must be off).
usage: push_partition.py ORIG_IMG EDITED_IMG DISK.qcow2 PART_START_SECTOR
"""
import os, subprocess, sys, tempfile

def require_overlay(disk):
    """Refuse to write anything that is not a qcow2 overlay with a backing file."""
    import json
    if disk.lower().endswith('.vhd'):
        sys.exit(f'refusing to write to a master VHD: {disk}')
    info = json.loads(subprocess.run(['qemu-img', 'info', '-U', '--output=json', disk],
                                     capture_output=True, text=True, check=True).stdout)
    if info.get('format') != 'qcow2' or not info.get('backing-filename'):
        sys.exit(f'refusing: {disk} is not a qcow2 overlay with a backing file')

def main():
    orig, edited, disk, start = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    require_overlay(disk)
    part = start * 512
    a, b = open(orig, 'rb'), open(edited, 'rb')
    ranges, off, BS = [], 0, 1 << 20
    while True:
        x, y = a.read(BS), b.read(BS)
        if not y:
            break
        if x != y:
            for i in range(0, len(y), 4096):
                if x[i:i + 4096] != y[i:i + 4096]:
                    s = off + i
                    if ranges and ranges[-1][1] == s:
                        ranges[-1][1] = s + 4096
                    else:
                        ranges.append([s, s + 4096])
        off += len(y)
    print(f'{len(ranges)} changed ranges, {sum(e - s for s, e in ranges) // 1024} KiB')
    with tempfile.TemporaryDirectory() as td:
        for n, (s, e) in enumerate(ranges):
            b.seek(s)
            fn = os.path.join(td, f'c{n}.bin')
            with open(fn, 'wb') as f:
                f.write(b.read(e - s))
            r = subprocess.run(['qemu-io', '-f', 'qcow2', '-c',
                                f'write -s {fn} {part + s} {e - s}', disk],
                               capture_output=True, text=True)
            if r.returncode or 'error' in (r.stdout + r.stderr).lower():
                sys.exit(f'qemu-io failed at {s:#x}: {r.stdout}{r.stderr}')
    print('all ranges written')

if __name__ == '__main__':
    main()
