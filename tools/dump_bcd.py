#!/usr/bin/env python3
"""Dump BCD hive structure: keys, value names/types/data. usage: dump_bcd.py HIVE [GUID_SUBSTR]"""
import hivex, sys

h = hivex.Hivex(sys.argv[1])
only = sys.argv[2].upper() if len(sys.argv) > 2 else None

def walk(node, depth=0):
    name = h.node_name(node) or '<root>'
    show = (name.upper().find(only) >= 0) if only else True
    if show:
        print('  ' * depth + repr(name))
        for val in h.node_values(node):
            key = h.value_key(val)
            r = h.value_value(val)
            vt, vd = (r[1], r[2]) if len(r) == 3 else (r[0], r[1])
            ln = len(vd) if isinstance(vd, (bytes, str)) else -1
            if isinstance(vd, bytes):
                prev = vd[:80].hex()
                try:
                    s = vd.decode('utf-16le').rstrip('\x00')
                    if all(32 <= ord(c) < 127 or c == '\t' for c in s):
                        prev += f'  utf16={s!r}'
                except Exception:
                    pass
            elif isinstance(vd, str):
                prev = repr(vd)[:80] + ' (str)'
            else:
                prev = repr(vd)[:80]
            print('  ' * (depth + 1) + f'{key} type=0x{vt:x} len={ln} {prev}')
    for c in h.node_children(node):
        walk(c, depth + 1)

walk(h.root())
h.close()
