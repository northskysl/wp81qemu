#!/usr/bin/env python3
"""Tiny QMP helper. usage: vmctl.py QMP_SOCK tap X Y [W H]  |  vmctl.py QMP_SOCK shot FILE.ppm
tap: X,Y in guest pixels (default screen 480x800), sent as absolute pointer + left click."""
import json, socket, sys, time
sock, cmd = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(sock); f = s.makefile('rw')
def rpc(c, **a):
    f.write(json.dumps({'execute': c, 'arguments': a} if a else {'execute': c}) + '\n'); f.flush()
    while True:
        r = json.loads(f.readline())
        if 'return' in r or 'error' in r: return r
f.readline(); rpc('qmp_capabilities')
if cmd == 'tap':
    x, y = int(sys.argv[3]), int(sys.argv[4])
    w, h = (int(sys.argv[5]), int(sys.argv[6])) if len(sys.argv) > 6 else (480, 800)
    ax, ay = x * 32767 // (w - 1), y * 32767 // (h - 1)
    pos = [{'type': 'abs', 'data': {'axis': 'x', 'value': ax}}, {'type': 'abs', 'data': {'axis': 'y', 'value': ay}}]
    print(rpc('input-send-event', events=pos))
    time.sleep(0.1)
    print(rpc('input-send-event', events=pos + [{'type': 'btn', 'data': {'down': True, 'button': 'left'}}]))
    time.sleep(0.12)
    print(rpc('input-send-event', events=[{'type': 'btn', 'data': {'down': False, 'button': 'left'}}]))
elif cmd == 'shot':
    print(rpc('screendump', filename=sys.argv[3]))
