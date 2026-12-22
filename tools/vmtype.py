#!/usr/bin/env python3
"""Send keystrokes to the guest via QMP input-send-event (qcode keys).
usage: vmtype.py QMP_SOCK "text to type"   (appends Return)
Only handles lowercase letters, digits, dot, slash, colon, return, space.
"""
import json, socket, sys, time
sock, text = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(sock); f = s.makefile('rw')
def rpc(c, **a):
    f.write(json.dumps({'execute': c, 'arguments': a} if a else {'execute': c}) + '\n'); f.flush()
    while True:
        r = json.loads(f.readline())
        if 'return' in r or 'error' in r: return r
f.readline(); rpc('qmp_capabilities')
QC = {'.':'dot','/':'slash',':':'shift+semicolon','-':'minus',' ':'spc','\n':'ret'}
def key(qc):
    if qc.startswith('shift+'):
        base=qc.split('+')[1]
        rpc('input-send-event', events=[{'type':'key','data':{'down':True,'key':{'type':'qcode','data':'shift'}}}])
        rpc('input-send-event', events=[{'type':'key','data':{'down':True,'key':{'type':'qcode','data':base}}}])
        rpc('input-send-event', events=[{'type':'key','data':{'down':False,'key':{'type':'qcode','data':base}}}])
        rpc('input-send-event', events=[{'type':'key','data':{'down':False,'key':{'type':'qcode','data':'shift'}}}])
    else:
        rpc('input-send-event', events=[{'type':'key','data':{'down':True,'key':{'type':'qcode','data':qc}}}])
        rpc('input-send-event', events=[{'type':'key','data':{'down':False,'key':{'type':'qcode','data':qc}}}])
for ch in text:
    qc = QC.get(ch, ch)
    key(qc); time.sleep(0.08)
key('ret')
print('typed', repr(text))
