#!/usr/bin/env python3
r"""
LZXPRESS-Huffman compressor ([MS-XCA]) matching tools/xca_huff_decompress.py.

Repacks a patched bootmgr.exe back into the BOOTMGR payload. It is match-capable
(not literals-only) so the result stays within the boot stub's load buffer. That
buffer is not limited to the original compressed size -- the patched \BOOTMGR is
~10 KiB larger than stock and boots fine -- but a literals-only stream roughly
doubles the payload and overflows it (see docs/ENGINEERING-LOG.md section 3).
Matches are capped at length 17 (ml_final <= 14) so every match symbol stays
within the bitstream (no extra length bytes). Pair with tools/bmxh_repack.py,
which calls this and re-splices the blob into the \BOOTMGR container.

usage: xca_huff_compress.py IN OUT
"""
import struct,sys
BLK=65536; MINM=3; MAXM=17; MAXOFF=65535
def ll_huffman(freqs, L=15):
    syms=sorted([s for s in freqs if freqs[s]>0], key=lambda s:(freqs[s],s))
    n=len(syms)
    if n==0: return {}
    if n==1: return {syms[0]:1}
    orig=[(freqs[syms[i]],(i,)) for i in range(n)]
    orig.sort()
    prev=orig[:]
    for _ in range(L-1):
        pk=[]
        for i in range(0,len(prev)-1,2):
            pk.append((prev[i][0]+prev[i+1][0], prev[i][1]+prev[i+1][1]))
        prev=sorted(orig+pk)
    lengths=[0]*n
    for w,idxs in prev[:2*n-2]:
        for i in idxs: lengths[i]+=1
    return {syms[i]:lengths[i] for i in range(n)}
def canon(lengths):  # lengths: dict sym->len ; returns dict sym->(code,len)
    by=sorted([(l,s) for s,l in lengths.items() if l])
    codes={}; cur=0; code=0
    for l,s in by:
        code<<=(l-cur); cur=l; codes[s]=(code,l); code+=1
    return codes
def lz_parse(block):
    n=len(block); toks=[]; i=0
    head={}; prevc=[0]*n  # hash chain
    def h3(p): return (block[p] | (block[p+1]<<8) | (block[p+2]<<16)) & 0xffffff if p+2<n else -1
    while i<n:
        best=0; bestoff=0
        if i+MINM<=n:
            key=h3(i); j=head.get(key,-1); tries=64
            while j>=0 and i-j<=MAXOFF and tries>0:
                if block[j:j+MINM]==block[i:i+MINM]:
                    l=MINM
                    maxl=min(MAXM,n-i)
                    while l<maxl and block[j+l]==block[i+l]: l+=1
                    if l>best: best=l; bestoff=i-j
                    if l>=MAXM: break
                j=prevc[j]; tries-=1
        if best>=MINM:
            toks.append(('m',best,bestoff))
            for k in range(i,i+best):
                if k+2<n:
                    key=h3(k); prevc[k]=head.get(key,-1); head[key]=k
            i+=best
        else:
            toks.append(('l',block[i]))
            if i+2<n:
                key=h3(i); prevc[i]=head.get(key,-1); head[i if False else i]=i  # set head[key]
                head[key]=i
            i+=1
    return toks
def compress(data):
    out=bytearray()
    for bo in range(0,len(data),BLK):
        block=data[bo:bo+BLK]
        toks=lz_parse(block)
        # symbol stream
        freq={}
        enc=[]  # (sym, extrabits_value, extrabits_count)
        for t in toks:
            if t[0]=='l':
                sym=t[1]; freq[sym]=freq.get(sym,0)+1; enc.append((sym,0,0))
            else:
                _,L,off=t
                mlf=L-3  # 0..14
                mob=off.bit_length()-1
                extra=off-(1<<mob)
                sym=256+(mob<<4)+mlf
                freq[sym]=freq.get(sym,0)+1
                enc.append((sym,extra,mob))
        lengths=ll_huffman(freq,15)
        codes=canon(lengths)
        # 256-byte table
        tbl=bytearray(256)
        for s,l in lengths.items():
            tbl[s>>1] |= (l<<4) if (s&1) else l
        out+=tbl
        # bitstream MSB-first
        acc=0; nb=0; words=bytearray()
        def emit(val,cnt):
            nonlocal acc,nb,words
            acc=(acc<<cnt)|val; nb+=cnt
            while nb>=16:
                words.extend(struct.pack('<H',(acc>>(nb-16))&0xffff)); nb-=16
        for sym,ex,exc in enc:
            c,l=codes[sym]; emit(c,l)
            if exc: emit(ex,exc)
        if nb>0: words.extend(struct.pack('<H',(acc<<(16-nb))&0xffff))
        words.extend(struct.pack('<H',0))   # +1 lookahead word
        out+=words
    return bytes(out)
data=open(sys.argv[1],'rb').read()
c=compress(data)
open(sys.argv[2],'wb').write(c)
print('compressed %d -> %d bytes (%.3f)'%(len(data),len(c),len(c)/len(data)))
