#!/usr/bin/env python3
"""
xca_huff_decompress.py - faithful [MS-XCA] LZXPRESS-Huffman decompressor.

The WP8.1 x86 `bootmgr` carries its real `bootmgr.exe` as an LZXPRESS-Huffman
([MS-XCA]) blob (see docs/ENGINEERING-LOG.md §3). This decodes it so the boot
chain's ImgpValidateImageHash / ImgpFilterValidationFailure can be patched; pair
with xca_huff_compress.py to repack. Multi-block (65536 bytes/block, each with
its own 256-byte 4-bit code-length table); 2^15 canonical decode table; 16-bit
LE bitstream refilled MSB-first.

usage: xca_huff_decompress.py IN START_HEX OUT [TOTAL]
  IN         file containing the compressed blob (e.g. the BOOTMGR payload)
  START_HEX  hex offset of the blob within IN (e.g. 0x88b0 for bootmgr)
  OUT        decompressed output
  TOTAL      stop after this many output bytes (default 700000; read the real
             decompressed length from the BMXH descriptor, declen @ file 0x68a8)
"""
import sys,struct
def decode_block(data, pos, out):
    # 256-byte table -> 512 lengths
    tbl=data[pos:pos+256]; pos+=256
    lengths=[0]*512
    for i in range(256):
        lengths[2*i]=tbl[i]&0xF; lengths[2*i+1]=tbl[i]>>4
    # build 2^15 decode table (symbol, length) via canonical codes
    dec=[(0,0)]*(1<<15)
    code=0
    # assign canonical codes in order of increasing length then symbol
    by=[(l,s) for s,l in enumerate(lengths) if l]
    by.sort()
    cur_len=0; code=0
    for l,s in by:
        code<<=(l-cur_len); cur_len=l
        # fill all 2^15 entries whose top-l bits == code
        start=code<<(15-l); cnt=1<<(15-l)
        for e in range(start,start+cnt): dec[e]=(s,l)
        code+=1
    nb = struct.unpack_from('<H',data,pos)[0]<<16; pos+=2
    nb |= struct.unpack_from('<H',data,pos)[0]; pos+=2
    extra=16
    start_out=len(out)
    while len(out)-start_out<65536:
        idx=(nb>>17)&0x7fff
        sym,l=dec[idx]
        if l==0: break
        nb=(nb<<l)&0xFFFFFFFF; extra-=l
        if extra<0:
            nb|=(struct.unpack_from('<H',data,pos)[0] if pos+2<=len(data) else 0)<<(-extra); pos+=2; extra+=16
        if sym<256:
            out.append(sym)
        else:
            ml=sym&15; mo_bit=(sym>>4)&15
            if ml==15:
                ml=data[pos]; pos+=1
                if ml==255:
                    ml=struct.unpack_from('<H',data,pos)[0]; pos+=2
                    ml-=15
                ml+=15
            ml+=3
            mo=((nb>>(32-mo_bit))&((1<<mo_bit)-1)) if mo_bit else 0
            mo+=(1<<mo_bit)
            nb=(nb<<mo_bit)&0xFFFFFFFF; extra-=mo_bit
            if extra<0:
                nb|=(struct.unpack_from('<H',data,pos)[0] if pos+2<=len(data) else 0)<<(-extra); pos+=2; extra+=16
            src=len(out)-mo
            for k in range(ml): out.append(out[src+k])
    return pos
def decompress(data, total):
    out=bytearray(); pos=0
    while len(out)<total and pos+256<=len(data):
        pos=decode_block(data,pos,out)
    return bytes(out)
data=open(sys.argv[1],'rb').read()[int(sys.argv[2],16):]
total=int(sys.argv[4]) if len(sys.argv)>4 else 700000
out=decompress(data,total)
open(sys.argv[3],'wb').write(out)
print('decompressed %d bytes; MZ=%s'%(len(out),out[:2]==b'MZ'))
