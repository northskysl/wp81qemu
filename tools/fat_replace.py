#!/usr/bin/env python3
"""Replace a file's contents in a FAT16 image (grows/shrinks cluster chain, both FATs).
usage: fat_replace.py IMG /Path/To/FILE SRCFILE   (8.3 names, case-insensitive)"""
import struct,sys
def main():
    img,path,src=sys.argv[1],sys.argv[2],sys.argv[3]
    d=bytearray(open(img,'rb').read())
    bps=struct.unpack_from('<H',d,11)[0]; spc=d[13]; resv=struct.unpack_from('<H',d,14)[0]; nfat=d[16]
    rootent=struct.unpack_from('<H',d,17)[0]
    spf=struct.unpack_from('<H',d,22)[0] or struct.unpack_from('<I',d,36)[0]
    tot=struct.unpack_from('<H',d,19)[0] or struct.unpack_from('<I',d,32)[0]
    fat0=resv*bps; rootdir=fat0+nfat*spf*bps
    data=rootdir+((rootent*32+bps-1)//bps)*bps; csz=spc*bps
    nclus=(tot-(data//bps))//spc+2
    END=0xFFFF
    def get(c): return struct.unpack_from('<H',d,fat0+c*2)[0]
    def setf(c,v):
        for n in range(nfat): struct.pack_into('<H',d,fat0+n*spf*bps+c*2,v&0xFFFF)
    def cloff(c): return data+(c-2)*csz
    def chain(c):
        r=[]
        while 2<=c<0xFFF5: r.append(c); c=get(c)
        return r
    def sname(e):
        nm=e[0:8].rstrip(b' ').decode('latin1'); ext=e[8:11].rstrip(b' ').decode('latin1')
        return (nm+('.'+ext if ext else '')).upper()
    def entries(start,is_root):
        if is_root:
            for i in range(rootent): yield rootdir+i*32
        else:
            for c in chain(start):
                b=cloff(c)
                for i in range(csz//32): yield b+i*32
    def find(start,is_root,name):
        name=name.upper()
        for off in entries(start,is_root):
            e=d[off:off+32]
            if e[0]==0: break
            if e[0]==0xE5 or (e[11]&0x0F)==0x0F: continue
            if sname(e)==name: return off,(struct.unpack_from('<H',e,26)[0]),struct.unpack_from('<I',e,28)[0]
        return None
    parts=[p for p in path.split('/') if p]
    cur,is_root=0,True; ent=None
    for i,p in enumerate(parts):
        ent=find(cur,is_root,p)
        if not ent: sys.exit('not found: '+p)
        off,clus,size=ent
        if i<len(parts)-1: cur,is_root=clus,False
    off,start,oldsize=ent
    newdata=open(src,'rb').read()
    need=max(1,(len(newdata)+csz-1)//csz)
    old=chain(start)
    if need>len(old):
        free=[c for c in range(2,nclus) if get(c)==0 and c not in old]
        if len(free)<need-len(old): sys.exit('not enough free clusters (%d need %d)'%(len(free),need-len(old)))
        newch=old+free[:need-len(old)]
    else:
        for c in old[need:]: setf(c,0)
        newch=old[:need]
    for i,c in enumerate(newch): setf(c,newch[i+1] if i+1<len(newch) else END)
    pad=newdata.ljust(need*csz,b'\0')
    for i,c in enumerate(newch): d[cloff(c):cloff(c)+csz]=pad[i*csz:(i+1)*csz]
    struct.pack_into('<I',d,off+28,len(newdata))
    struct.pack_into('<H',d,off+26,newch[0]&0xFFFF)
    open(img,'wb').write(d)
    print('%s: %d->%d bytes, %d->%d clusters (start %d)'%(path,oldsize,len(newdata),len(old),len(newch),newch[0]))
main()
