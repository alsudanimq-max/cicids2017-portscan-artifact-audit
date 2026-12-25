"""Emulate CIC-IDS2017-era extraction: Ethernet frames shorter than 60 bytes are padded
to 60 bytes (as on a switch mirror port) and the pad bytes are presented to the extractor
as transport payload (by enlarging the IPv4 total length / UDP length).
Mode 'wire': pad only (pad stays as Ethernet trailer).  Mode 'payload': pad counted as payload."""
import struct,sys
def run(src,dst,mode,minlen=60):
    b=open(src,'rb').read(); e='<' if b[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    assert struct.unpack(e+'I',b[20:24])[0]==1
    out=[b[:24]]; i=24; n=k=0
    while i<len(b):
        t1,t2,incl,orig=struct.unpack(e+'IIII',b[i:i+16]); d=bytearray(b[i+16:i+16+incl]); i+=16+incl; n+=1
        if incl<minlen and incl==orig and len(d)>=34 and d[12:14]==b'\x08\x00':
            padn=minlen-incl; d+=b'\x00'*padn; k+=1
            if mode=='payload':
                ihl=(d[14]&15)*4; tl=struct.unpack('>H',d[16:18])[0]
                d[16:18]=struct.pack('>H',tl+padn)
                if d[23]==17: ul=struct.unpack('>H',d[14+ihl+4:14+ihl+6])[0]; d[14+ihl+4:14+ihl+6]=struct.pack('>H',ul+padn)
            incl=orig=len(d)
        out.append(struct.pack(e+'IIII',t1,t2,incl,orig)+bytes(d))
    open(dst,'wb').write(b''.join(out)); return n,k
if __name__=='__main__': print(sys.argv[1].split('/')[-1],run(sys.argv[1],sys.argv[2],sys.argv[3]))
