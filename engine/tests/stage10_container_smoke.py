"""Offline, deterministic forced-DAG positive/refusal checks, no private/machine datasets."""
import hashlib,io,struct,subprocess,sys,tempfile,zipfile
from pathlib import Path
def riff(tag,body):
    return tag+struct.pack('<I',len(body))+body+(b'\x7d' if len(body)%2 else b'')
def webp(*chunks):
    v=b'WEBP'+b''.join(chunks);return b'RIFF'+struct.pack('<I',len(v))+v
def make_zip(comment=b''):
    # A write-only pipe forces data descriptors; local lengths may be zero.
    class Pipe(io.BytesIO):
        def seekable(self):return False
        def seek(self,*_):raise io.UnsupportedOperation
    stream=Pipe()
    with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED) as f:
        for name,body in [('a/one.txt',b'hello from columns '*28),('b/order.xml',b'<x/>'*101),('empty',b'')]:
            info=zipfile.ZipInfo(name,(2020,1,1,0,0,0));info.comment=b'entry comment';f.writestr(info,body)
        f.comment=comment
    return stream.getvalue()
def main():
    exe=Path(sys.argv[1]).resolve();cases=[]
    vp8=riff(b'VP8 ',b'original entropy bytes')
    ext=webp(riff(b'VP8X',bytes(10)),riff(b'ANIM',bytes(6)),
             riff(b'ANMF',bytes(16)+riff(b'ALPH',b'alpha')+vp8),riff(b'JUNK',b'X'))
    cases.extend([('webpriff1',ext,True),('webpriff1',ext[:-1],False),('webpriff1',webp(riff(b'EXIF',b'abc')),False),
                  ('webpriff1',webp(riff(b'ANMF',bytes(15))),False),('webpriff1',webp(riff(b'VP8L',b'')),False)])
    ordinary=make_zip();commented=make_zip(b'false signature '+b'PK\x05\x06'+bytes(18))
    for op in ['office','zipdir1']:
        cases.extend([(op,ordinary,True),(op,commented,True),(op,commented[:-2],False),(op,b'PK\x03\x04'+bytes(58),False)])
    with tempfile.TemporaryDirectory(prefix='stage10-container-') as tmp:
        for i,(op,data,okay) in enumerate(cases):
            wd=Path(tmp)/str(i);wd.mkdir();inp=wd/'member';ar=wd/'archive.acp';out=wd/'restore';inp.write_bytes(data)
            graph=f'in:{op}:m+h|m:zstd.v1(level=3):p|p+h:join:out'
            c=subprocess.run([str(exe),'c',str(inp),'--threads','1','--graph',graph,'-o',str(ar)],capture_output=True,timeout=12)
            if okay:
                assert c.returncode==0,(op,c.stderr)
                subprocess.run([str(exe),'d',str(ar),'-o',str(out)],capture_output=True,timeout=12,check=True)
                assert (out/'member').read_bytes()==data
            else:assert c.returncode and not ar.exists(),(op,i)
    print('stage10 container roundtrip/refusal',len(cases),'passed')
if __name__=='__main__':main()
