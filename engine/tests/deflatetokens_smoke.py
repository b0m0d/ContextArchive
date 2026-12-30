"""No network or external application data. Test registered explicit graph via actual ACP CLI."""
import gzip, io, json, os, pathlib, random, struct, subprocess, sys, tempfile, zipfile, zlib
exe=pathlib.Path(sys.argv[1]).resolve()
root=pathlib.Path(__file__).resolve().parents[2]
def call(what,*args):
 return subprocess.run([str(what),*map(str,args),'--threads','1','--json'],capture_output=True,timeout=90)
def inflate_archive(tool,archive,folder,name,want):
 p=call(tool,'d',archive,'-o',folder)
 assert p.returncode==0 and (folder/name).read_bytes()==want,(p.stdout,p.stderr)
def packed(tool,inp,payload,dir,tag,graph):
 f=dir/tag;f.mkdir();src=f/inp;src.write_bytes(payload);arch=f/'a.acp'
 args=('--mature-backend',) if graph is None else ('--graph',graph)
 p=call(tool,'c',src,'--chunker','fixed','-C','8M',*args,'-o',arch)
 assert p.returncode==0,(tag,p.stdout,p.stderr)
 info=json.loads(p.stdout);assert info['archive_version']==9;graphs=info['graphs'];inflate_archive(tool,arch,f/'d',inp,payload)
 return arch,graphs
def cases():
 randomizer=random.Random(24617)
 plain=b''.join((b'entry %i |\x00'%j)*3+randomizer.randbytes(4) for j in range(768))
 for l,s in ((0,zlib.Z_DEFAULT_STRATEGY),(6,zlib.Z_DEFAULT_STRATEGY),(9,zlib.Z_FIXED)):
  c=zlib.compressobj(l,wbits=15,strategy=s);yield 'zlib'+str(l),c.compress(plain)+c.flush()
 yield 'multigzip',gzip.compress(plain,mtime=0)+gzip.compress(plain[::-1],mtime=0)+b'exact trailing metadata'
 tmp=io.BytesIO()
 with zipfile.ZipFile(tmp,'w') as z:
  z.comment=b'\0keep this';z.writestr('s/a',plain,compress_type=8);z.writestr('stored',b'x\x00y',compress_type=0);z.writestr('s/b',plain[::-1],compress_type=8)
 yield 'zipmixed',tmp.getvalue()
 def chunk(t,b):return struct.pack('>I',len(b))+t+b+struct.pack('>I',zlib.crc32(t+b))
 w,h=48,32
 pix=b''.join(b'\0'+randomizer.randbytes(w) for _ in range(h));idat=zlib.compress(pix)
 yield 'pngchunks',b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,0,0,0,0))+chunk(b'IDAT',b'')+chunk(b'IDAT',idat[:17])+chunk(b'IDAT',idat[17:])+chunk(b'IEND',b'')+b'tail'
def main():
 cs=list(cases());graph='deflatetokens.v1 -> store.v1';passed=0
 with tempfile.TemporaryDirectory() as tmp:
  w=pathlib.Path(tmp)
  for tag,data in cs:
   archive,graphs=packed(exe,'asset.bin',data,w,tag,graph);assert graphs and all('deflatetokens.v1' in g['chain'] for g in graphs);passed+=1
  archive,graphs=packed(exe,'asset.bin',cs[-1][1],w,'default',None)
  # V9 automatic search may choose any legal registered reversible transform.
  assert archive.is_file() and graphs;passed+=1
  damaged=bytearray(cs[-1][1]);damaged[8:12]=b'\xff'*4
  for i,bad in enumerate((b'not compressed'*40,cs[1][1][:-3],bytes(damaged),gzip.compress(b'X'*(2<<20),mtime=0))):
   f=w/('bad'+str(i));f.mkdir();src=f/'asset.bin';src.write_bytes(bad);arch=f/'a.acp'
   q=call(exe,'c',src,'--graph',graph,'--chunker','fixed','-C','8M','-o',arch)
   assert q.returncode and not arch.exists(),(i,'accepted invalid/inapplicable forced graph',q.stdout[-300:],q.stderr[-300:]);passed+=1
   arch.write_bytes(b'preserve archive')
   q=call(exe,'c',src,'--graph',graph,'--chunker','fixed','-C','8M','-o',arch,'--force')
   assert q.returncode and arch.read_bytes()==b'preserve archive';passed+=1
 print('passed',passed,'native CLI protocol checks')
if __name__=='__main__':main()

