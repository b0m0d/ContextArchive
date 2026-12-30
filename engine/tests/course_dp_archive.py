from pathlib import Path
import json,tempfile,subprocess,random,hashlib,sys
exe=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="ac-course-partition-e2e-") as tmp:
 p=Path(tmp);src=p/'src';src.mkdir()
 unit=65536;rng=random.Random(2212)
 (src/'large.bin').write_bytes(bytes(2*unit)+rng.randbytes(2*unit)+b'z')
 for k in range(4):(src/f't{k}.txt').write_bytes(bytes([65 if k<2 else 0])*65000)
 arc=p/'packed.acp';trace=p/'dp.jsonl';dest=p/'out'
 def cli(*args):
  o=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=80)
  if o.returncode:print(ascii(o.stderr[-800:]),ascii(o.stdout[-300:]));raise SystemExit(o.returncode)
 cli('research-compress',src,'--course-search','adaptive','--course-depth','0','--course-partition','--course-span','4','--course-penalty','0.01','--course-trace',trace,'-o',arc)
 cli('test',arc);cli('d',arc,'-o',dest)
 snapshot=lambda node:{x.relative_to(node).as_posix():hashlib.sha256(x.read_bytes()).hexdigest() for x in node.rglob('*') if x.is_file()}
 assert snapshot(src)==snapshot(dest/src.name)
 ev=[e for e in map(json.loads,trace.read_text('utf-8').splitlines()) if e['stage']=='dp']
 assert {e['scope'] for e in ev}=={'solid','region'}
 for scope in ('solid','region'):
  prev={e['j']:e['prev'] for e in ev if e['scope']==scope and e['selected']}
  j=max(prev); ends=[]
  while j:ends.insert(0,j);j=prev[j]
  print(scope,ends)
  assert ends==({'solid':[2,4],'region':[2,5]}[scope]), (scope,ends)
 print('mixed fixture bytes=',sum(x.stat().st_size for x in src.iterdir()),'archive.bytes=',arc.stat().st_size,'dp_events=',len(ev),'all file contents identical')
