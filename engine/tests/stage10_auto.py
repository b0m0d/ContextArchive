from pathlib import Path
import subprocess as sp,tempfile,sys,json,hashlib
from free_search_contract import traces,is_free,check_free,graph_texts
from dynamic_graph_smoke import dags
exe=Path(sys.argv[1]).resolve()
def run(*args):
 return sp.check_output([exe,*args],timeout=100)
def manifest(root):
 return {f.relative_to(root).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in root.rglob('*') if f.is_file()}
with tempfile.TemporaryDirectory() as td:
 p=Path(td)
 src=p/'samples'
 src.mkdir()
 for i in range(141):
  (src/f'{i}.raw').write_bytes((f'{i},2020,1234,18.25\n'*32).encode() if i%3 else bytes(range(256))*2)
 (src/'empty').touch()
 for threads in ('1','2'):
  a=p/(threads+'.acp')
  tr=p/(threads+'.jsonl')
  r=json.loads(run('c',src,'--mature-backend','--archive-budget','auto','--threads',threads,'--route-trace',tr,'--json','-o',a))
  assert r['archive_budget_decision'] in ('auto-content-groups','auto-prefix','auto-path','auto-family')
  assert r['metadata_saved_bytes']>0
  assert sum(v[3] for v in r['component_costs'].values())==sum(x.stat().st_size for x in src.iterdir())
  if is_free(traces(tr)):
   chosen=check_free(traces(tr),r,"csv "+threads,graph_texts(json.loads(run("info",a,"--json"))),aggregate=False)
   assert any("->" in c or ":join:" in c for c in chosen)
   assert r["component_costs"]["solid_alias"][2]==46
   assert a.stat().st_size<=1348,("historical CSV quality",a.stat().st_size)
  else: assert 'csv_probe' in r['component_costs'] and r['component_costs']['solid_alias'][2]==46
  run('d',a,'-o',p/threads)
  assert manifest(src)==manifest(p/threads/src.name)
  assert run('cat',a,'--entry','samples/15.raw')==(src/'15.raw').read_bytes()
 bad=p/'invalid'
 bad.write_bytes(b'\xff'*8+b'{"data_offsets":'+b'\0'*10000)
 a=p/'invalid.acp'
 tr=p/"invalid.jsonl"
 r=json.loads(run('c',bad,'--mature-backend','--archive-budget','auto','--threads','1','--route-trace',tr,'--json','-o',a))
 if is_free(traces(tr)):
  assert all("tensorports1" not in c for c in check_free(traces(tr),r,"invalid tensor",graph_texts(json.loads(run("info",a,"--json"))),aggregate=False))
 else: assert r['component_costs']['tensorports1_probe'][1]==0
 run('d',a,'-o',p/'out')
 assert (p/'out'/bad.name).read_bytes()==bad.read_bytes()
# An insertion moves every following byte. Test both the 4 MiB signature
# boundary and the on-disk 16 MiB patch target limit.
import random
with tempfile.TemporaryDirectory() as td:
 p=Path(td)
 for mb in (5,17):
  src=p/str(mb)
  src.mkdir()
  data=random.Random(123).randbytes(mb<<20)
  (src/'a').write_bytes(data)
  (src/'b').write_bytes(data[:12345]+b'edit'+data[12345:])
  (src/'c').write_bytes(data)
  archive=p/(str(mb)+'.acp')
  info=json.loads(run('c',src,'--mature-backend','--archive-budget','auto','--threads','1','--json','-o',archive))
  # Related versions are partitioned at the decoder's patch target limit.
  # An insertion is a real delta, never an alias; both chunks of c alias a.
  count=(mb+15)//16
  assert info['version_members']==3,info
  assert info['history_exact']==count,info
  assert info['history_patch']==count,info
  assert info['history_peak_bytes']<=64<<20
  assert info['final_path_bytes']['exact_reference']==len(data),info
  assert info['final_path_bytes']['patch']==len(data)+4,info
  run('d',archive,'-o',p/'restored'/str(mb))
  assert manifest(src)==manifest(p/'restored'/str(mb)/src.name)
  assert run('cat',archive,'--entry',src.name+'/b')==(src/'b').read_bytes()

