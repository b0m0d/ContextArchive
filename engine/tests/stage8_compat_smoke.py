"""Real interop: legacy instruction graphs round-trip both directions; old readers
must reject newly registered graphs, never silently return wrong bytes.
"""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
def call(exe,*args,success=True):
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=80)
    assert (p.returncode==0)==success,(exe,args,p.returncode,p.stderr[-400:])
    return p.stdout
def main():
    new=Path(sys.argv[1]).resolve()
    repo=Path(__file__).resolve().parents[2]
    olds=[repo/'build/check-v81-d/acompress.exe',repo/'build/backend-joint-stream-stage7-20261226/acompress-joint-stage7.exe']
    if not all(p.is_file() for p in olds):
        print("SKIP: supply both actual v81 and Stage7 binaries, not a substitute reader.");return 77
    with tempfile.TemporaryDirectory() as tmp:
        w=Path(tmp);s=w/'values.json';s.write_bytes(b'[\n  '+b', \r\n '.join(b'{"metric":'+str(i).encode()+b',"zone":"WEST"}' for i in range(600))+b'\n]\n')
        p=w/'shared.acp';g='delta.v1(width=1)->zstd.v1(level=3)'
        call(new,'c',s,'--graph',g,'-o',p)
        for i,old in enumerate(olds):
            q=w/f'legacy-{i}.acp';call(old,'c',s,'--graph',g,'-o',q)
            assert call(new,'cat',q,'--entry',s.name)==s.read_bytes()
            assert call(old,'cat',p,'--entry',s.name)==s.read_bytes()
            call(new,'test',q);call(old,'test',p)
        q=w/'new-graph.acp';g='in:jsonarrayports1:s0+s1+s2+s3+s4|'+'|'.join(f's{i}:store.v1:p{i}' for i in range(5))+'|p0+p1+p2+p3+p4:join:out'
        call(new,'c',s,'--graph',g,'-o',q);assert call(new,'cat',q,'--entry',s.name)==s.read_bytes()
        for old in olds:call(old,'test',q,success=False)
        print(json.dumps({'new_sha256':hashlib.sha256(new.read_bytes()).hexdigest(),'old_sha256':[hashlib.sha256(x.read_bytes()).hexdigest() for x in olds],'legacy_directions':4,'new_graph_old_rejections':2}))
    return 0
if __name__=='__main__':sys.exit(main())

