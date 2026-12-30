"""V9 optional model contract and actual bounded rank participation.

The model may reorder optional purchases, never replace hard constraints or
prove an unmeasured route optimal. Product controls removed from the frozen
architecture are explicit errors, not silently accepted legacy route flags.
"""
import json,random,struct,subprocess,tempfile,sys
from pathlib import Path

def call(exe,*args,ok=True):
    p=subprocess.run([exe,*map(str,args)],capture_output=True,timeout=120)
    if (p.returncode==0)!=ok:raise AssertionError((args,p.returncode,p.stdout[-200:],p.stderr[-200:]))
    return p.stdout

def main(exe):
    with tempfile.TemporaryDirectory() as tmp:
        w=Path(tmp);src=w/"sample.bin";r=random.Random(620092)
        src.write_bytes(b"".join(struct.pack("<II",(13+j*37)&0xffffffff,r.getrandbits(32)) for j in range(10000)))
        def model(path,vals,cols=87):path.write_text("AC-DYNAMIC-RANK-1 9 "+str(cols)+"\n"+" ".join(vals)+"\n",encoding="ascii")
        good=w/"good.txt";model(good,["0"]*(9*87))
        hinted=w/"hinted.txt";weights=["0"]*(9*87);weights[2]="4.0";weights[6]="-1.0";model(hinted,weights)
        bad=[w/"short.txt",w/"over.txt",w/"nan.txt",w/"legacy.txt",w/"infinite.txt",w/"range.txt", w/"missing.txt",w/"garbage.txt",w/"oversized.txt",w/"directory"]
        model(bad[0],["0"]*(9*87-1));model(bad[1],["0"]*(9*87+1));model(bad[2],["nan"]+["0"]*(9*87-1));model(bad[3],["0"]*(9*85),85)
        model(bad[4],["inf"]+["0"]*(9*87-1));model(bad[5],["10001"]+["0"]*(9*87-1))
        bad[7].write_text("bad header",encoding="ascii");bad[8].write_bytes(b" "*(65536+1));bad[9].mkdir()
        for j,b in enumerate(bad):
            arc=w/f"bad{j}.acp"
            call(exe,"c",src,"--mature-backend","--dynamic-model",b,"-o",arc,ok=False)
            assert not arc.exists()
            arc.write_bytes(b"preserve target")
            call(exe,"c",src,"--mature-backend","--dynamic-model",b,"-o",arc,"--force",ok=False)
            assert arc.read_bytes()==b"preserve target"
        empty=w/"empty";empty.write_bytes(b"")
        call(exe,"c",empty,"--mature-backend","--dynamic-model",bad[6],"-o",w/"empty-bad.acp",ok=False)
        assert not (w/"empty-bad.acp").exists()
        call(exe,"c",src,"--mature-backend","--no-dynamic-graph","--dynamic-model",good,"-o",w/"conflict.acp",ok=False)
        call(exe,"c",src,"--dynamic-model",good,"-o",w/"nomature.acp",ok=False)
        for flag in ("--dynamic-beam","--dynamic-quality","--dynamic-deflate","--dynamic-quality-portfolio","--dynamic-factorized-full"):
            arc=w/"removed.acp"
            call(exe,"c",src,"--mature-backend",flag,"-o",arc,ok=False)
            assert not arc.exists()

        flags=["--mature-backend","--threads","1","-C","1M","--json","--decode-tolerance-bp","0"]
        for j,mdl in enumerate((None,good,hinted)):
            opt=[] if mdl is None else ["--dynamic-model",mdl]
            out=w/f"test{j}.acp";trace=w/f"trace{j}.jsonl"
            ans=json.loads(call(exe,"c",src,*flags,*opt,"--route-trace",trace,"-o",out))
            assert ans["archive_version"]==9 and ans["dynamic_graph"]
            assert ans["dynamic_model"]==(mdl is not None)
            assert out.stat().st_size==ans["free_strict_archive_bytes"]==ans["archive_bytes"]
            call(exe,"test",out,"--json")
            dst=w/f"d{j}";call(exe,"d",out,"-o",dst)
            assert (dst/src.name).read_bytes()==src.read_bytes()
            tr=[t for t in map(json.loads,trace.read_text(encoding="utf8").splitlines()) if t["decision"].startswith("dynamic_graph:")]
            assert tr
            fields=[dict(s.split("=",1) for s in t["stop_reason"].split(";") if "=" in s) for t in tr]
            for t,m in zip(tr,fields):
                assert m["dynamic_model_loaded"]==str(int(mdl is not None))
                assert t["probe_calls"]>=0 and t["probe_input_bytes"]>=0
                measured=[c["full_bytes"] for c in t["candidates"] if c["disposition"] in ("whole_backend","whole_transform","selected_backend","selected_transform")]
                assert measured and min(measured)==int(m["best_measured_bytes"])
            scored=sum(int(m["dynamic_model_score_calls"]) for m in fields)
            nonzero=sum(int(m["dynamic_model_nonidentity_hints"]) for m in fields)
            assert scored>0 if mdl is not None else scored==0,(mdl,fields)
            assert nonzero>0 if mdl==hinted else nonzero==0,(mdl,fields)
            print("rank model",j,"actual scoring calls",scored,"nonidentity hints",nonzero,"archive",out.stat().st_size)
if __name__=="__main__":main(str(Path(sys.argv[1]).resolve()))
