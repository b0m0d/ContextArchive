"""F6->RC1 acceptance by public CLI, independent V9 parser, one output write and tree SHA.
Run after the coordinated build, not concurrently with performance benchmarks.
Synthetic mixed fixture is labelled; optional --real-input paths are read-only.
"""
import argparse,hashlib,json,random,struct,subprocess,tempfile,time
from pathlib import Path
from v9_contract import check_v9

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        while (b:=f.read(1<<20)):h.update(b)
    return h.hexdigest()

def source_tree(path):
    if path.is_file():
        return {path.name:(path.stat().st_size,digest(path))}
    root=path.parent
    return {q.relative_to(root).as_posix(): (None if q.is_dir() else (q.stat().st_size,digest(q)))
            for q in [path,*path.rglob("*")]}

def output_tree(path):
    return {q.relative_to(path).as_posix():(None if q.is_dir() else (q.stat().st_size,digest(q)))
            for q in path.rglob("*")}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("exe",type=Path)
    parser.add_argument("--receipt",type=Path,required=True)
    parser.add_argument("--real-input",type=Path,action="append",default=[])
    parser.add_argument("--deadline-ms",type=int,default=480000)
    a=parser.parse_args()
    exe=a.exe.resolve();rows=[];failures=[]
    def cli(*argv,ok=True,timeout=600):
        t=time.monotonic()
        r=subprocess.run([exe,*map(str,argv)],capture_output=True,timeout=timeout)
        if (r.returncode==0)!=ok:raise AssertionError((argv[0],r.returncode,r.stderr[-750:]))
        return r.stdout,time.monotonic()-t
    def record(label,fn):
        try:
            out=fn()
            rows.append(dict(label=label,status="PASS",**(out or {})))
        except Exception as e:
            failures.append(label)
            rows.append(dict(label=label,status="FAIL",detail=repr(e)[:1000]))
        print(rows[-1],flush=True)
    with tempfile.TemporaryDirectory(prefix="ac-v9-rc1-",dir=a.receipt.resolve().parent) as temp:
        root=Path(temp)
        src=root/"mixed";src.mkdir();(src/"empty-folder").mkdir()
        (src/"empty-file").write_bytes(b"")
        rng=random.Random(88103)
        base=rng.randbytes(32768)
        for j in range(4):(src/f"copy-{j}.blob").write_bytes(base)
        (src/"unknown").write_bytes(rng.randbytes(17000))
        (src/"typed").write_bytes(b"".join(struct.pack("<IBBH",i*3,i%4,i%255,i//3) for i in range(9000)))
        (src/"records").write_bytes(b"".join(f"{i},{i*3},{i%9}\n".encode() for i in range(1500)))
        def roundtrip(label,source,*flags):
            arc=root/(label+".acp");dst=root/(label+"-out")
            expected=source_tree(source)
            out,comp=cli("c",source,"--json","-o",arc,*flags)
            r=json.loads(out);wire=check_v9(arc,r)
            cli("test",arc);_,decomp=cli("d",arc,"-o",dst,"--threads","4")
            assert output_tree(dst)==expected and source_tree(source)==expected
            # Verify one selected file independently using cat.
            for name,value in expected.items():
                if value is not None:
                    raw,_=cli("cat",arc,"--entry",name)
                    assert len(raw)==value[0] and hashlib.sha256(raw).hexdigest()==value[1]
                    break
            return dict(bytes=wire["total"],raw=r["raw_bytes"],compress_s=comp,decompress_s=decomp,
                        archive_sha256=digest(arc),member_sha_count=sum(v is not None for v in expected.values()),
                        objects=len(wire["objects"]),graphs=len(wire["graphs"]),full_writes=r["unified_full_writes"],
                        strict=r["free_strict_archive_bytes"],tolerance_bp=r["decode_tolerance_bp"],
                        measured_plans=sum(x["disposition"] in ("measured","selected") for x in r["unified_layout_candidates"]),
                        improved_objects=r.get("unified_incremental_improved",0))
        for mode in ("fast","balanced","extreme"):
            record("synthetic:"+mode,lambda m=mode:roundtrip(m,src,"--mode",m,"--max-ms",a.deadline_ms,"--threads",4))
        record("synthetic:optional-tolerance",lambda:roundtrip("tolerance",src,"--mode","balanced","--decode-tolerance-bp","100","--max-ms",a.deadline_ms))
        record("synthetic:store",lambda:roundtrip("store",src,"-m","store","--dedup"))
        record("synthetic:adaptive-zstd",lambda:roundtrip("zstd",src,"--adaptive-zstd"))
        record("synthetic:empty",lambda:roundtrip("empty",src/"empty-file"))
        record("synthetic:forced",lambda:roundtrip("forced",src/"typed","--graph","delta.v1(width=4)->zstd.v1(level=3)"))
        def reject(label,*flags):
            arc=root/"reject.acp"
            sentinel=b"EXISTING TEST SENTINEL"
            arc.write_bytes(sentinel)
            cli("c",src/"typed","--force","-o",arc,*flags,ok=False)
            assert arc.read_bytes()==sentinel
            return dict(preserved_existing=True)
        malformed=root/"invalid-model";malformed.write_text("AC-DYNAMIC-RANK-1 9 87\nnan "+"0 "*(9*87-1),encoding="ascii")
        for label,flags in [("missing-model",["--mature-backend","--dynamic-model",root/"missing-model"]),
            ("malformed-model",["--mature-backend","--dynamic-model",malformed]),
            ("inapplicable-graph",["--graph","deflatetokens.v1->store.v1"]),
            ("invalid-graph",["--graph","does-not-exist.v1"]),
            ("below-header",["--max-bytes","64"]),
            ("retired-similar",["--similar"]),
            ("retired-solid-dp",["--solid-dp"])]:
            record("reject:"+label,lambda l=label,f=flags:reject(l,*f))
        for idx,source in enumerate(a.real_input):
            # User-authorized inputs are immutable; outputs in receipt workspace only.
            record(f"real:{idx}",lambda i=idx,s=source.resolve():roundtrip(f"real-{i}",s,"--mode","balanced","--max-ms",a.deadline_ms,"--threads",4))
    blob=dict(engine_sha256=digest(exe),rows=rows,failed=failures,passed=len(rows)-len(failures),total=len(rows))
    a.receipt.write_text(json.dumps(blob,indent=2,ensure_ascii=False),encoding="utf8")
    if failures:raise SystemExit(1)

if __name__=="__main__":main()
