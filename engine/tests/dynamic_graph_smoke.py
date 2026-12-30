"""Production CLI regression for data-dependent residual search. No external packages."""
import argparse, base64, hashlib, json, random, struct, subprocess, tempfile
from pathlib import Path
from stage_budget_contract import check_generic_costs
from free_search_contract import is_free, check_free, check_off, graph_texts


def run(exe, args, *, ok=True):
    p=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=180)
    if (p.returncode==0)!=ok: raise RuntimeError((args,p.returncode,p.stderr.decode("utf8","replace")[-800:]))
    return p.stdout

def dags(archive):
    b=archive.read_bytes()
    go,gs=struct.unpack_from("<QQ",b,48); v=memoryview(b)[go:go+gs]; p=0
    def get(n):
        nonlocal p
        z=v[p:p+n];p+=n;assert len(z)==n;return bytes(z)
    def num(n):return int.from_bytes(get(n),"little")
    def st():return get(num(2)).decode()
    n=num(4)
    if n==0x32544344:
        for _ in range(num(4)):get(num(4))
        n=num(4)
    specs=[]
    for _ in range(n):
        num(4); chain=[]
        for _ in range(num(2)):
            c=st(); d={st():st() for _ in range(num(2))}
            chain.append(c+("("+",".join(k+"="+v for k,v in d.items())+")" if d else ""))
            if c=="dag.v1":specs.append(base64.b64decode(d["spec"]).decode())
        specs.append("->".join(chain))
    assert p==len(v);return specs

def fixtures():
    r=random.Random(82947); a=bytearray();b=bytearray()
    for i in range(17000):
        # A counter with occasional missed ticks, categorical flag and a raw
        # high-entropy environment channel (meant to exercise unequal branches).
        a.extend(struct.pack("<IBBH",100000+3*i,i//511%3,r.randrange(256),i//31))
        b.extend(f"{i+200000},{r.randrange(1<<30):010d},{i//19}\n".encode())
    c=bytearray()
    for i in range(15000):
        c.extend((r.randrange(256),(i//107)%256,i%41,(i//173)%11))
    return {"mixed-sensor":a,"decimal-readings":b,"byte-planes":c,
            "incompressible":r.randbytes(32800),"empty":b"","tiny":b"XYZ"}

def test(exe,legacy,root):
    rows=[]; measured_dag=False
    # Validate two ordinary input-contract failures without generating archives.
    for bad in ["in:numbers:k+n|k+n:join:out","in:split:h+p|h+p:join:h"]:
        assert json.loads(run(exe,["graph","validate","--chain",bad,"--json"]))["ok"] is False
    for name,data in fixtures().items():
        folder=root/name;folder.mkdir(parents=True,exist_ok=False)
        src=folder/"sample.bin";src.write_bytes(data); arc=folder/"v40.acp"
        tr=folder/"trace.jsonl"
        flags=["--mature-backend","-C","1M","--threads","1","--json"]
        info=json.loads(run(exe,["c",src,*flags,"--route-trace",tr,"-o",arc]))
        run(exe,["test",arc]); run(exe,["d",arc,"-o",folder/"restored"])
        assert (folder/"restored"/src.name).read_bytes()==data
        rawtrace=[json.loads(s) for s in tr.read_text(encoding="utf8").splitlines()]
        measured_dag |= any(":join:" in c.get("chain","") and c.get("disposition") in ("selected_transform","whole_transform") and "inverse_check=passed" in c.get("reason","") for t in rawtrace for c in t.get("candidates",[]))
        trace=[t for t in rawtrace if t["decision"].startswith("dynamic_graph:")]
        assert trace or not data, (name,"no production trace")
        # Generic format-blind search: bounded operator lattice (see
        # PlannerConfig::generic_search / Search budgets), now including
        # geometry refinement, not the retired 148-call dynamic stage.
        # v62 ratio-first raises the generic probe-call budget to 10000 so the
        # multi-scale candidate pools can complete validation on complex blocks.
        assert all(t["probe_calls"]<=10000 and t["probe_input_bytes"]<=128<<20 for t in trace)
        begins=sum("[generic full trial begin]" in x["chain"] for t in trace for x in t["trials"])
        # v62 ratio-first widens the bounded whole-block pool to 32.
        assert begins<=44,(name,begins)
        modern=is_free(trace) or info.get('archive_version')==9
        ondisk=graph_texts(json.loads(run(exe,["info",arc,"--json"]))) if modern else dags(arc)
        if len(data)>=512:
            if modern: check_free(trace,info,name,ondisk)
            else: check_generic_costs(trace,info,name)
        assert all(len([x for x in t["trials"] if any(x["chain"].endswith(s) for s in
            ["[full byte guard]","[full candidate]","[full not applicable]","[inverse mismatch]"])])<=2 for t in trace)
        selected=[x["chain"].removesuffix(" [selected]") for t in trace for x in t["trials"] if x["chosen"]]
        if modern and trace:
            selected=check_free(trace,info,name,ondisk)
        elif info.get('archive_version')==9:
            assert not data and not ondisk and not selected, (name,info)
        assert all(ir in ondisk for ir in selected)
        baseline=folder/"control.acp"
        if legacy==exe:
            off_trace=folder/"off.jsonl"
            off=json.loads(run(exe,["c",src,*flags,"--no-dynamic-graph","--route-trace",off_trace,"-o",baseline]))
            assert not off["dynamic_graph"]
            if modern:
                off_rows=[json.loads(x) for x in off_trace.read_text(encoding="utf8").splitlines()]
                if data: check_off(off_rows)
                else: assert not off_rows
            else: assert all(not json.loads(x)["decision"].startswith("dynamic_graph:") for x in off_trace.read_text(encoding="utf8").splitlines())
        else:run(legacy,["c",src,*flags,"-o",baseline])
        assert arc.stat().st_size<=baseline.stat().st_size,(name,"guard regression")
        # An old v39 reader has no dynamic planner but executes this ACP.
        # A reader without a newly registered operator must reject its graph;
        # new reader always reads control. Legacy roundtrip stays mandatory on
        # compatible historical graphs, but the new graph is already restored above.
        if legacy==exe or not modern: run(legacy,["test",arc])
        run(exe,["test",baseline])
        if selected:
            bad=folder/"truncated.acp";bad.write_bytes(arc.read_bytes()[:-9])
            run(exe,["test",bad],ok=False)
        rows.append(dict(name=name,source_bytes=len(data),src_sha256=hashlib.sha256(data).hexdigest(),
                         old=baseline.stat().st_size,new=arc.stat().st_size,selected=selected,
                         trace=[(t["decision"],t["probe_calls"],t["probe_input_bytes"]) for t in trace]))
        print(json.dumps(rows[-1]),flush=True)
    assert measured_dag or any(any(":join:" in s for s in row["selected"]) for row in rows),"no split DAG inverse-verified"
    return rows
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("exe",type=Path);p.add_argument("--legacy",type=Path)
    p.add_argument("--out",type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=a.out if a.out else Path(tmp)
        root.mkdir(exist_ok=True,parents=True)
        rows=test(a.exe.resolve(),(a.legacy or a.exe).resolve(),root)
        (root/"results.json").write_text(json.dumps(rows,indent=2),encoding="utf8")
