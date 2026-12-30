"""Round trips, fallbacks, constraints and preview without a compression pass."""
from pathlib import Path
import json,os,random,subprocess,sys,tempfile

exe=Path(sys.argv[1]).resolve()
root=Path(__file__).resolve().parents[2]
model=root/"intelligence/routes-v1.txt"
timing=root/"intelligence/timing-v1.txt"

def call(*args,ok=True):
    p=subprocess.run([exe,*args],capture_output=True,env={**os.environ,"AC_PROFILE":"1"})
    if (p.returncode==0)!=ok:
        raise AssertionError((args,p.stderr.decode(errors="replace")))
    if ok:
        return p.stdout,next(json.loads(s[8:]) for s in p.stderr.splitlines() if s.startswith(b"PROFILE "))

with tempfile.TemporaryDirectory() as tmp:
    src=Path(tmp)/"样本"
    src.mkdir()
    random_bytes=random.Random(61).randbytes(65536)
    for i in range(18):
        rows="".join(f'{j:06},"aa, ""{i}""\nq",+{j%11:04}\r\n' for j in range(1000))
        (src/f"{i}.dat").write_bytes(rows.encode() if i%2 else random_bytes)
    (src/"empty").touch()
    (src/"irregular").write_bytes(b'1;A;002\n'*3000+b'"open\x00')
    (src/"wide").write_bytes((b"12345678\t"*23+b"3210\n")*300)
    (src/"tiny").write_bytes(b'\x00')
    (src/"odd").write_bytes(random_bytes+b"abc")
    arc=Path(tmp)/"out.acp"
    args=["research-compress",src,"--routes",model,"--schema-groups","--json"]
    data,stats=call(*args,"--forecast","--timing",timing)
    preview=json.loads(data)
    assert not arc.exists() and not stats["encode_calls"] and preview["estimated_extract_ms"]>0
    for n in (1,4):
        result=json.loads(call(*args,"-o",arc,"--threads",str(n),"--force")[0])
        assert result["chunks"]==preview["blocks"] and result["route_tried"]==preview["candidate_trials"]
        assert result["route_tried"]<=2*result["chunks"] and result["solid_groups"]>=2
        if n==1: original=arc.read_bytes()
        else: assert original==arc.read_bytes()
    for method in ["full","rules",model]:
        result=json.loads(call("research-compress",src,"--json","--routes",method,"-o",arc,"--force")[0])
        if method=="full":
            assert result["route_total"]==result["route_tried"] and result["route_rejected"]>0
            assert any(g["chain"].startswith("dag.v1") for g in result["graphs"])
        call("test",arc)
        for path in src.iterdir():
            b=call("cat",arc,"--entry",src.name+"/"+path.name)[0]
            assert b==path.read_bytes()
    for flags in [["--adaptive-zstd"],["--dp","2"],["--graph","store.v1"],["--forecast"],["--decode-slack","1"]]:
        call(*args,*flags,"--force","-o",arc,ok=False)
    call("research-compress",src,"--forecast","--routes",timing,ok=False)
    call(*args,"--forecast","--timing",model,ok=False)
    call(*args,"--forecast","--timing",timing,"--threads","4",ok=False)
