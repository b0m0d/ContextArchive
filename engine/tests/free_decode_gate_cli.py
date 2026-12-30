"""Complete-archive compression vs inverse-speed tolerance across multiple files.
Compute the whole-archive tolerance independently; no legacy block flag is a
necessary indicator of measured improvement. Preserve selected-plan cost and
independent-member recovery, including exact duplicates and empty files.
"""
import hashlib
import json
from pathlib import Path
import random
import sys
import tempfile
from unified_search_quality_cli import invoke,manifests,graph_stats

def main():
    exe=Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="ac-unified-tolerance-") as t:
        base=Path(t);src=base/"mixed";source=src.mkdir()
        rng=random.Random(261227);data=rng.randbytes(33500)
        for i,v in enumerate((data,data,rng.randbytes(24200),bytes(range(253))*145,
                              b"abc"*3800,b"note",b"",b"tiny note")):
            (src/f"{i}.dat").write_bytes(v)
        expected=manifests(src)
        for name,manual in (("automatic",[]),("independent",["--no-auto-layout","-C","16K"])):
            strict=None
            for bp in (0,100):
                arc=base/f"{name}-{bp}.acp";trace=base/f"{name}-{bp}.jsonl"
                r=json.loads(invoke(exe,"c",src,"--routes","unified","--mature-backend","--archive-budget","auto",
                    "--threads","1","--max-ms","175000","--decode-tolerance-bp",bp,
                    "--json","--route-trace",trace,"-o",arc,*manual)[0])
                size=arc.stat().st_size
                assert size==r["archive_bytes"]==r["unified_selected_wire_bytes"]
                assert r["decode_tolerance_bp"]==bp
                if bp==0:strict=size
                assert size*10000<=strict*(10000+bp),(name,bp,strict,size)
                stat=graph_stats(trace)
                rst=base/f"{name}-{bp}-restored";invoke(exe,"d",arc,"-o",rst)
                actual={p.relative_to(rst).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest())
                        for p in rst.rglob("*") if p.is_file()}
                assert actual==expected
                assert json.loads(invoke(exe,"test",arc,"--json")[0])["checksum"]
                for member in ("mixed/0.dat","mixed/6.dat"):
                    recovered=invoke(exe,"cat",arc,"--entry",member)[0]
                    assert (len(recovered),hashlib.sha256(recovered).hexdigest())==expected[member]
                print(name,bp,size,r["unified_layout_winner"],stat["counts"])
        bad=base/"bad.acp"
        invoke(exe,"c",src,"--decode-tolerance-bp","101","-o",bad,ok=False)
        assert not bad.exists()
if __name__=="__main__":main()
