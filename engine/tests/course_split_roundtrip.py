"""Integration check: verify that a course split is persisted in a real ACP,
not merely proposed. The tiny grammar has two depth-zero unary terminals and
2**4 four-lane DAGs; every full probe uses the native ACP codecs.
"""
from pathlib import Path
import argparse, hashlib, json, random, subprocess, tempfile

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("engine",type=Path)
    ap.add_argument("--reader",type=Path,help="also test/decode with an older compatible ACP binary")
    args=ap.parse_args()
    exe=str(args.engine.resolve())
    def call(argv,binary=None):
        p=subprocess.run([str(binary or exe),*map(str,argv)],capture_output=True)
        if p.returncode: raise RuntimeError((argv,p.stdout[-1500:],p.stderr[-1500:]))
        return p.stdout
    with tempfile.TemporaryDirectory(prefix="ac-course-lane-") as td:
        base=Path(td)
        source=base/"lanes.bin"
        rng=random.Random(2901)
        # The combined histogram is nearly uniform. Every positional lane has
        # its own disjoint 64-value alphabet; an odd tail tests inverse split.
        raw=bytes((i%4)*64+rng.randrange(64) for i in range(32769))
        source.write_bytes(raw)
        sizes={}
        for mode in ("serial","split"):
            pack=base/(mode+".acp")
            trace=base/(mode+".jsonl")
            params=["research-compress",source,"-o",pack,"--course-search","exhaustive","--course-depth","0",
                "--course-terminal","store.v1","--course-terminal","rans.v2",
                "--course-max-probes","100","--course-probe-bytes","4M","--course-trace",trace]
            if mode=="split":params+=["--course-split-width","4"]
            call(params)
            events=[json.loads(line) for line in trace.read_text(encoding="utf-8-sig").splitlines() if line]
            selected=[e for e in events if e.get("kind")=="selected"]
            if not selected: raise AssertionError("missing native selected events")
            if mode=="split" and not any("dag.v1" in str(e.get("state_id","")) for e in selected):
                raise AssertionError(("DAG not selected",selected))
            reader=args.reader.resolve() if args.reader else None
            info=json.loads(call(["info",pack,"--json"],reader))
            if mode=="split":assert any("dag.v1" in g["chain"] and g["chunks"]>0 for g in info["graphs"]),info
            call(["test",pack],reader); restore=base/(mode+"-out"); call(["d",pack,"-o",restore],reader)
            outputs=[f for f in restore.rglob("*") if f.is_file()] if restore.is_dir() else [restore]
            assert len(outputs)==1 and outputs[0].read_bytes()==raw
            sizes[mode]=pack.stat().st_size
        assert sizes["split"]<sizes["serial"],sizes
        print(json.dumps(dict(raw=len(raw),raw_sha256=hashlib.sha256(raw).hexdigest(),roundtrip=True,**sizes),sort_keys=True))
if __name__=="__main__":main()

