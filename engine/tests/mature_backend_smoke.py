"""Generic mature-path integration smoke.

The quality entry is now one format-blind, evidence-driven operator search.
This test therefore checks observable contracts (roundtrip, guarded size,
trace/commit consistency, structural gain and cross-block reuse), not a table
of hand-written format pipelines.
"""
import json, math, os, random, struct, subprocess, sys, tempfile, wave
from pathlib import Path
from free_search_contract import traces, is_free, check_free, check_off, graph_texts
from dynamic_graph_smoke import dags

binary = Path(sys.argv[1]).resolve()

def run(*args, good=True, dynamic=None):
    args = [str(a) for a in args]
    if dynamic is not None:
        args = [*args] + (["--mature-backend"] if dynamic else ["--mature-backend", "--no-dynamic-graph", "--no-block-history"])
    p = subprocess.run([str(binary), *args], capture_output=True, timeout=300)
    if (p.returncode == 0) != good:
        raise AssertionError((args, p.returncode, p.stdout[-300:], p.stderr[-300:]))
    return p.stdout

def report(out): return json.loads(out)

def tree(path):
    p = Path(path)
    if p.is_file(): return {p.name: p.read_bytes()}
    return {q.relative_to(p).as_posix(): q.read_bytes() for q in p.rglob("*") if q.is_file()}

def roundtrip(arc, out, expected):
    run("d", arc, "--threads", "1", "-o", out)
    assert tree(out) == expected, sorted(tree(out))

def roundtrip_one(arc, out, src):
    roundtrip(arc, out, {src.name: src.read_bytes()})

def main():
    with tempfile.TemporaryDirectory(prefix="ac-generic-smoke-") as tmp:
        root = Path(tmp); src_dir = root / "src"; src_dir.mkdir()

        # 16-bit stereo PCM - interleaved channels and two-period residual.
        frames = 120000
        pcm = b"".join(struct.pack("<hh", int(26000 * math.sin(i * .018)), int(16000 * math.cos(i * .023)))
                       for i in range(frames))
        wav = src_dir / "pcm.wav"
        with wave.open(str(wav), "wb") as h:
            h.setparams((2, 2, 48000, 0, "NONE", "not compressed")); h.writeframes(pcm)
        wplain, wdynamic = root / "wav-plain.acp", root / "wav-dynamic.acp"
        run("c", wav, "--threads", "1", "--json", "-o", wplain)
        wtrace=root/"wav.jsonl"
        wout = report(run("c", wav, "--threads", "1", "--mature-backend", "--json","--route-trace", wtrace, "-o", wdynamic))
        modern=is_free(traces(wtrace))
        if modern: check_free(traces(wtrace),wout,"wav",graph_texts(report(run("info",wdynamic,"--json"))))
        assert wout["dynamic_graph"] is True and wout["mature_trials"] >= 1 and wout["mature_wins"] >= 1
        if modern: assert wdynamic.stat().st_size == wplain.stat().st_size, "bare and mature now share the same search"
        else: assert wdynamic.stat().st_size < wplain.stat().st_size
        assert wdynamic.stat().st_size < 112547
        wchain = wout["graphs"][0]["chain"]
        assert wchain and ("dag.v1" in wchain or "->" in wchain), wchain
        roundtrip_one(wdynamic, root / "wav-out", wav)

        # No-graph baseline is a generic terminal portfolio only; it must
        # remain a valid archive no larger than raw and be beaten by search.
        wbase = report(run("c", wav, "--threads", "1", "--json", "-o", root / "wav-base.acp", dynamic=False))
        assert wbase["mature_trials"] >= 1 and wbase["mature_wins"] >= 1
        assert (root / "wav-base.acp").stat().st_size <= wav.stat().st_size
        assert wdynamic.stat().st_size <= (root / "wav-base.acp").stat().st_size
        if modern: assert wdynamic.stat().st_size < (root / "wav-base.acp").stat().st_size

        # Structured text and CSV: search must recover typed column handling
        # from bytes and still beat the non-mature unified baseline.
        text = src_dir / "notes.txt"
        text.write_bytes(b"".join(
            f"record {i:05d}: the adaptive compressor stores structured records and mature backends.\n".encode()
            for i in range(3600)))
        csv = src_dir / "counter.csv"
        csv.write_bytes(b"".join(
            f"{300000 + i},device{i % 31},{1234000 + i * 3},{400000 - i % 91}\n".encode()
            for i in range(12000)))
        for path in (text, csv):
            plain = root / (path.stem + "-plain.acp")
            dyn = root / (path.stem + "-dynamic.acp")
            run("c", path, "--threads", "1", "--json", "-o", plain)
            out = report(run("c", path, "--threads", "1", "--mature-backend", "--json", "-o", dyn,
                             "--route-trace", root / (path.stem + ".jsonl")))
            tr = [json.loads(x) for x in (root / (path.stem + ".jsonl")).read_text(encoding="utf8").splitlines()]
            if modern:
                check_free(tr,out,path.stem,graph_texts(report(run("info",dyn,"--json"))))
                assert out["dynamic_graph"] and dyn.stat().st_size==plain.stat().st_size
                floor=root/(path.stem+"-floor.acp")
                run("c",path,"--threads","1","--json","-o",floor,dynamic=False)
                assert dyn.stat().st_size < floor.stat().st_size,(path.stem,dyn.stat().st_size,floor.stat().st_size)
            else:
                assert out["dynamic_graph"] and dyn.stat().st_size < plain.stat().st_size
                assert any(t["decision"] == "dynamic_graph:generic_chosen" for t in tr)
            roundtrip_one(dyn, root / (path.stem + "-out"), path)
        csv_chain = report(run("c", csv, "--mature-backend", "--threads", "1", "--json", "--force",
                               "-o", root / "csv-inspect.acp"))["graphs"][0]["chain"]
        if modern: assert "->" in csv_chain or csv_chain.startswith("dag.v1[spec="),csv_chain
        else: assert any(k in csv_chain for k in ("recordcols.v1", "jsoncols.v1")), csv_chain

        # JSONL with reordered keys and schema drift (no filename/extension
        # hint in the search: the same bytes are also presented as .blob).
        rng = random.Random(20261225)
        rows = []
        for i in range(1600):
            row = {"idx": i, "zone": f"z{i % 19}", "load": rng.randrange(10 ** 6),
                   "state": ["ok", "warn", "fail"][i % 3], "note": f"n{i % 7}"}
            if i % 5 == 0: row.pop("note")
            rows.append(dict(rng.sample(list(row.items()), len(row))))
        jsonl = src_dir / "shuffled-events.jsonl"
        jsonl.write_bytes(("\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n").encode())
        plain = root / "shuffled-plain.acp"; dyn = root / "shuffled-dynamic.acp"
        run("c", jsonl, "--threads", "1", "--json", "-o", plain)
        out = report(run("c", jsonl, "--threads", "1", "--mature-backend", "--json", "-o", dyn))
        if modern:
            floor=root/"shuffled-floor.acp"
            run("c",jsonl,"--threads","1","--json","-o",floor,dynamic=False)
            assert out["dynamic_graph"] and dyn.stat().st_size==plain.stat().st_size
            assert dyn.stat().st_size<floor.stat().st_size
            print("JSONL measured against terminal-only",dyn.stat().st_size,floor.stat().st_size)
        else: assert out["dynamic_graph"] and dyn.stat().st_size * 2 < plain.stat().st_size
        roundtrip_one(dyn, root / "shuffled-out", jsonl)

        # Object array and pretty-printed array: same format-blind search must
        # find the unpack/column path from byte evidence (without extension).
        array_rows = [{"id": i, "team": f"t{i % 17:02d}", "season": 2010 + i % 11,
                       "wins": rng.randrange(30), "points": rng.randrange(100),
                       "note": f"round {i % 13}"} for i in range(1500)]
        for tag, blob in (("compact", json.dumps(array_rows, separators=(",", ":")).encode()),
                          ("pretty", (json.dumps(array_rows, indent=2) + "\n").encode())):
            src = src_dir / f"{tag}-array.blob"
            src.write_bytes(blob)
            plain = root / f"{tag}-array-plain.acp"; dyn = root / f"{tag}-array-dynamic.acp"
            run("c", src, "--threads", "1", "--json", "-o", plain)
            out = report(run("c", src, "--threads", "1", "--mature-backend", "--json", "-o", dyn))
            chain = out["graphs"][0]["chain"]
            if modern:
                floor=root/f"{tag}-array-floor.acp"
                run("c",src,"--threads","1","--json","-o",floor,dynamic=False)
                assert out["dynamic_graph"] and dyn.stat().st_size==plain.stat().st_size
                assert dyn.stat().st_size<floor.stat().st_size,(tag,dyn.stat().st_size,floor.stat().st_size,chain)
                assert "->" in chain or chain.startswith("dag.v1[spec="),chain
                print(tag,"JSON measured against terminal-only",dyn.stat().st_size,floor.stat().st_size)
            else:
                assert out["dynamic_graph"] and dyn.stat().st_size * 4 < plain.stat().st_size, (tag, dyn.stat().st_size, plain.stat().st_size, chain)
                assert "jsonarray.v" in chain or "recordcols.v1" in chain, chain
            roundtrip_one(dyn, root / f"{tag}-array-out", src)
            # Rename-only control: names and extensions must not change the
            # selected computation graph for identical bytes.
            alias = src_dir / f"{tag}-renamed.json"
            alias.write_bytes(blob)
            out2 = report(run("c", alias, "--threads", "1", "--mature-backend", "--json", "-o",
                              root / f"{tag}-array-alias.acp"))
            assert out2["graphs"][0]["chain"] == chain

        # Ordered block history: near-identical blocks still reuse the prior
        # block through the archive layer rather than the block search.
        anchor = random.Random(929).randbytes(65536)
        near = src_dir / "near-blocks.bin"
        near.write_bytes(b"".join(anchor[:4001] + bytes([k]) + anchor[4002:] for k in range(5)))
        common = ("research-compress", near, "--mature-backend", "--no-dynamic-graph", "--threads", "2",
                  "--no-auto-layout", "-C", "64K", "--json")
        if wout.get("archive_version")==9:
            impossible=root/"retired-similar.acp"
            run("c",near,"--similar","-o",impossible,good=False)
            assert not impossible.exists()
        independent, linked = root / "independent.acp", root / "linked.acp"
        run(*common, "--no-block-history", "-o", independent)
        out = report(run(*common, "--similar", "-o", linked))
        assert out["chunks"] == 5 and out["history_patch"] == 4
        assert linked.stat().st_size < independent.stat().st_size // 2
        roundtrip_one(linked, root / "near-blocks-out", near)

        # Generic search must not break the compact-metadata envelope or its
        # strict "only if smaller" contract.
        frag = src_dir / "fragmented-meta"; frag.mkdir()
        for i in range(24):
            (frag / f"long_repeated_member_prefix_{i:04d}_suffix.txt").write_bytes(bytes([i]))
        unwrapped, compact = root / "plain-meta.acp", root / "compact-meta.acp"
        run("research-compress", frag, "--mature-backend", "--threads", "1", "--json", "-o", unwrapped)
        rep = report(run("research-compress", frag, "--mature-backend", "--threads", "1", "--json",
                         "--compact-metadata", "-o", compact))
        if wout.get("archive_version")==9:
            impossible=root/"retired-compact.acp"
            run("c",frag,"--compact-metadata","-o",impossible,good=False)
            assert not impossible.exists()
        assert rep["compact_metadata_applied"] and rep["archive_version"] == 6
        assert rep["metadata_saved_bytes"] == unwrapped.stat().st_size - compact.stat().st_size > 0
        expected = {frag.name + "/" + f.name: f.read_bytes() for f in frag.iterdir()}
        roundtrip(compact, root / "compact-meta-out", expected)

    print("generic mature backend smoke: OK")

if __name__ == "__main__":
    main()
