"""Small deterministic checks for bounded auto scheduling and independent decode."""
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import zipfile
from free_search_contract import is_free,traces,check_free,graph_texts
from dynamic_graph_smoke import dags

exe = Path(sys.argv[1]).resolve()
rng = random.Random(42)


def run(*args):
    return subprocess.check_output([exe, *args], timeout=80)


def digest(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest()
            for p in root.rglob("*") if p.is_file()}


def roundtrip(src, *args):
    archive = src.with_suffix(".acp")
    out = src.parent / (src.name + "-restore")
    trace=src.parent/(src.name+"-trace.jsonl")
    trace_args=("--route-trace",trace) if "--archive-budget" in args or "--mature-backend" in args else ()
    stats = json.loads(run("c", src, *args, *trace_args,"--json", "-o", archive))
    run("d", archive, "--threads", "2", "-o", out)
    assert digest(src) == digest(out / src.name)
    if "--archive-budget" in args:
        assert sum(stats["final_path_bytes"].values()) == sum(p.stat().st_size for p in src.iterdir()), stats
        t=traces(trace)
        if is_free(t): check_free(t,stats,src.name,graph_texts(json.loads(run("info",archive,"--json"))),aggregate=False)
    return stats


auto = ("--mature-backend", "--archive-budget", "auto", "--decode-tolerance-bp", "0")  # preserve absolute historical size gate
with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    versions = folder / "versions"
    versions.mkdir()
    raw = rng.randbytes(1200000)
    (versions / "a").write_bytes(raw)
    (versions / "b").write_bytes(raw[:500000] + b"changed" + raw[500007:])
    stats = roundtrip(versions, *auto, "--threads", "2")
    assert stats["version_members"] == 2 and stats["history_early_patches"] == 1, stats
    assert stats["final_path_bytes"]["patch"] == len(raw), stats
    assert run("cat", versions.with_suffix(".acp"), "--entry", "versions/b") == (versions / "b").read_bytes()

    bundle = folder / "bundle"
    bundle.mkdir()
    for i in range(9):
        with zipfile.ZipFile(bundle / str(i), "w", zipfile.ZIP_STORED) as z:
            for j in range(20):
                entry = zipfile.ZipInfo(f"word/members/section_{j}.xml")
                z.writestr(entry, rng.randbytes(2200))
    (bundle / "invalid").write_bytes(b"PK\x03\x04" + rng.randbytes(257))
    stats = roundtrip(bundle, *auto, "--threads", "1")
    if is_free(traces(bundle.parent/(bundle.name+"-trace.jsonl"))):
        # Preserve absolute prior-quality gate, not merely no-dynamic win.
        assert bundle.with_suffix(".acp").stat().st_size<=398453,("KNOWN office size regression",bundle.with_suffix(".acp").stat().st_size,398453)
    else: assert stats["component_costs"]["memberports1"][2] == 1, stats

    # A repeated field mixed with unstructured packed bytes. No format labels.
    fields = folder / "fields"
    fields.mkdir()
    (fields / "data").write_bytes(b"prefix" + b"".join(
        bytes([rng.randrange(256), 38]) + rng.randbytes(16) for _ in range(32768)))
    stats = roundtrip(fields, *auto)
    if is_free(traces(fields.parent/(fields.name+"-trace.jsonl"))):
        selected=check_free(traces(fields.parent/(fields.name+"-trace.jsonl")),stats,"fields",graph_texts(json.loads(run("info",fields.with_suffix(".acp"),"--json"))),aggregate=False)
        assert any("->" in g or ":join:" in g for g in selected),selected
    else: assert stats["component_costs"]["periodic1"][2] == 1, stats

    text = folder / "text"
    text.mkdir()
    (text / "input").write_bytes((b"       x = value;\r\n" * 1000) + bytes(range(128)))
    (text / "full-alphabet").write_bytes(bytes(range(256)) * 16)
    roundtrip(text, "--graph", "pairfold.v1->zstd.v1(level=3)")
print("PASS related versions, mixed member graph, periodic fields and byte pairs")
