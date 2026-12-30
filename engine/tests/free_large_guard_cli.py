"""Resource-led large-object search: no separate large-frame shortcut.
The old test required <=1 full challenge and zero topology refinements. Neither
is a correctness requirement for unified search. Only hard resource ceilings,
candidate access, exact archive size and reversible reconstruction are required.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unified_search_quality_cli import graph_stats

exe=Path(sys.argv[1]).resolve()

def run(*a):
    return subprocess.check_output([exe,*map(str,a)],timeout=180)

with tempfile.TemporaryDirectory(prefix="ac-resource-object-") as tmp:
    d=Path(tmp); f=d/"unlabelled.bin"
    slab=(b"subject=abcde;value=0000123456789;status=okay;\r\n"*1400)
    n=24<<20
    with f.open("wb") as stream:
        while stream.tell()<n:
            stream.write(slab[:min(len(slab),n-stream.tell())])
    # The frozen engine implements an OS hard memory cap only on Windows/Linux.
    # Retain the original 512M constraint there. On macOS (and other OSes),
    # independently assert hard-cap refusal/no publication, then exercise the
    # identical 24 MiB candidate, tolerance, price and inverse checks below.
    hard_memory = ["--memory", "512M"] if sys.platform in ("win32", "linux") else []
    if not hard_memory:
        forbidden = d / "unsupported-hard-memory.acp"
        result = subprocess.run([exe, "c", f, "--memory", "512M", "-o", forbidden],
                                capture_output=True, timeout=30)
        assert result.returncode != 0 and not forbidden.exists(), (result.stdout, result.stderr)
        print("PASS: unsupported OS hard-memory option refused before publication", flush=True)
    strict=None
    for bp in (0,100):
        arc=d/(f"{bp}.acp"); trace=d/(f"{bp}.jsonl")
        info=json.loads(run("c",f,"--routes","unified","--mature-backend",
                            "--archive-budget","auto","--mode","balanced",
                            *hard_memory,"--max-ms","175000","--threads","1",
                            "--decode-tolerance-bp",bp,"--json","--route-trace",trace,"-o",arc))
        stats=graph_stats(trace)
        assert stats["counts"]["generated"]>0
        assert arc.stat().st_size==info["archive_bytes"]
        if bp==0:strict=arc.stat().st_size
        assert arc.stat().st_size*10000<=strict*(10000+bp), (bp,strict,arc.stat().st_size)
        dst=d/f"restore-{bp}";run("d",arc,"-o",dst)
        restored=dst/f.name
        with f.open("rb") as a, restored.open("rb") as b:
            assert hashlib.file_digest(a,"sha256").digest()==hashlib.file_digest(b,"sha256").digest()
        assert json.loads(run("test",arc,"--json"))["checksum"]
        print(bp,arc.stat().st_size,stats["counts"],flush=True)
