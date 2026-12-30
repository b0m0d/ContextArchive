"""No-model selection, cost accounting, reference reuse and preflight."""
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

exe=Path(sys.argv[1]).resolve()

def invoke(*args, ok=True):
    p=subprocess.run([exe,*args],capture_output=True,env={**os.environ,"AC_PROFILE":"1"})
    if (p.returncode==0)!=ok:
        raise RuntimeError((args,p.returncode,p.stderr.decode(errors="replace")))
    if ok:
        stats=next(json.loads(s[8:]) for s in p.stderr.splitlines() if s.startswith(b"PROFILE "))
        return p.stdout,stats

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    src=root/"repeated.bin"
    data=random.Random(31).randbytes(1<<18)
    src.write_bytes(data*16)
    arc=root/"a.acp"
    for flags in (["-m","store"],["--graph","zstd.v1(level=3)"],["--adaptive-zstd"]):
        result,profile=invoke("research-compress",src,"-o",arc,"--json","--force","-C","256K","--dedup",*flags)
        r=json.loads(result)
        assert r["dedup_chunks"]==15
        assert r["overhead_bytes"]==136+sum(r[k+"_bytes"] for k in ("manifest","graph_table","chunk_table","index"))
        assert r["overhead_bytes"]+r["data_bytes"]==arc.stat().st_size
        if not r["adaptive_zstd"]:
            assert profile["analyze_calls"]==0 and profile["encode_calls"]==1
        else:
            assert r["graphs"][0]["chain"].startswith("store.v1")
        expected=int(flags[0]=="--graph")
        assert invoke("test",arc)[1]["decode_calls"]==expected
        for threads in (1,4):
            dest=root/(flags[0]+str(threads))
            assert invoke("d",arc,"-o",dest,"--threads",str(threads))[1]["decode_calls"]==expected
            assert (dest/src.name).read_bytes()==src.read_bytes()

    original=arc.read_bytes()
    for flags in (["--max-bytes","64"],["--graph","store.v1"],["--beam","2"]):
        invoke("research-compress",src,"--adaptive-zstd","--force","-o",arc,*flags,ok=False)
        assert arc.read_bytes()==original
    for field,delta in [(32,0),(48,8),(64,0),(96,8),(32,6)]:
        buf=bytearray(original)
        offset=struct.unpack_from("<Q",buf,field)[0]+delta
        if delta==6:
            buf[offset]=ord("/")
        else:
            struct.pack_into("<I",buf,offset,0xffffffff)
        arc.write_bytes(buf)
        invoke("d",arc,"-o",root/"bad",ok=False)
        assert not (root/"bad").exists()

    folder=root/"small"
    folder.mkdir()
    for i in range(48):
        (folder/f"{i}.txt").write_bytes((b"small file "+bytes([i]))*150)
    invoke("research-compress",folder,"-o",arc,"--force","--solid","64K","--adaptive-zstd")
    assert invoke("d",arc,"-o",root/"out","--threads","4")[1]["decode_calls"]==1
    for path in folder.iterdir():
        assert path.read_bytes()==(root/"out"/folder.name/path.name).read_bytes()
    invoke("test",arc)

# Independent V9 contract: same deterministic bytes, real shared slices and exact wire price.
from v9_contract import check_v9
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    src=root/"repeated.bin"
    body=random.Random(31).randbytes(1<<18)
    src.write_bytes(body*16)
    for flags in (["-m","store"],["--graph","zstd.v1(level=3)"],["--adaptive-zstd"]):
        arc=root/"v9.acp"
        rr=json.loads(invoke("c",src,"-o",arc,"--force","--json","-C","256K","--dedup",*flags)[0])
        wire=check_v9(arc,rr)
        assert len(wire["objects"])==1 and len(wire["files"][0]["slices"])==16, (flags,wire)
        assert rr["dedup_chunks"]==15 and rr["dedup_saved_bytes"]==15*len(body),rr
        if flags[0]=="-m": assert wire["graphs"]==[[("store.v1",{})]],wire
        if flags[0]=="--graph": assert wire["graphs"]==[[("zstd.v1",{"level":"3"})]],wire
        for threads in (1,4):
            dest=root/("v9-"+flags[0]+str(threads))
            invoke("d",arc,"-o",dest,"--threads",str(threads))
            assert (dest/src.name).read_bytes()==src.read_bytes()
        invoke("test",arc)
        original=arc.read_bytes()
        invoke("c",src,"-o",arc,"--force","--max-bytes","64",*flags,ok=False)
        assert arc.read_bytes()==original
    # Fixed no-auto-layout remains fixed, with or without explicit exact sharing.
    # Disabling history must remove physical aliases rather than just relabeling them.
    control=root/"no-sharing.acp"
    rr=json.loads(invoke("c",src,"-o",control,"--json","-C","256K","--no-auto-layout","--no-block-history","-m","store")[0])
    wire=check_v9(control,rr)
    assert len(wire["objects"])==16 and len({ref[0] for ref in wire["files"][0]["slices"]})==16
    assert rr["dedup_chunks"]==rr["dedup_saved_bytes"]==0
    invoke("test",control)
    shared=root/"fixed-shared.acp"
    rr=json.loads(invoke("c",src,"-o",shared,"--json","-C","256K","--no-auto-layout","--dedup","-m","store")[0])
    wire=check_v9(shared,rr)
    assert len(wire["objects"])==1 and len(wire["files"][0]["slices"])==16
    assert rr["dedup_chunks"]==15 and shared.stat().st_size<control.stat().st_size
    report_info=json.loads(subprocess.check_output([exe,"info",shared,"--json"]))
    assert report_info["dedup_chunks"]==rr["dedup_chunks"] and report_info["dedup_saved_bytes"]==rr["dedup_saved_bytes"]
    assert subprocess.check_output([exe,"cat",shared,"--entry",src.name])==src.read_bytes()
    for flags in (["--beam","2"],["--solid-dp"],["--mst"],["--similar"],["--compact-metadata"]):
        invoke("c",src,"-o",arc,"--force",*flags,ok=False)
        assert arc.read_bytes()==original
    # CRC, offset and truncation failures must never produce a restored tree.
    for i,bad in enumerate((original[:-1],bytes([original[0]^1])+original[1:],original[:160]+bytes([original[160]^1])+original[161:])):
        corrupt=root/f"v9-corrupt-{i}.acp";corrupt.write_bytes(bad)
        target=root/f"bad-{i}"
        invoke("d",corrupt,"-o",target,ok=False)
        assert not target.exists() or not any(target.rglob("*"))
