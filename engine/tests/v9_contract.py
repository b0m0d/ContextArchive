"""Independent V9 table parser and complete archive price assertions. No engine code imported."""
import struct
from pathlib import Path

def check_v9(path, report=None):
    p=Path(path)
    with p.open("rb") as f:
        h=f.read(128)
        assert h[:8]==b"ACP9OBJ!" and struct.unpack_from("<I",h,8)[0]==9
        payload,table_size,total=struct.unpack_from("<QQQ",h,16)
        assert total==128+payload+table_size+4==p.stat().st_size
        f.seek(128+payload)
        tab=f.read(table_size)
    cur=0
    def take(n):
        nonlocal cur
        r=tab[cur:cur+n];assert len(r)==n;cur+=n;return r
    def u(n):return int.from_bytes(take(n),"little")
    def text():return take(u(4)).decode("utf8")
    def slices():return [(u(4),u(8),u(8)) for _ in range(u(4))]
    start=cur
    files=[]
    for _ in range(u(4)):
        name=text();kind=u(1);size=u(8);mtime=u(8);crc=u(4);refs=slices()
        assert sum(x[2] for x in refs)==size and kind in (0,1)
        files.append(dict(name=name,kind=kind,size=size,crc=crc,slices=refs))
    file_bytes=cur-start-4;start=cur
    objects=[];end=0
    for _ in range(u(4)):
        kind=u(1);size=u(8);crc=u(4);graph=u(4);off=u(8);length=u(8);meta=[take(u(4)) for _ in range(u(4))];deps=slices()
        assert off==end;end+=length
        assert kind in (0,1,2) and all(ref[0]<len(objects) for ref in deps)
        objects.append(dict(kind=kind,size=size,crc=crc,graph=graph,offset=off,length=length,meta=meta,deps=deps))
    object_bytes=cur-start-4;start=cur
    assert end==payload
    graphs=[]
    for _ in range(u(4)):
        nodes=[]
        for _ in range(u(4)):
            codec=text();params={text():text() for _ in range(u(4))};nodes.append((codec,params))
        graphs.append(nodes)
    graph_bytes=cur-start-4;start=cur
    indexes=[u(4) for _ in range(u(4))]
    assert sorted(indexes)==list(range(len(files))) and cur==len(tab)
    assert all(o["kind"]==1 or o["graph"]<len(graphs) and len(o["meta"])==len(graphs[o["graph"]]) for o in objects)
    for f in files:
        assert all(i<len(objects) and off+n<=objects[i]["size"] for i,off,n in f["slices"])
    if report is not None:
        r=report
        assert r["archive_version"]==9 and r["archive_bytes"]==total
        assert r["unified_selected_wire_bytes"]==total==r["data_bytes"]+r["overhead_bytes"]
        assert r["data_bytes"]==payload and r["manifest_bytes"]==file_bytes
        assert r["chunk_table_bytes"]==object_bytes and r["graph_table_bytes"]==graph_bytes and r["index_bytes"]==cur-start
        assert r["unified_full_writes"]==1 and r["unified_incumbent_finalize_us"]==0
        measured=[x for x in r["unified_layout_candidates"] if x["disposition"] in ("measured","selected")]
        winner=[x for x in measured if x["disposition"]=="selected"]
        assert len(winner)==1 and winner[0]["actual_bytes"]==total
        strict=min(x["actual_bytes"] for x in measured);bp=r["decode_tolerance_bp"]
        assert r["free_strict_archive_bytes"]==strict and total*10000<=strict*(10000+bp)
        if not bp:assert total==strict
    # No payload or private paths embedded in returned test receipts unless caller requests.
    return dict(files=files,objects=objects,graphs=graphs,total=total,payload=payload)
