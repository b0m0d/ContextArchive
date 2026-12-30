"""Native object archive correctness, shared-object evidence, and semantic corruption.
V9 is a single development wire format. No V8 layout or backward compatibility
requirements are inherited. All sources are deterministic opaque synthetic bytes.
"""
import collections
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import zipfile

from unified_search_quality_cli import write_zip_cases, manifests, invoke


def u32(b, p): return struct.unpack_from("<I", b, p)[0]
def u64(b, p): return struct.unpack_from("<Q", b, p)[0]
def put32(b, p, v): struct.pack_into("<I", b, p, v)
def put64(b, p, v): struct.pack_into("<Q", b, p, v)


def crc_table():
    result = []
    for i in range(256):
        for j in range(8):
            i = (i >> 1) ^ (0x82f63b78 if i & 1 else 0)
        result.append(i)
    return result


TABLE = crc_table()


def crc32c(data):
    c = 0xffffffff
    for x in data:
        c = TABLE[(c ^ x) & 255] ^ (c >> 8)
    return c ^ 0xffffffff


def reseal(b):
    """Reseal independent checksum layers so reference validation is exercised."""
    table = 128 + u64(b, 16)
    end = table + u64(b, 24)
    assert end + 4 == len(b)
    put32(b, 40, crc32c(memoryview(b)[table:end]))
    put32(b, 124, crc32c(memoryview(b)[:124]))
    put32(b, end, crc32c(memoryview(b)[:end]))


def read_wire(b):
    """Independent bounded parser of the writer's V9 wire, not CLI JSON."""
    assert b[:8] == b"ACP9OBJ!" and u32(b, 8) == 9
    table = 128 + u64(b, 16)
    end = table + u64(b, 24)
    assert u64(b, 32) == len(b) == end + 4
    assert u32(b, 40) == crc32c(memoryview(b)[table:end])
    assert u32(b, 124) == crc32c(memoryview(b)[:124])
    assert u32(b, end) == crc32c(memoryview(b)[:end])
    p = table

    def number(n):
        nonlocal p
        assert 0 <= p <= end-n
        k = int.from_bytes(b[p:p+n], "little")
        p += n
        return k

    def blob():
        nonlocal p
        n = number(4)
        at = p
        assert 0 <= n <= end-p
        p += n
        return at, bytes(b[at:p])

    def slices():
        count_at = p
        n = number(4)
        assert n <= (end-p) // 20
        vals = []
        for _ in range(n):
            at = p
            vals.append(dict(at=at, object=number(4), offset=number(8), length=number(8)))
        return count_at, vals

    files = []
    for _ in range(number(4)):
        at, path = blob()
        dir_at = p; directory = number(1)
        raw_at = p; raw = number(8)
        mtime = number(8)
        crc_at = p; crc = number(4)
        count_at, refs = slices()
        files.append(dict(path_at=at, path=path, dir_at=dir_at, directory=directory,
                          raw_at=raw_at, raw=raw, crc_at=crc_at, crc=crc,
                          count_at=count_at, refs=refs))
    objects = []
    for i in range(number(4)):
        at = p; kind = number(1)
        raw = number(8); crc = number(4); graph_at = p; graph = number(4)
        offset_at=p; offset=number(8); payload_size_at=p; payload_size=number(8)
        metadata_count_at = p
        metadata = [blob() for _ in range(number(4))]
        count_at, refs = slices()
        objects.append(dict(id=i, at=at, kind=kind, raw=raw, crc=crc, graph_at=graph_at,
                            graph=graph, offset_at=offset_at, offset=offset,
                            payload_size_at=payload_size_at, payload_size=payload_size,
                            metadata_count_at=metadata_count_at, metadata=metadata,
                            count_at=count_at, refs=refs))
    graphs = []
    for i in range(number(4)):
        nodes = []
        for _ in range(number(4)):
            _, name = blob()
            params = [(blob()[1], blob()[1]) for _ in range(number(4))]
            nodes.append((name, params))
        graphs.append(nodes)
    index_at = p
    index = [number(4) for _ in range(number(4))]
    assert p == end
    return dict(files=files, objects=objects, graphs=graphs, index=index, index_at=index_at)


def overlap_bytes(wire):
    """Cross-file exact overlap of logical slices in shared object namespace.
    Solid grouping alone stores disjoint slices, which must not look like dedup.
    Expand concat references if required; patches are not counted as exact reuse.
    """
    files = wire["files"]; objects = wire["objects"]
    intervals = collections.defaultdict(list)

    def resolve(ref, owner, depth=0):
        assert depth <= len(objects)
        obj = objects[ref["object"]]
        lo = ref["offset"]; hi = lo + ref["length"]
        if obj["kind"] == 1:
            cursor = 0
            for child in obj["refs"]:
                start = max(lo, cursor)
                stop = min(hi, cursor + child["length"])
                if stop > start:
                    resolve(dict(object=child["object"], offset=child["offset"]+start-cursor,
                                 length=stop-start), owner, depth+1)
                cursor += child["length"]
        else:
            intervals[ref["object"]].append((lo, hi, owner))
    for owner,file in enumerate(files):
        if not file["directory"]:
            for ref in file["refs"]:
                resolve(ref, owner)
    duplicate = 0
    for refs in intervals.values():
        # Sweep exact range overlap of distinct logical files.
        events = []
        for lo, hi, owner in refs:
            events += [(lo, +1, owner), (hi, -1, owner)]
        owners = collections.Counter(); last = 0
        for pos, delta, owner in sorted(events):
            duplicate += (pos-last) * max(0, len(owners)-1)
            owners[owner] += delta
            if owners[owner] == 0:
                del owners[owner]
            last = pos
    return duplicate


def pack(exe, source, archive, extra=(), mode="balanced"):
    rep = json.loads(invoke(exe, "c", source, "--routes", "unified",
                            "--archive-budget", "auto", "--mature-backend", "--threads","2",
                            "--mode", mode, "--max-ms","175000", "--decode-tolerance-bp","0",
                            "--json", "-o", archive, *extra)[0])
    assert rep["archive_bytes"] == archive.stat().st_size
    test = json.loads(invoke(exe, "test", archive, "--json")[0])
    assert test["ok"] and test["checksum"]
    expected = manifests(source)
    assert test["files"] == rep["files"] == len(expected)
    restore = archive.parent / (archive.stem+"-restore")
    invoke(exe, "d", archive, "-o", restore, "--threads","2")
    actual = {f.relative_to(restore).as_posix(): (f.stat().st_size,
              hashlib.sha256(f.read_bytes()).hexdigest()) for f in restore.rglob("*") if f.is_file()}
    assert actual == expected
    for key in sorted(expected):
        data = invoke(exe, "cat", archive, "--entry", key)[0]
        assert (len(data), hashlib.sha256(data).hexdigest()) == expected[key]
    return rep, read_wire(archive.read_bytes())


def reject(exe, base, original, label, change, seal=True, extract=True):
    b = bytearray(original)
    change(b)
    if seal:
        reseal(b)
    archive = base / (label + ".acp")
    archive.write_bytes(b)
    invoke(exe, "test", archive, ok=False, timeout=20)
    if extract:
        dst = base / (label + "-restore")
        invoke(exe, "d", archive, "-o", dst, ok=False, timeout=20)
        # Invalid references/paths must not silently produce any file outside
        # a new output directory. A special traversal filename is checked below.
        assert not (base / "leak.dat").exists()
    return label


def main():
    exe = Path(sys.argv[1]).resolve()
    assert crc32c(b"123456789") == 0xe3069283
    with tempfile.TemporaryDirectory(prefix="ac-object-wire-") as td:
        base = Path(td)
        pos = base/"case"; pos.mkdir()
        write_zip_cases(pos)
        # Include malformed container input and an empty member; all bytes kept.
        (pos/"bad.zip").write_bytes(b"PK\x03\x04" + random.Random(92).randbytes(2048))
        (pos/"empty").touch()
        (pos/"subdir").mkdir()
        apos = base/"positive.acp"
        rep, wire = pack(exe, pos, apos)
        duplicate = overlap_bytes(wire)
        # A competent solid layout can genuinely beat member sharing on a
        # crossed opaque ZIP collection; do not prescribe the winner. Verify
        # a real measured structural sharing candidate and complete costs.
        feasible=[r for r in rep["unified_layout_candidates"] if r["disposition"] in ("measured","selected")]
        shared=[r for r in feasible if r["name"]=="shared-structured" and r["shared_bytes"]>0]
        assert shared,("shared member layout never measured",rep)
        assert apos.stat().st_size==min(r["actual_bytes"] for r in feasible)
        assert apos.stat().st_size<=min(r["actual_bytes"] for r in shared)
        control = base/"no-pool.acp"
        _, wc = pack(exe, pos, control, ("--no-container-pool",))
        # Pool ablation disables structural boundary discovery, but generic
        # shared-object discovery remains valid. Do not require different wire
        # version or zero sharing in the control.
        assert apos.stat().st_size <= control.stat().st_size, (apos.stat().st_size, control.stat().st_size)
        near = base/"near"; near.mkdir()
        rng = random.Random(60751)
        anchor = rng.randbytes(280000)
        for i in range(4):
            with zipfile.ZipFile(near/f"n{i}.dat", "w", compression=zipfile.ZIP_STORED) as z:
                z.writestr(f"resource-{i}", anchor)
                z.writestr("small", rng.randbytes(4000))
        anear = base/"near.acp"; ac = base/"near-control.acp"
        pack(exe, near, anear); pack(exe, near, ac, ("--no-container-pool",))
        assert anear.stat().st_size <= ac.stat().st_size, (anear.stat().st_size,ac.stat().st_size)
        neg = base/"neg"; neg.mkdir()
        for i in range(3):
            with zipfile.ZipFile(neg/f"n{i}.zip", "w", compression=zipfile.ZIP_STORED) as z:
                z.writestr("same-name.bin", rng.randbytes(262144))
        arneg = base/"negative.acp"; nrep, nwire=pack(exe,neg,arneg)
        # Identical ZIP headers may legitimately share a few bytes; random
        # payloads should not be falsely equated because member names match.
        assert overlap_bytes(nwire)<16384, ("false payload equality", nrep)
        # A distinct proof of actual shared object usage: exact duplicate
        # opaque files with an explicit unit access-amplification constraint.
        # A solid object cannot decode unrelated bytes; an exact alias can
        # satisfy the limit and remove duplicated payload. No filename or
        # codec prescribed, and all candidate layouts still compete.
        exact=base/"exact";exact.mkdir()
        rrng=random.Random(7492);anchor=rrng.randbytes(512*1024)
        (exact/"a.bin").write_bytes(anchor)
        (exact/"b.dat").write_bytes(anchor)
        (exact/"independent.bin").write_bytes(rrng.randbytes(512*1024))
        ae=base/"exact-shared.acp"
        erep,ewire=pack(exe,exact,ae,("--max-access-amplification","1"))
        exact_overlap=overlap_bytes(ewire)
        assert exact_overlap>=len(anchor),("exact shared byte references absent",erep)
        assert erep["unified_selected_access_amplification"]<=1,erep
        b=apos.read_bytes()
        assert all(f["raw"]==sum(r["length"] for r in f["refs"]) for f in wire["files"])
        file=next(f for f in wire["files"] if f["refs"])
        ref=file["refs"][0]; lit=next(o for o in wire["objects"] if o["kind"]==0)
        p0=next(f for f in wire["files"] if f["path"]==b"case/p0.dat")
        p1=next(f for f in wire["files"] if f["path"]==b"case/p1.dat")
        assert len(p0["path"])==len(p1["path"])
        mutations={
            "file-object-oob":lambda x:put32(x,ref["at"],len(wire["objects"])),
            "slice-offset-overflow":lambda x:put64(x,ref["at"]+4,0xffffffffffffffff),
            "slice-length-overflow":lambda x:put64(x,ref["at"]+12,0xffffffffffffffff),
            "slice-length-zero":lambda x:put64(x,ref["at"]+12,0),
            "slice-count-overflow":lambda x:put32(x,file["count_at"],0xffffffff),
            "file-size-mismatch":lambda x:put64(x,file["raw_at"],file["raw"]+1),
            "file-crc":lambda x:put32(x,file["crc_at"],file["crc"] ^ 1),
            "object-kind-unknown":lambda x:x.__setitem__(lit["at"],255),
            "object-graph-oob":lambda x:put32(x,lit["graph_at"],len(wire["graphs"])),
            "payload-offset-oob":lambda x:put64(x,lit["offset_at"],0xffffffffffffffff),
            "payload-size-oob":lambda x:put64(x,lit["payload_size_at"],0xffffffffffffffff),
            "metadata-count-overflow":lambda x:put32(x,lit["metadata_count_at"],0xffffffff),
            "object-ref-count-overflow":lambda x:put32(x,lit["count_at"],0xffffffff),
            "unknown-version":lambda x:put32(x,8,0xffffffff),
            "traversal":lambda x:x.__setitem__(slice(p0["path_at"],p0["path_at"]+len(p0["path"])),b"../leak.dat"),
            "duplicate-path":lambda x:x.__setitem__(slice(p1["path_at"],p1["path_at"]+len(p1["path"])),p0["path"]),
            "duplicate-index":lambda x:put32(x,wire["index_at"]+8,wire["index"][0]),
        }
        dep=next((o for o in wire["objects"] if o["refs"]),None)
        if dep:
            dr=dep["refs"][0]
            mutations["object-self-reference"]=lambda x:put32(x,dr["at"],dep["id"])
            mutations["object-forward-reference"]=lambda x:put32(x,dr["at"],len(wire["objects"]))
        rejects=[reject(exe,base,b,name,fn) for name,fn in mutations.items()]
        rejects.append(reject(exe,base,b,"truncated",lambda x:x.__delitem__(slice(len(x)-11,len(x))),False))
        rejects.append(reject(exe,base,b,"archive-crc",lambda x:x.__setitem__(-1,x[-1]^1),False,False))
        # A second literal payload overlapping the first is invalid even if all
        # outer checksums have been recomputed.
        lits=[o for o in wire["objects"] if o["kind"]==0 and o["payload_size"]>0]
        if len(lits)>1:
            rejects.append(reject(exe,base,b,"overlap-payload",
                         lambda x:put64(x,lits[1]["offset_at"],lits[0]["offset"])))
        # A native fixture deliberately exercises actual concat/patch dependencies
        # even when the chosen greedy layout encodes only literal objects.
        unit_fixture = base/"dependency-fixture"
        fixture = None
        if len(sys.argv) > 2:
            fixture_exe = Path(sys.argv[2]).resolve()
            subprocess.run([str(fixture_exe), str(unit_fixture)], check=True,
                           capture_output=True, timeout=20)
            fixture = unit_fixture/"object.acp"
        else:
            existing = Path(__file__).resolve().parents[2]/"build/object-format-unit-20261228/fixture/object.acp"
            if existing.is_file():
                fixture = existing
        dependency_fixture_checked = fixture is not None
        if fixture:
            fb=fixture.read_bytes()
            fw=read_wire(fb)
            invoke(exe,"test",fixture)
            assert invoke(exe,"cat",fixture,"--entry","tree/a.bin")[0]==b"ABCDEF"
            assert invoke(exe,"cat",fixture,"--entry","tree/b.bin")[0]==b"BCEF"
            assert invoke(exe,"cat",fixture,"--entry","tree/c.bin")[0]==b"BXEFG"
            op=next(o for o in fw["objects"] if o["kind"]==1)
            dr=op["refs"][0]
            for label, object_id in (("fixture-self",op["id"]),("fixture-forward",op["id"]+1)):
                rejects.append(reject(exe,base,fb,label,
                               lambda x,id=object_id:put32(x,dr["at"],id)))
            rejects.append(reject(exe,base,fb,"fixture-dangling",lambda x:put32(x,dr["at"],len(fw["objects"]))))
            rejects.append(reject(exe,base,fb,"fixture-overflow",lambda x:put64(x,dr["at"]+4,0xffffffffffffffff)))
        else:
            # The independent C++ format-unit test still owns dependency cases;
            # report explicitly that this CLI suite did not exercise them.
            print("NOTE: dependency fixture unavailable to CLI suite",flush=True)
        print(json.dumps(dict(positive=apos.stat().st_size, control=control.stat().st_size,
              selected_member_shared_bytes=duplicate, measured_member_shared_bytes=shared[0]["shared_bytes"],
              exact_constraint_shared_bytes=exact_overlap, control_shared_bytes=overlap_bytes(wc),
              objects=len(wire["objects"]), negative_shared_bytes=overlap_bytes(nwire),
              dependency_object_present=dep is not None, dependency_fixture_checked=dependency_fixture_checked, rejects=rejects)))
if __name__ == "__main__":
    main()
