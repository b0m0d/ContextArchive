"""Course P1 end-to-end checks: exact dedup, delta reuse, MST order and solid clustering.

Invoke from the repository root (CTest does this automatically):

    python -B engine/tests/course_p1.py build/course-native-v1/acompress.exe

Every scenario runs the real engine, writes a real ACP archive, calls the native
`test` command, extracts it and compares every restored byte.  All runs use an
explicit course search budget; the trace is checked to prove the budget was not
exceeded and the DP never crossed its span / byte caps.  Fixtures are generated
deterministically; no file from the user's workspace is read.
"""
import hashlib
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

DEPTH = 1
WIDTH = 2
MAX_EXPANSIONS = 8
MAX_PROBES = 8
PROBE_BYTES = 16384
SPAN = 4
PENALTY = 0.2


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tree(path):
    """Byte-exact snapshot of a directory tree (directories are entries too)."""
    return {p.relative_to(path).as_posix(): None if p.is_dir() else p.read_bytes()
            for p in path.rglob("*")}


def raw_bytes(path):
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def run(exe, *args):
    argv = [str(exe), *map(str, args)]
    done = subprocess.run(argv, capture_output=True, timeout=180)
    if done.returncode != 0:
        raise AssertionError("command failed (%s): %s\nstdout: %s\nstderr: %s" % (
            done.returncode, argv, done.stdout.decode("utf-8", "replace")[-2000:],
            done.stderr.decode("utf-8", "replace")[-2000:]))
    return done.stdout.decode("utf-8", "replace")


def trace_events(path):
    events = [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]
    assert events, "course trace is empty"
    seq = [event["seq"] for event in events]
    assert seq == sorted(set(seq)), "trace seq must be strictly increasing"
    return events


def check_budget(events):
    """Hard limits configured on the CLI must hold for every real compression call."""
    selected = [e for e in events if e.get("stage") == "search" and e.get("kind") == "selected"]
    assert selected, "no selected search events"
    worst = {"expanded": 0, "probes": 0, "probe_bytes": 0}
    for event in selected:
        m = event["metrics"]
        assert type(m["expanded"]) is int and 0 <= m["expanded"] <= MAX_EXPANSIONS, m
        assert type(m["probes"]) is int and 0 <= m["probes"] <= MAX_PROBES, m
        assert type(m["probe_bytes"]) is int and 0 <= m["probe_bytes"] <= PROBE_BYTES, m
        for key in worst:
            worst[key] = max(worst[key], m[key])
    # The budget must be exercised, not ignored: at least one transform was expanded.
    assert worst["expanded"] > 0, ("search never expanded a transform", worst)
    dp_selected = [e for e in events if e.get("stage") == "dp" and e.get("selected")]
    for event in dp_selected:
        i, j = event["i"], event["j"]
        assert 0 <= i < j and j - i <= SPAN, ("DP span exceeded", event)
    return worst


def scenario(exe, root, name, source, extra, budget=None):
    archive = root / (name + ".acp")
    trace = root / (name + ".jsonl")
    restored = root / (name + "-out")
    args = ["research-compress", source, "--course-search", "beam",
            "--course-depth", str(DEPTH), "--course-width", str(WIDTH),
            "--course-max-expansions", str(MAX_EXPANSIONS),
            "--course-max-probes", str(MAX_PROBES),
            "--course-probe-bytes", str(PROBE_BYTES),
            "--course-span", str(SPAN), "--course-penalty", str(PENALTY),
            "--course-trace", trace, *extra, "--json", "-o", archive]
    if budget is not None:
        args += ["--max-bytes", str(budget)]
    report = json.loads(run(exe, *args).strip().splitlines()[-1])
    assert report["archive_bytes"] == archive.stat().st_size, (name, report["archive_bytes"])
    assert report["raw_bytes"] == raw_bytes(source), name
    if budget is not None:
        assert report["archive_bytes"] <= budget, (name, report["archive_bytes"], budget)
    checked = json.loads(run(exe, "test", archive, "--json"))
    assert checked["ok"] is True and checked["checksum"] is True, (name, checked)
    run(exe, "d", archive, "-o", restored)
    assert tree(restored / source.name) == tree(source), name + ": restored tree differs"
    events = trace_events(trace)
    worst = check_budget(events)
    info = json.loads(run(exe, "info", archive, "--json"))
    return {"name": name, "archive": archive, "report": report, "events": events,
            "info": info, "worst": worst, "scopes": sorted({e["scope"] for e in events
                                                            if e.get("stage") == "dp"})}


def block_order(events):
    """Selected block order from the trace (block_key = sha256 of the raw block)."""
    order = []
    for event in events:
        if event.get("stage") == "search" and event.get("kind") == "selected":
            key = event["block_key"]
            if not order or order[-1] != key:
                order.append(key)
    return order


def contiguous(order, keys):
    positions = [i for i, key in enumerate(order) if key in keys]
    return bool(positions) and max(positions) - min(positions) + 1 == len(positions)


def fixture_dedup(root):
    d = root / "dedup"
    d.mkdir()
    body = (b"course-p1-exact-row=%06d;alpha=beta;gamma=delta;payload=0123456789abcdef\n" * 2000)[:80 * 1024]
    (d / "copy-a.txt").write_bytes(body)
    (d / "copy-b.txt").write_bytes(body)
    (d / "other.bin").write_bytes(random.Random(11).randbytes(80 * 1024))
    return d


def fixture_similar(root):
    d = root / "similar"
    d.mkdir()
    base = (b"course-p1-near-row=%06d;alpha=beta;gamma=delta;adaptive-compress\n" * 2000)[:84 * 1024]
    (d / "rev-a.txt").write_bytes(base)
    near = base[:30 * 1024] + b"INSERTED-REVISION-MARKER; extra adaptive payload\n" + base[30 * 1024:]
    (d / "rev-b.txt").write_bytes(near)
    (d / "other.bin").write_bytes(random.Random(12).randbytes(84 * 1024))
    return d


def fixture_mst(root):
    d = root / "mst"
    d.mkdir()
    common = b"course-p1-mst-common: alpha bravo charlie delta echo foxtrot golf hotel\n" * 1500
    for i, name in enumerate(["a", "c", "e"]):
        (d / (name + ".txt")).write_bytes(common[:70 * 1024] + bytes([65 + i]) * 200)
    rng = random.Random(13)
    (d / "b.bin").write_bytes(rng.randbytes(70 * 1024))
    (d / "d.bin").write_bytes(rng.randbytes(70 * 1024))
    return d


def fixture_solid(root):
    d = root / "solid"
    d.mkdir()
    rng = random.Random(14)
    fam0 = (b"course-p1-solid family-zero alpha bravo charlie delta echo foxtrot golf hotel " * 400)[:22000]
    fam1 = b"course-p1-solid family-one \x00\x01\x02 " + rng.randbytes(23000)
    for i, fam in enumerate([0, 1, 0, 1, 0, 1]):
        base = fam0 if fam == 0 else fam1
        (d / ("f%d-fam%d.dat" % (i, fam))).write_bytes(base + ("\nrev=%d unique-tail-marker\n" % i).encode())
    # A >64 KiB normal file so the same run also produces region-scope DP events.
    (d / "big-region.dat").write_bytes((b"course-p1-region " + bytes(range(256)) * 4) * 140)
    return d


def fixture_mixed(root):
    d = root / "mixed"
    d.mkdir()
    rng = random.Random(15)
    exact = (b"course-p1-mixed-exact-row=%06d;alpha=beta;gamma=delta;0123456789abcdef\n" * 2000)[:76 * 1024]
    (d / "dup-a.txt").write_bytes(exact)
    (d / "dup-b.txt").write_bytes(exact)
    base = (b"course-p1-mixed-near-row=%06d;alpha=beta;gamma=delta;adaptive-compress\n" * 2000)[:80 * 1024]
    (d / "rev-a.txt").write_bytes(base)
    (d / "rev-b.txt").write_bytes(base[:28 * 1024] + b"INSERTED-REVISION-MARKER; extra adaptive payload\n" + base[28 * 1024:])
    common = b"course-p1-mixed-mst-common: alpha bravo charlie delta echo foxtrot golf hotel\n" * 1500
    (d / "m1.txt").write_bytes(common[:70 * 1024])
    (d / "m2.txt").write_bytes(common[:70 * 1024] + b"end2")
    (d / "rnd.bin").write_bytes(rng.randbytes(70 * 1024))
    fam0 = (b"course-p1-mixed solid family-zero alpha bravo charlie delta echo foxtrot golf hotel " * 400)[:20000]
    fam1 = b"course-p1-mixed solid family-one \x00\x01\x02 " + rng.randbytes(21000)
    for i, fam in enumerate([0, 1, 0, 1, 0, 1]):
        base = fam0 if fam == 0 else fam1
        (d / ("s%d-fam%d.dat" % (i, fam))).write_bytes(base + ("\nrev=%d unique-tail-marker\n" % i).encode())
    return d


def main(binary):
    exe = Path(binary).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ac-course-p1-") as tmp:
        root = Path(tmp)
        summary = {}

        # 1) Exact dedup: two identical >64 KiB files become one exact reference.
        dedup = fixture_dedup(root)
        off = scenario(exe, root, "dedup-off", dedup, [], budget=raw_bytes(dedup))
        on = scenario(exe, root, "dedup-on", dedup, ["--dedup"], budget=raw_bytes(dedup))
        assert off["report"]["dedup_chunks"] == 0, off["report"]
        assert on["report"]["dedup_chunks"] >= 1, on["report"]
        assert on["report"]["unique_chunks"] + on["report"]["dedup_chunks"] == on["report"]["chunks"]
        assert on["report"]["archive_bytes"] < off["report"]["archive_bytes"], (on["report"], off["report"])
        summary["dedup"] = {k: on["report"][k] for k in
                            ("raw_bytes", "archive_bytes", "chunks", "unique_chunks", "dedup_chunks")}
        summary["dedup"]["baseline_archive_bytes"] = off["report"]["archive_bytes"]

        # 2) Delta / patch reuse: a >64 KiB revision pair yields delta_chunks.
        similar = fixture_similar(root)
        off = scenario(exe, root, "similar-off", similar, [], budget=raw_bytes(similar))
        on = scenario(exe, root, "similar-on", similar, ["--similar"], budget=raw_bytes(similar))
        assert off["report"]["delta_chunks"] == 0, off["report"]
        assert on["report"]["delta_chunks"] >= 1, on["report"]
        assert on["report"]["dedup_chunks"] == 0, on["report"]
        assert on["report"]["archive_bytes"] < off["report"]["archive_bytes"], (on["report"], off["report"])
        summary["similar"] = {k: on["report"][k] for k in
                              ("raw_bytes", "archive_bytes", "chunks", "delta_chunks")}
        summary["similar"]["baseline_archive_bytes"] = off["report"]["archive_bytes"]

        # 3) MST similarity order: related files become adjacent, edges are recorded.
        mst = fixture_mst(root)
        files = sorted(p for p in mst.iterdir() if p.is_file())
        assert len(files) == 5
        reference = [sha(p.read_bytes()) for p in files]
        off = scenario(exe, root, "mst-off", mst, [], budget=raw_bytes(mst))
        on = scenario(exe, root, "mst-on", mst, ["--mst"], budget=raw_bytes(mst))
        assert off["report"]["mst_edges"] == 0, off["report"]
        assert on["report"]["mst_edges"] == len(files) - 1, on["report"]
        assert block_order(off["events"]) == reference, (block_order(off["events"]), reference)
        ordered = block_order(on["events"])
        assert ordered != reference, "MST did not change the physical order"
        assert sorted(ordered) == sorted(reference)
        related = {sha((mst / (name + ".txt")).read_bytes()) for name in "ace"}
        assert not contiguous(reference, related)
        assert contiguous(ordered, related), ("related files are not adjacent after MST", ordered)
        assert sha(off["archive"].read_bytes()) != sha(on["archive"].read_bytes())
        summary["mst"] = {k: on["report"][k] for k in ("raw_bytes", "archive_bytes", "chunks", "mst_edges")}
        summary["mst"]["order_before"] = [p.name for p in files]
        summary["mst"]["order_after"] = [next(p.name for p in files if sha(p.read_bytes()) == key) for key in ordered]

        # 4) Solid clustering composes with course partition DP.  Interleaved
        #    near-identical families are re-ordered into two clusters and the
        #    solid DP keeps cluster boundaries hard; both DP scopes are traced.
        solid = fixture_solid(root)
        plain = scenario(exe, root, "solid-plain", solid, ["--course-partition"], budget=raw_bytes(solid))
        clustered = scenario(exe, root, "solid-cluster", solid,
                             ["--course-partition", "--solid-cluster"], budget=raw_bytes(solid))
        assert plain["report"]["solid_groups"] == 2 and clustered["report"]["solid_groups"] == 2
        assert clustered["report"]["solid_files"] == 6, clustered["report"]
        assert clustered["report"]["solid_spans"] > 0, clustered["report"]
        assert clustered["report"]["archive_bytes"] < plain["report"]["archive_bytes"], (clustered["report"], plain["report"])
        plain_groups = [[Path(member).name for member in group["members"]] for group in plain["info"]["solid_groups"]]
        clustered_groups = [[Path(member).name for member in group["members"]] for group in clustered["info"]["solid_groups"]]
        expected = [["f0-fam0.dat", "f2-fam0.dat", "f4-fam0.dat"],
                    ["f1-fam1.dat", "f3-fam1.dat", "f5-fam1.dat"]]
        assert clustered_groups == expected, clustered_groups
        assert clustered_groups != plain_groups, (clustered_groups, plain_groups)
        for group in clustered["info"]["solid_groups"]:
            assert group["raw_bytes"] <= (1 << 20), group
        assert clustered["scopes"] == ["region", "solid"], clustered["scopes"]
        for scope in ("region", "solid"):
            assert any(e.get("stage") == "dp" and e.get("scope") == scope and e.get("selected")
                       for e in clustered["events"]), scope
        summary["solid_cluster"] = {k: clustered["report"][k] for k in
                                    ("raw_bytes", "archive_bytes", "chunks", "solid_groups",
                                     "solid_files", "solid_spans")}
        summary["solid_cluster"]["groups"] = clustered_groups
        summary["solid_cluster"]["baseline_groups"] = plain_groups
        summary["solid_cluster"]["baseline_archive_bytes"] = plain["report"]["archive_bytes"]

        # 5) All P1 switches and course partition together, under an explicit
        #    archive-byte budget (raw total) and the search/DP budgets above.
        mixed = fixture_mixed(root)
        combined = scenario(exe, root, "combined", mixed,
                            ["--course-partition", "--mst", "--solid-cluster", "--dedup", "--similar"],
                            budget=raw_bytes(mixed))
        rep = combined["report"]
        assert rep["dedup_chunks"] >= 1, rep
        assert rep["delta_chunks"] >= 1, rep
        assert rep["mst_edges"] >= 1, rep
        assert rep["solid_groups"] == 2 and rep["solid_files"] == 6, rep
        assert rep["solid_spans"] > 0, rep
        assert combined["scopes"] == ["region", "solid"], combined["scopes"]
        assert rep["archive_bytes"] <= raw_bytes(mixed), rep
        summary["combined"] = {k: rep[k] for k in
                               ("raw_bytes", "archive_bytes", "chunks", "unique_chunks",
                                "dedup_chunks", "delta_chunks", "mst_edges", "solid_groups",
                                "solid_files", "solid_spans")}
        summary["combined"]["scopes"] = combined["scopes"]

        worst = {name: item["worst"] for name, item in
                 (("dedup", on), ("similar", on), ("mst", on), ("solid_cluster", clustered), ("combined", combined))}
        summary["budget"] = {"depth": DEPTH, "width": WIDTH, "max_expansions": MAX_EXPANSIONS,
                             "max_probes": MAX_PROBES, "probe_bytes": PROBE_BYTES,
                             "span": SPAN, "penalty": PENALTY, "worst_selected_metrics": worst}
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        print("course P1 PASS: dedup/similar/MST/solid-cluster/combined all test+extract byte-exact within budget")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: course_p1.py EXE")
    main(sys.argv[1])
