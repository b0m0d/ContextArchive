"""Unified search CLI acceptance. Deterministic independent generators, no local data.
Run --suite profiles, boundary, or all. The old throughput shortcut is forbidden:
all nonempty workloads must expose registered_actions_shared/unified_constraints.
Tests assert observed candidate availability, complete archive bytes, and raw recovery;
not a specific codec, fixed frame size, or exact historical route.
"""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import time
import zipfile

COMMON = ["--routes", "unified", "--mature-backend", "--archive-budget", "auto",
          "--decode-tolerance-bp", "0", "--threads", "4", "--max-ms", "175000"]


def invoke(exe, *args, ok=True, timeout=181):
    start = time.monotonic()
    p = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=timeout)
    elapsed = time.monotonic() - start
    if ok != (p.returncode == 0):
        raise AssertionError((args, p.returncode, p.stderr[-1500:], p.stdout[-1500:]))
    return p.stdout, elapsed


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def manifests(path):
    if path.is_file():
        return {path.name: (path.stat().st_size, sha(path))}
    return {f.relative_to(path.parent).as_posix(): (f.stat().st_size, sha(f))
            for f in sorted(path.rglob("*")) if f.is_file()}


def traces(path):
    # Streaming read avoids loading a many-file trace all at once.
    with path.open(encoding="utf-8-sig") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def stop_fields(row):
    return dict(part.split("=", 1) for part in str(row.get("stop_reason", "")).split(";")
                if "=" in part)


def graph_stats(trace):
    total = collections.Counter()
    candidate_space = set()
    dispositions = collections.Counter()
    selected = []
    normalized = []
    for row in traces(trace):
        if not str(row.get("decision", "")).startswith("dynamic_graph:"):
            continue
        x = stop_fields(row)
        assert x.get("resource_policy") == "unified_constraints", ("non-unified", row)
        assert x.get("candidate_space") == "registered_actions_shared", ("registry unavailable", row)
        candidate_space.add(x["candidate_space"])
        total["rows"] += 1
        for k in ("generated", "expanded_layers", "full_attempts", "transforms_full_ok",
                  "budget_encode_us", "budget_spent_us", "budget_refused",
                  "budget_remaining_us", "root_catalogue_actions"):
            assert k in x, (k, row)
            n = int(x[k])
            assert n >= 0, (k, row)
            total[k] += n
        assert int(x["budget_remaining_us"]) == max(0,int(x["budget_encode_us"])-int(x["budget_spent_us"])), x
        for k in ("complete_encodes","nonwinning_inverse_not_purchased","prediction_feedback_observations",
                  "predicted_trials_not_purchased","exploration_full_trials","full_node_memo_hits",
                  "root_partition_memo_hits","graph_compile_hits"):
            if k in x:
                n=int(x[k]);assert n>=0,(k,x)
                total[k]+=n
        if "nonwinning_inverse_not_purchased" in x:
            assert int(x["nonwinning_inverse_not_purchased"])<=int(x["complete_encodes"]), x
        measured=[c for c in row.get("candidates",[]) if c["disposition"] in
                  ("selected_backend","selected_transform","whole_backend","whole_transform")]
        winner=[c for c in measured if c["disposition"].startswith("selected_")]
        assert len(winner)==1 and all(c["full_bytes"]>0 for c in measured), row
        assert winner[0]["full_bytes"] == int(x["best_measured_bytes"]) == min(c["full_bytes"] for c in measured), row
        for c in row.get("candidates", []):
            dispositions[c["disposition"]] += 1
            assert c.get("reason"), c
            assert str(c["disposition"]) not in ("pool", "pending", "validated"), c
            chain=c["chain"]
            if c["disposition"] in ("whole_transform","selected_transform") and (
                 "join:" in chain or "dag.v1" in chain or chain.count("->")>=2):
                assert c["full_bytes"]>0,c
                if "inverse_check=passed" in c["reason"]:
                    total["measured_complex"]+=1
                else:
                    # Reused exact-object incumbent was already inverse verified
                    # by the caller. Count separately from new complete trials.
                    assert c["disposition"]=="selected_transform" and "caller verified exact object" in c["reason"],c
                    total["reused_verified_complex"]+=1
            if c["disposition"].startswith("selected_"):
                assert c["full_bytes"] > 0, c
                selected.append(chain)
            if c.get("normalized_state"):
                normalized.append(c["normalized_state"])
    assert total["rows"] > 0 and candidate_space, ("no graph decisions", trace)
    assert total["generated"] > 0 and total["expanded_layers"] > 0, (trace, total)
    # Full remeasure count is allowed to be zero on one object, but the archive
    # must show at least one actual trial across this strong positive collection.
    assert selected, (trace, total)
    return {"candidate_space": sorted(candidate_space), "counts": dict(total),
            "dispositions": dict(dispositions), "selected": selected,
            "normalized_states_observed": len(normalized)}


def pack(exe, root, label, source, mode="balanced", extra=(), verify=True, cat=(), common=COMMON):
    arc = root / (label + ".acp")
    trace = root / (label + ".jsonl")
    before = manifests(source)
    profile = ("--mode",mode) if mode else ()
    out, elapsed = invoke(exe, "c", source, *profile, *common,
                          "--route-trace", trace, "--json", "-o", arc, *extra)
    rep = json.loads(out)
    actual = arc.stat().st_size
    assert rep["archive_bytes"] == actual, ("archive cost vs bytes", rep, actual)
    assert elapsed <= 180, ("wall deadline", label, elapsed)
    assert rep["files"] == len(before), ("member count", label, rep["files"], len(before))
    assert rep["raw_bytes"] == sum(n for n, _ in before.values()), ("raw count", label)
    info = json.loads(invoke(exe, "info", arc, "--json")[0])
    tested = json.loads(invoke(exe, "test", arc, "--json")[0])
    assert tested["ok"] and tested["checksum"], (label, tested)
    assert tested["files"] == len(before)
    stats = graph_stats(trace)
    assert stats["counts"]["full_attempts"] >= stats["counts"]["transforms_full_ok"]
    # Verify measured whole-plan selection and exact serialized cost. Candidate
    # payload sizes are not archive bytes, and budget-refused rows cannot win.
    assert rep["archive_budget_decision"] == "unified-resource-search", rep
    assert rep["unified_selected_wire_bytes"] == actual, rep
    rows = rep["unified_layout_candidates"]
    ledger = rep["unified_layout_diagnostics"]
    families = {s.split(":",1)[0] for s in ledger}
    assert families >= {"independent","solid","similarity","shared","shared-structured"}, ledger
    assert not any("explicit control disabled" in x for x in ledger), ledger
    chosen = [r for r in rows if r["disposition"]=="selected"]
    measured = [r for r in rows if r["disposition"] in ("selected","measured")]
    assert len(chosen)==1 and chosen[0]["actual_bytes"]==actual, rows
    bmin=min(r["actual_bytes"] for r in measured)
    if "unified_pareto_candidates" in rep:
        # Whole-wire objective, never estimated payload. A default or explicit
        # tolerance may prefer a faster inverse only inside the strict size band.
        # Our successful CLI fixtures do not set a max-bytes/ratio ceiling.
        assert rep["free_strict_archive_bytes"]==bmin,rows
        bp=min(100,int(rep["decode_tolerance_bp"]))
        ceiling=bmin+bmin*bp//10000
        admissible=[r for r in measured if r["actual_bytes"]<=ceiling]
        expected=min((r["decode_us"],r["actual_bytes"]) for r in admissible)
        assert (chosen[0]["decode_us"],actual)==expected and actual<=ceiling,rows
        assert rep["unified_pareto_candidates"]>=1,rep
        budget=rep.get("unified_decode_budget_us",0)
        if budget: assert chosen[0]["decode_us"]<=budget,rep
    else:
        assert bmin==actual,rows
    assert all(r.get("reason") for r in rows if "refused" in r["disposition"]), rows
    if "unified_cache_peak_bytes" in rep:
        assert 0<=rep["unified_cache_peak_bytes"]<=rep["unified_memory_budget"],rep
    archive_graphs = sorted({g["chain"] for g in info["graphs"]})
    decode_elapsed = None
    if verify:
        dst = root / (label + "-restore")
        _, decode_elapsed = invoke(exe, "d", arc, "-o", dst, "--threads", "4")
        recovered = {p.relative_to(dst).as_posix(): (p.stat().st_size, sha(p))
                     for p in sorted(dst.rglob("*")) if p.is_file()}
        assert recovered == before, (label, len(recovered), len(before))
        # No recursive delete outside TemporaryDirectory; the test owns this
        # fresh recovery tree and leaves it to the context cleanup.
    for key in cat:
        raw, _ = invoke(exe, "cat", arc, "--entry", key)
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == before[key], (label, key)
    assert manifests(source) == before, ("source changed", label)
    # Print compact machine-readable receipts, not source data or host paths.
    receipt = {"label": label, "mode": mode, "archive_bytes": actual,
               "input_bytes": sum(n for n, _ in before.values()), "files": len(before),
               "compress_seconds": elapsed, "decode_seconds": decode_elapsed,
               "sha_verified": len(before) if verify else 0, "cat_verified": len(cat),
               "graph_stats": {k: v for k, v in stats.items() if k != "selected"},
               "selected_graphs": sorted(set(stats["selected"])),
               "archive_graphs": archive_graphs,
               "layout_families": sorted(families), "layout_ledger": ledger,
               "layout": rows,
               "layout_winner": rep["unified_layout_winner"],
               "object_cache": {k:rep.get(k) for k in ("unified_cache_hits","unified_cache_reused_raw","unified_cache_peak_bytes")},
               "archive_budget_decision": rep.get("archive_budget_decision")}
    print(json.dumps(receipt, sort_keys=True), flush=True)
    return receipt, rep, info, arc


def write_zip_cases(root, count=6):
    rng = random.Random(709258)
    atoms = [rng.randbytes(192 * 1024) for _ in range(6)]
    # Crossed positions and names, so ordinary whole-file dedup cannot explain
    # the gain. Stored members approximate already encoded opaque media.
    orders = ((0, 1, 2), (3, 0, 4), (1, 4, 5), (2, 5, 3), (5, 0, 2), (4, 3, 1))
    for i in range(count):
        with zipfile.ZipFile(root / f"p{i}.dat", "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("unique.bin", rng.randbytes(96 * 1024))
            for j, k in enumerate(orders[i % len(orders)]):
                z.writestr(f"resource-{i}-{j}.bin", atoms[k])
            z.writestr("tail.bin", rng.randbytes(96 * 1024))


def write_profile_fixture(root):
    root.mkdir()
    rng = random.Random(819245)
    # Separate generators test representation choices, not classifier labels.
    (root / "counter.bin").write_bytes(b"".join(
        struct.pack("<I", 90001 + i * i * 3) for i in range(6000)))
    (root / "sensor.dat").write_bytes(b"".join(
        struct.pack("<IBBH", 100000 + 3 * i, i // 511 % 3,
                    rng.randrange(256), i // 31) for i in range(12000)))
    (root / "table.opaque").write_bytes(b"ts,id,zone,temp,kind,flag\n" + b"".join(
        f"{1700000000+i},{i%741:04d},{i//101%9},{(i*13)%97:02d}.5,{i//111%4},{i%3}\n".encode()
        for i in range(4000)))
    (root / "random.csv").write_bytes(rng.randbytes(512 * 1024))
    (root / "plain-duplicate.jpeg").write_bytes((root / "sensor.dat").read_bytes())
    (root / "empty").touch()
    # Complete ZIP with compressible structural DEFLATE records, disguised.
    with zipfile.ZipFile(root / "framed.raw", "w") as z:
        for i in range(24):
            body = b"<doc>" + b"".join(
                b'<rec id="%04d" zone="%d">structured value</rec>' % (j, i%7)
                for j in range(250)) + b"</doc>"
            z.writestr(f"records/{i}.xml", body, compress_type=zipfile.ZIP_DEFLATED)
    (root / "malformed.zip").write_bytes(b"PK\x03\x04" + rng.randbytes(3000))
    write_zip_cases(root)


def test_profiles(exe, root):
    source = root / "mixed"
    write_profile_fixture(source)
    receipts = []
    for mode in ("fast", "balanced", "extreme"):
        receipt, _pareto_report, _, _ = pack(exe, root, "profile-" + mode, source, mode,
                                cat=("mixed/table.opaque", "mixed/p3.dat", "mixed/empty"))
        receipts.append(receipt)
    assert len({tuple(r["graph_stats"]["candidate_space"]) for r in receipts}) == 1
    assert len({tuple(r["layout_families"]) for r in receipts}) == 1
    # Monotonicity is an acceptance property when all hard constraints are
    # identical; no specific per-profile graph is prescribed.
    sizes = [r["archive_bytes"] for r in receipts]
    assert sizes == sorted(sizes, reverse=True), ("budget did not retain incumbent", sizes)
    fast = receipts[0]
    assert fast["graph_stats"]["counts"]["full_attempts"] > 0, fast
    # Dominant across-file sharing can legitimately beat multistream graphs
    # on the mixed directory. Prove real complex candidate reachability on
    # separate deterministic structured input; require actual complete inverse
    # validation, not merely a registry label OR a preordained winning route.
    for label in ("one.raw", "two.csv"):
        (root / label).write_bytes((source / "table.opaque").read_bytes())
    aa, _, _, _ = pack(exe, root, "alias-one", root / "one.raw", "fast")
    bb, _, _, _ = pack(exe, root, "alias-two", root / "two.csv", "fast")
    assert aa["graph_stats"]["candidate_space"] == bb["graph_stats"]["candidate_space"]
    assert aa["graph_stats"]["counts"]["root_catalogue_actions"] == bb["graph_stats"]["counts"]["root_catalogue_actions"],(aa,bb)
    assert aa["archive_graphs"] == bb["archive_graphs"], (aa, bb)
    # The alias pair tests suffix invariance, not compulsory graph depth on a
    # particular input. The complete Fast positive collection must contain a
    # genuinely inverse-verified complex graph candidate; a shallower graph
    # on the alias pair is legal if the measured objective/constraints prefer it.
    assert sum(r["graph_stats"]["counts"].get("measured_complex",0)
               for r in (fast,aa,bb))>0, ("fast complex candidates unmeasured on positive collection",fast,aa,bb)
    # Bare user CLI, without experimental flags or explicit profile, must enter
    # exactly the same unified search; the route-trace flag is observation only.
    default, _, _, default_archive = pack(exe,root,"bare-default",root/"one.raw",mode=None,
        common=("--max-ms","175000","--threads","1"))
    with default_archive.open("rb") as stream:
        assert stream.read(8)==b"ACP9OBJ!"
    assert default["layout_families"]==fast["layout_families"]
    test_resource_constraints(exe,root,source=source)
    # On the new Pareto-capable engine, verify an actual nonzero whole-archive
    # decoding tolerance against all measured feasible plans (never force one
    # winning codec). The earlier strict profile matrix remains separate.
    if "unified_pareto_candidates" in _pareto_report:
        pack(exe,root,"whole-wire-decode-1pct",source,"balanced",
             extra=("--decode-tolerance-bp","100","--auto-decode-multiplier","0"),
             cat=("mixed/p3.dat",))
    return receipts


def test_resource_constraints(exe, root, source=None):
    if source is None:
        source=root/"mixed"
        write_profile_fixture(source)
        (root/"one.raw").write_bytes((source/"table.opaque").read_bytes())
    # Tiny hard deadline cannot clobber an existing destination or publish a
    # partial archive. This checks --force transactional behavior as well.
    absent = root / "deadline-missing.acp"
    old = root / "deadline-existing.acp"
    old.write_bytes(b"previous result")
    for target, extra in ((absent, []), (old, ["--force"])):
        invoke(exe, "c", source, "--mode", "extreme", *extra,
               "--max-ms", "1", "-o", target, ok=False, timeout=15)
    assert not absent.exists() and old.read_bytes() == b"previous result"
    for label, flags in (("bytes-impossible",["--max-bytes","1"]),
                         ("invalid-ratio",["--max-ratio","nan"]),
                         ("access-impossible",["--max-access-bytes","1"])):
        forbidden=root/(label+".acp")
        invoke(exe,"c",source,"--mode","balanced",*flags,"-o",forbidden,
               ok=False,timeout=20)
        assert not forbidden.exists()
    # A feasible explicit memory limit must not erase graph availability.
    constrained, crep, _, _ = pack(exe, root, "memory-bound", root/"one.raw",
                                     extra=("--memory","128M"))
    assert constrained["graph_stats"]["counts"]["generated"]>0
    assert constrained["archive_bytes"]>0 and crep["unified_memory_budget"] == 128 << 20
    # Access and decode constraints govern the same layout candidates; they
    # should reject infeasible *plans*, not silently disable family discovery.
    access, arep, _, _ = pack(exe,root,"access-bound",source,
        extra=("--max-access-bytes","2M","--max-access-amplification","4","--max-decode-ms","30000"),
        cat=("mixed/p3.dat",))
    assert arep["unified_selected_access_bytes"] <= 2<<20, arep
    assert arep["unified_selected_access_amplification"] <= 4, arep
    assert arep["unified_selected_decode_us"] <= 30_000_000, arep
    # These are semantic graph equivalences (operator parameter order and
    # equivalent syntax), not hard-coded winning transform orders. Validate
    # both and ensure both preserve exact original data through execution.
    raw=(root/"one.raw").read_bytes()
    for label, graph in (("explicit-a","delta.v1(width=1)->zstd.v1(level=3)"),
                         ("explicit-b","delta.v1(width=1) -> zstd.v1(level=3)")):
        dest=root/(label+".acp")
        invoke(exe,"c",root/"one.raw","--graph",graph,"-o",dest,
               "--threads","1","--max-ms","30000")
        assert invoke(exe,"cat",dest,"--entry","one.raw")[0]==raw
        invoke(exe,"test",dest)
    print("PASS: explicit resource and equivalent graph constraints",flush=True)


def test_boundaries(exe, root):
    # Cross 256MiB by exactly 1 byte, retaining a small independent structured
    # source whose graph possibilities must not vanish. Padding is generated
    # on disk; not part of a tuned benchmark corpus.
    source = root / "mass"
    source.mkdir()
    data = b"".join(struct.pack("<I", 7001 + 5 * i * i) for i in range(14000))
    (source / "structured.raw").write_bytes(data)
    pad = source / "padding"
    with pad.open("wb") as f:
        f.truncate((256 << 20) - 1 - len(data))
    low, _, _, _ = pack(exe, root, "bytes-low", source, cat=("mass/structured.raw",))
    with pad.open("ab") as f:
        f.write(b"\0")
    high, _, _, _ = pack(exe, root, "bytes-high", source, cat=("mass/structured.raw",))
    assert high["input_bytes"] - low["input_bytes"] == 1
    # General cliff bound to catch the historical 55% collapse; tiny changes in
    # metadata or candidate ordering are not confused with a fixed exact size.
    assert high["archive_bytes"] <= low["archive_bytes"] * 1.10 + 4096, (low, high)

    source = root / "many"
    source.mkdir()
    write_zip_cases(source)
    for i in range(4095 - 6):
        (source / f"tiny-{i:05d}").write_bytes(bytes([i % 251]))
    low, _, _, _ = pack(exe, root, "files-low", source, cat=("many/p0.dat", "many/tiny-00000"))
    (source / "one-more").write_bytes(b"\x97")
    high, _, _, _ = pack(exe, root, "files-high", source, cat=("many/p0.dat", "many/one-more"))
    assert high["files"] - low["files"] == high["input_bytes"] - low["input_bytes"] == 1
    assert high["archive_bytes"] <= low["archive_bytes"] * 1.10 + 4096, (low, high)
    assert low["graph_stats"]["candidate_space"] == high["graph_stats"]["candidate_space"]
    return low, high


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", type=Path)
    ap.add_argument("--suite", choices=["profiles", "boundary", "resources", "all"], default="all")
    ap.add_argument("--scratch", type=Path, default=Path.cwd())
    a = ap.parse_args(argv)
    # Only the owned temporary directory is cleaned; source data are synthetic.
    with tempfile.TemporaryDirectory(prefix="ac-unified-qa-", dir=a.scratch) as td:
        root = Path(td)
        if a.suite in ("profiles", "all"):
            p = root / "profiles"; p.mkdir()
            test_profiles(a.exe.resolve(), p)
        if a.suite=="resources":
            p=root/"resources";p.mkdir()
            test_resource_constraints(a.exe.resolve(),p)
        if a.suite in ("boundary", "all"):
            p = root / "boundary"; p.mkdir()
            test_boundaries(a.exe.resolve(), p)
    print("PASS: unified profile / threshold-boundary CLI contracts", flush=True)


if __name__ == "__main__":
    main()
