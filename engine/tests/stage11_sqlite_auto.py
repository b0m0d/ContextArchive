"""Whole-archive checks for the opt-in SQLite page-role graph.

The files are created with the standard-library SQLite writer, including
indexes, deletions, free space and overflow pages. The input is never opened
by the engine as a database; only its bytes are transformed and reversed.
"""
import base64
import hashlib
import json
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import tempfile
from free_search_contract import traces,is_free,check_free,graph_texts
from dynamic_graph_smoke import dags


exe = Path(sys.argv[1]).resolve()


def run(*args, check=True):
    result = subprocess.run(
        [str(exe), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=180,
    )
    if check and result.returncode:
        raise RuntimeError((result.returncode, result.stderr[-500:], result.stdout[-300:]))
    return result


def manifest(root):
    if root.is_file():
        root = root.parent
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def make_database(path, seed):
    rng = random.Random(seed)
    words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
        "hotel", "india", "juliet", "kilo", "lima", "mike", "november",
        "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    ]

    def phrase(n):
        return " ".join(rng.choice(words) for _ in range(n))

    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size=4096")
    connection.execute(
        "CREATE TABLE records(id INTEGER PRIMARY KEY, name TEXT, category TEXT, amount INTEGER, note TEXT)"
    )
    connection.executemany(
        "INSERT INTO records(name,category,amount,note) VALUES(?,?,?,?)",
        [
            (phrase(2) + f" {i}", phrase(1), rng.randrange(100000), phrase(25))
            for i in range(2800)
        ],
    )
    connection.execute("CREATE INDEX records_category ON records(category)")
    connection.commit()
    connection.execute("DELETE FROM records WHERE id % 5 = 0")
    connection.commit()
    connection.close()


def graph_text(info):
    texts = []
    for graph in info["graphs"]:
        chain = graph["chain"]
        if chain.startswith("dag.v1[spec="):
            chain = base64.b64decode(chain.split("spec=", 1)[1].rstrip("]")).decode()
        texts.append(chain)
    return "\n".join(texts)


def verify_auto(src, tag, expect_sqlpage, min_wins=1):
    archive = src.parent / f"{tag}.acp"
    trace=archive.with_suffix(".jsonl")
    report = json.loads(
        run(
            "c",
            src,
            "--mature-backend",
            "--archive-budget",
            "auto",
            "--decode-tolerance-bp", "0",  # historical absolute size gate
            "--threads",
            "1",
            "--json",
            "--route-trace", trace,
            "-o",
            archive,
        ).stdout
    )
    costs = report.get("component_costs", {})
    assert report["archive_budget_decision"] == "auto-content-groups"
    t=traces(trace)
    if is_free(t):
        selected=check_free(t,report,tag,graph_texts(json.loads(run("info",archive,"--json").stdout)),aggregate=False)
        if expect_sqlpage:
            assert sum("sqlpage1" in g for g in selected)>=min_wins,selected
            assert archive.stat().st_size<=169506,("SQLite historical size",archive.stat().st_size)
        else: assert all("sqlpage1" not in g for g in selected),selected
    elif expect_sqlpage:
        assert costs["sqlpage1_probe"][1] >= min_wins, costs
        assert costs["sqlpage1"][2] >= min_wins, costs
        info = json.loads(run("info", archive, "--json").stdout)
        assert "sqlpage1" in graph_text(info), info
    else:
        assert costs.get("sqlpage1", [0, 0, 0])[2] == 0, costs
    restored = src.parent / f"restore-{tag}"
    restored.mkdir()
    run("d", archive, "-o", restored)
    assert manifest(restored / src.name) == manifest(src)
    return archive


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    source = root / "samples"
    source.mkdir()
    good = source / "good-a.sqlite"
    make_database(good, 20261226)
    make_database(source / "good-b.sqlite", 20261227)
    (source / "plain.bin").write_bytes(bytes(range(256)) * 16)
    (source / "broken.sqlite").write_bytes(b"SQLite format 3\0" + b"\xff" * 8192)
    archive = verify_auto(source, "auto", True, 2)
    assert run("cat", archive, "--entry", f"{source.name}/{good.name}").stdout == good.read_bytes()

    # Explicit all-store lanes isolate the reversible six-port map from terminal selection.
    explicit = root / "explicit.acp"
    lanes = ["a0", "a1", "a2", "a3", "a4", "a5"]
    graph = (
        "in:sqlpage1:" + "+".join(lanes) + "|"
        + "|".join(f"{lane}:store.v1:b{i}" for i, lane in enumerate(lanes))
        + "|" + "+".join(f"b{i}" for i in range(6)) + ":join:out"
    )
    run("c", good, "--graph", graph, "--threads", "1", "-o", explicit)
    restored = root / "restore-explicit"
    run("d", explicit, "-o", restored)
    assert (restored / good.name).read_bytes() == good.read_bytes()

    # A signature alone is not enough. A malformed candidate must fall back
    # without changing one byte of the user's file.
    invalid_source = root / "invalid"
    invalid_source.mkdir()
    invalid = invalid_source / "broken.sqlite"
    invalid.write_bytes(b"SQLite format 3\0" + b"\xff" * 8192)
    verify_auto(invalid_source, "invalid", False)
    refused = run("c", invalid, "--graph", graph, "--threads", "1", "-o", root / "must-fail.acp", check=False)
    assert refused.returncode and not (root / "must-fail.acp").exists()

print("PASS SQLite directory isolation, auto selection, explicit six-port graph, cat, corrupt fallback, whole-file restore")
