"""Generic-search budget, early-stop and per-candidate accounting contract.

The generic stage is encoder-only evidence.  This test checks that every
whole-block pool candidate ends with a final disposition and a non-empty
reason, that whole-block attempts match the independent trial counter, that
the trial cap and validation-gap early stop agree with each other, and that a
selected ledger row is executable in the produced archive.
"""
import argparse
import collections
import json
import subprocess
import tempfile
from pathlib import Path
from stage_budget_contract import check_generic_costs
from free_search_contract import is_free, check_free, fields, graph_texts
from dynamic_graph_smoke import dags


from dynamic_graph_smoke import fixtures


FINAL = {
    "selected", "superseded", "not_selected", "full_rejected", "skipped",
    "invalid", "duplicate", "not_validated",
}
FULL_REASONS = {
    "generic_full_selected", "superseded_by_lower_full_cost",
    "full_byte_guard", "full_inverse_mismatch", "full_not_applicable",
}
PENDING = {"pool", "validated", "best", "improved_pending_final", "pending_full_selection"}
STOPS = {
    "all_chosen_complete", "full_budget_exhausted",
    "large_block_work_or_proxy_cap", "no_chosen_candidates",
    "model_early_stop",
}


def call(exe, args, ok=True):
    p = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=180)
    if (p.returncode == 0) != ok:
        raise AssertionError((args, p.returncode, p.stderr.decode("utf8", "replace")[-700:]))
    return p.stdout


def main(exe):
    with tempfile.TemporaryDirectory(prefix="ac-generic-budget-") as td:
        root = Path(td)
        rows = []
        for name, data in fixtures().items():
            if len(data) < 512:
                continue
            folder = root / name
            folder.mkdir()
            src = folder / "sample.bin"
            src.write_bytes(data)
            arc = folder / "sample.acp"
            tr = folder / "trace.jsonl"
            info = json.loads(call(exe, ["c", src, "--mature-backend", "-C", "1M",
                "--threads", "1", "--json", "--route-trace", tr, "-o", arc]))
            call(exe, ["test", arc])
            out = folder / "out"
            call(exe, ["d", arc, "-o", out])
            assert (out / src.name).read_bytes() == data
            trace = [json.loads(s) for s in tr.read_text(encoding="utf8").splitlines()]
            dynamic = [t for t in trace if t["decision"].startswith("dynamic_graph:")]
            assert dynamic, name
            if is_free(dynamic):
                check_free(dynamic,info,name,graph_texts(json.loads(call(exe,["info",arc,"--json"]))))
                for t in dynamic:
                    x=fields(t["stop_reason"]); reasons=collections.Counter(c["disposition"] for c in t["candidates"])
                    rows.append(dict(fixture=name,decision=t["decision"],stop_reason=t["stop_reason"],candidates=len(t["candidates"]),full_trials=int(x["transforms_full_ok"])+int(x["transforms_failed"]),reasons=dict(reasons),modern=True))
                print(json.dumps(rows[-1]),flush=True)
                continue
            check_generic_costs(dynamic, info, name)
            for t in dynamic:
                candidates = t.get("candidates", [])
                if t["decision"] in ("dynamic_graph:size_guard", "dynamic_graph:large_block_baseline"):
                    continue
                assert t.get("stop_reason"), (name, t["decision"])
                assert t["stop_reason"] in STOPS, (name, t["stop_reason"])
                assert [c["id"] for c in candidates] == list(range(len(candidates))), name
                for c in candidates:
                    assert c["disposition"] in FINAL, (name, c)
                    assert c["disposition"] not in PENDING, (name, c)
                    assert c["reason"], (name, c)
                    if c["disposition"] in ("full_rejected", "selected", "superseded"):
                        assert c["reason"] in FULL_REASONS, (name, c)
                begins = [x for x in t["trials"] if "[generic full trial begin]" in x["chain"]]
                full_rows = [c for c in candidates if c["reason"] in FULL_REASONS]
                assert len(begins) == len(full_rows), (name,len(begins),len(full_rows))
                # v62 ratio-first widens the bounded whole-block pool to 32.
                assert len(begins) <= 44, (name, len(begins))
                chosen = [c for c in candidates if c["disposition"] == "selected"]
                if t["decision"] == "dynamic_graph:generic_chosen":
                    assert len(chosen) == 1 and chosen[0]["reason"] == "generic_full_selected"
                    assert chosen[0]["full_bytes"] > 0
                else:
                    assert not chosen, (name, t["decision"], chosen)
                # Applicable candidates receive a unique positive 64 KiB rank;
                # complete-document-only candidates remain explicitly unranked.
                ranks = [c["validation_rank"] for c in candidates if c["validation_bytes"] > 0]
                if candidates:
                    assert all(r > 0 for r in ranks), name
                    if ranks:
                        assert len(ranks) == len(set(ranks)), (name, sorted(ranks))
                    else:
                        # Some typed split trees cannot be priced on the
                        # interior validation window; they reach the bounded
                        # whole-block trial unranked (selection still measured
                        # and inverse-verified on real full-block bytes).
                        assert all(c["validation_rank"] == -1 for c in candidates), name
                    assert all(c["validation_rank"] == -1 for c in candidates if c["validation_bytes"] == 0)
                    assert any(c["sample_bytes"] > 0 for c in candidates), name
                reasons = collections.Counter(c["reason"] for c in candidates)
                rows.append({
                    "fixture": name, "decision": t["decision"], "stop_reason": t["stop_reason"],
                    "candidates": len(candidates), "full_trials": len(begins),
                    "reasons": dict(reasons),
                })
            print(json.dumps(rows[-1], ensure_ascii=False), flush=True)
        assert rows, "no generic fixture"
        if any(r.get("modern") for r in rows):
            assert all(r.get("modern") for r in rows)
            assert any(int(fields(r["stop_reason"])["beam_pruned"])>0 for r in rows)
            assert any(r["decision"]=="dynamic_graph:free_auto_direct" and r["fixture"]=="incompressible" for r in rows)
            assert any(r["decision"]=="dynamic_graph:free_auto_transform" for r in rows)
            assert any(int(fields(r["stop_reason"])["leaf_terminal_dp_transitions"])>0 for r in rows)
        else:
            assert any(r["reasons"].get("validation_rank_outside_budget") for r in rows), \
                "no fixture exercised validation ranking elimination"
            assert any(r["full_trials"] == 0 for r in rows), "no incompressible early stop fixture"
        out = root / "budget-ledger.json"
        out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf8")
        print(f"PASS fixtures={len(rows)} ledger_rows={sum(r['candidates'] for r in rows)} "
              f"full_trials={sum(r['full_trials'] for r in rows)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", type=Path)
    a = ap.parse_args()
    main(a.exe)
