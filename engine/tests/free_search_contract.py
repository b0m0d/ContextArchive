"""Regression contract for the free four-slot search; old tests keep their
original contract when run against a legacy planner. No expectation here
claims that a sampled/omitted graph was globally inferior."""
import base64
import json
import re
from pathlib import Path

def traces(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf8").splitlines()]

def is_free(trace):
    return any(t.get("decision","").startswith("dynamic_graph:free_auto_") for t in trace)

def fields(s):
    return dict(part.split("=",1) for part in s.split(";") if "=" in part)

def graph_texts(info):
    result=[]
    for g in info.get("graphs",[]):
        chain=g["chain"]
        if chain.startswith("dag.v1[spec="):
            result.append(base64.b64decode(chain.split("spec=",1)[1].rstrip("]")).decode())
        else:
            result.append(re.sub(r'\[([^\]]*)\]',r'(\1)',re.sub(r'\s*->\s*','->',chain)))
    return result

def check_free(trace,info,label,ondisk=None,aggregate=True):
    active=[t for t in trace if t["decision"].startswith("dynamic_graph:free_auto_")]
    assert active, (label,"missing free-search trace")
    if all(fields(t["stop_reason"]).get("resource_policy")=="unified_constraints" for t in active):
        # New object/whole-layout planner creates several real competing plans.
        # A per-object winning graph in a discarded layout need not be on disk;
        # verify every local measurement ledger independently, then the global
        # selected plan's exact complete archive cost.
        chosen=[]
        for t in active:
            x=fields(t["stop_reason"])
            assert x["candidate_space"]=="registered_actions_shared", (label,x)
            assert x["optimality"]=="measured_only" and x["template"]=="off"
            n=lambda k:int(x[k])
            assert n("budget_remaining_us")==max(0,n("budget_encode_us")-n("budget_spent_us"))
            assert 0<=n("real_depth")<=4 and n("real_depth")+n("null_padding")==4
            assert n("generated")>=0 and n("expanded_layers")>=0
            assert n("full_attempts")>=n("transforms_full_ok")
            assert all(c.get("reason") for c in t["candidates"])
            rows=[c for c in t["candidates"] if c["disposition"] in
                  ("selected_backend","selected_transform","whole_backend","whole_transform")]
            win=[c for c in rows if c["disposition"].startswith("selected_")]
            assert len(win)==1 and all(c["full_bytes"]>0 for c in rows), (label,t)
            assert win[0]["full_bytes"]==n("best_measured_bytes")==min(c["full_bytes"] for c in rows)
            if win[0]["disposition"]=="selected_transform":
                assert ("inverse_check=passed" in win[0]["reason"] or
                        "caller verified exact object" in win[0]["reason"]), (label,win)
            chosen.append(win[0]["chain"])
        if info.get("unified_layout_candidates"):
            measured=[x for x in info["unified_layout_candidates"] if x["disposition"] in ("selected","measured")]
            selected=[x for x in measured if x["disposition"]=="selected"]
            assert len(selected)==1 and selected[0]["actual_bytes"]==info["archive_bytes"]
            strict=min(x["actual_bytes"] for x in measured)
            bp=int(info["decode_tolerance_bp"])
            assert info["archive_bytes"]==info["unified_selected_wire_bytes"]
            assert info["free_strict_archive_bytes"]==strict
            assert info["archive_bytes"]*10000<=strict*(10000+bp)
            if bp==0: assert info["archive_bytes"]==strict
            assert info["unified_full_writes"]==1 and info["unified_incumbent_finalize_us"]==0
            return ondisk if ondisk is not None else chosen
        return chosen
    total_full=total_layers=total_gen=0
    chosen=[]
    for t in active:
        x=fields(t["stop_reason"])
        assert x["template"]=="off" and x["optimality"]=="measured_only", (label,x)
        n=lambda k:int(x[k])
        assert n("logical_slots")==4 and n("real_depth")+n("null_padding")==4
        assert 0<=n("real_depth")<=4
        assert x["logical_null"]=="identity_not_serialized"
        assert 1<=n("expanded_layers")<=4
        assert n("full_attempts")<=n("full_transform_cap")+n("full_extra_failed_attempt_cap")
        assert n("backward_null_trials")<=n("backward_null_cap")
        assert n("transforms_full_ok")<=n("full_transform_cap")+n("backward_null_trials")
        assert n("transforms_full_ok")+n("transforms_failed")<=n("full_attempts")+n("backward_null_trials")
        assert n("leaf_terminal_dp_transitions")>=n("leaf_terminal_dp_sample_calls")
        assert n("sample_materialized")<=n("generated")
        assert n("sample_memo_limit")<=4<<20
        total_layers+=n("expanded_layers");total_gen+=n("generated")
        assert t["probe_calls"]>=0 and t["probe_input_bytes"]>=0
        for k in ("backend_lane_cm","backend_lane_lzma","backend_lane_zstd"):
            tested,kept=map(int,x[k].split("/"))
            assert 0<=kept<=tested, (label,k,x[k])
        candidates=t["candidates"]
        assert [c["id"] for c in candidates]==list(range(len(candidates)))
        selected=[c for c in candidates if c["disposition"] in ("selected_backend","selected_transform")]
        assert len(selected)==1 and all(c.get("reason") for c in candidates), (label,candidates)
        assert all(c["disposition"] in {"selected_backend","selected_transform","whole_backend","whole_transform",
              "whole_not_applicable_or_failed","inverse_mismatch","proved_dominated_backend","raw_probe_failed",
              "raw_full_budget_skip","holdout_probe_failed","resource_skip","not_full_measured","sample_only_refusal",
              "full_shape_or_policy_skip","whole_root_refused"} for c in candidates)
        win=selected[0];chosen.append(win["chain"])
        good=[c for c in candidates if c["disposition"] in ("selected_backend","selected_transform","whole_backend","whole_transform","proved_dominated_backend")]
        assert all(c["full_bytes"]>0 for c in good)
        assert win["full_bytes"]==n("best_measured_bytes")==min(c["full_bytes"] for c in good)
        pure=[c for c in good if c["disposition"] in ("selected_backend","whole_backend","proved_dominated_backend")]
        assert n("best_pure_bytes")==min(c["full_bytes"] for c in pure)
        assert win["full_bytes"]<=n("best_pure_bytes")
        assert (n("real_depth")>0)==(win["disposition"]=="selected_transform")
        if win["disposition"]=="selected_transform":
            assert "inverse_check=passed" in win["reason"]
        else:
            reason=fields(win["reason"])
            transforms=[c for c in good if c["disposition"]=="whole_transform"]
            if transforms:
                assert "closest_measured_transform" in reason and "unmeasured_paths_unknown" in win["reason"],(label,win)
                closest=min(c["full_bytes"] for c in transforms)
                extra=int(reason["nearest_extra_bytes"])
                assert extra==closest-win["full_bytes"]>=0
                assert extra==sum(int(reason[k]) for k in ("payload_delta","inverse_delta","graph_delta"))
                assert any(c["chain"]==reason["closest_measured_transform"] and c["full_bytes"]==closest for c in transforms)
            else:
                assert reason.get("attribution")=="insufficient_no_whole_transform_comparison",(label,win)
        begins=[v for v in t.get("trials",[]) if "[generic full trial begin]" in v["chain"]]
        assert len(begins)==n("transforms_full_ok")+n("transforms_failed"), (label,x,len(begins))
        total_full+=len(begins)
        if ondisk is not None:
            # Search emits the strict block choice before the physical archive
            # gate. A different on-disk graph requires ALL four independent
            # receipts: actual adoption, actual whole-byte cap, measured faster
            # inverse and an exact on-disk match to the offered alternate.
            if win["chain"] not in ondisk:
                bp=int(info["decode_tolerance_bp"]);strict=int(info["free_strict_archive_bytes"])
                fast=int(info["free_fast_archive_bytes"])
                assert bp>0 and int(info["free_fast_blocks"])>0 and 0<fast*10000<=strict*(10000+bp),(label,info)
                assert 0<n("fast_candidate_full_inverse_ns")<n("strict_full_inverse_ns"),(label,x)
                assert 0<n("fast_candidate_block_bytes")<=n("allowed_cold_block_bytes"),(label,x)
                assert x["fast_candidate_ir"] in ondisk,(label,win["chain"],x["fast_candidate_ir"],ondisk)
                chosen[-1]=x["fast_candidate_ir"]
            else:assert win["chain"] in ondisk,(label,win["chain"],ondisk)
    if aggregate:
        assert total_full==info["search_full_trials"], (label,total_full,info["search_full_trials"])
        assert sum(t["probe_calls"] for t in active)==info["search_probe_calls"]
        assert sum(t["probe_input_bytes"] for t in active)==info["search_probe_input_bytes"]
        assert total_layers==info["search_layers"] and total_gen==info["generated"]
    return chosen

def check_off(trace):
    assert trace
    for t in trace:
        if t["decision"].startswith("dynamic_graph:"):
            assert t["decision"]=="dynamic_graph:terminal_only",t
            assert not any(c["disposition"] in ("selected_transform","whole_transform") for c in t.get("candidates",[])),t
            assert all("[generic full trial begin]" not in v["chain"] for v in t.get("trials",[])),t

def op_measured(trace,operator):
    # Measured or explicitly rejected full graph. A sample-only probe is not
    # admitted as proof that this operator was compared on the complete block.
    return any(operator in c["chain"] and c["disposition"] in
        ("selected_transform","whole_transform","whole_not_applicable_or_failed")
        for t in trace for c in t.get("candidates",[]))
