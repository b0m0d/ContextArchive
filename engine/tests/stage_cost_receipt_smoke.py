"""Check selected-block counters vs all materialized layout candidates.
Stats added by Stage8 are observability only (no byte stream changes).
"""
import json,subprocess,sys,tempfile
from pathlib import Path
from stage_budget_contract import check_generic_costs
from free_search_contract import check_free,fields

def main(exe):
 with tempfile.TemporaryDirectory(prefix="ac-s8-cost-") as td:
    w=Path(td);src=w/"input";src.mkdir()
    for i in range(3):
        (src/f"{i}.dat").write_bytes((b"0123456789-"+bytes([65+i]))*(128+i))
    total=sum(p.stat().st_size for p in src.iterdir());arc=w/"out.acp";trace=w/"trace.jsonl"
    cmd=[str(exe),"c",str(src),"--mature-backend","--threads","1","--route-trace",str(trace),"--json","-o",str(arc)]
    j=json.loads(subprocess.check_output(cmd,timeout=120))
    events=[json.loads(x) for x in trace.read_text(encoding="utf8").splitlines() if x]
    dyn=[t for t in events if t["decision"].startswith("dynamic_graph:")]
    if j.get("archive_version")==9:
        assert dyn
        refused=w/"retired-layout.acp"
        p=subprocess.run([str(exe),"c",str(src),"--stream-layout-guard","-o",str(refused)],capture_output=True,timeout=120)
        assert p.returncode!=0 and not refused.exists()
        check_free(dyn,j,"all unified plans")
        assert j["unified_blocks"]==len(dyn)
        assert j["unified_probe_calls"]==sum(t["probe_calls"] for t in dyn)
        assert j["unified_probe_input_bytes"]==sum(t["probe_input_bytes"] for t in dyn)
        assert j["search_probe_calls"]==sum(t["probe_calls"] for t in dyn)
        assert j["search_probe_input_bytes"]==sum(t["probe_input_bytes"] for t in dyn)
        unverified=[];terminal_unverified=[]
        all_fields=[fields(t["stop_reason"]) for t in dyn]
        for t,f in zip(dyn,all_fields):
            discarded=[c for c in t["candidates"] if c["disposition"]=="whole_encoded_nonwinning_unverified"]
            assert len(discarded)==int(f["nonwinning_inverse_not_purchased"])
            assert all(c["full_bytes"]>0 and "inverse_check=not_purchased_nonwinning" in c["reason"] for c in discarded)
            unverified.extend(discarded)
            terminal_unverified.extend(c for c in discarded if "->" not in c["chain"] and ":" not in c["chain"])
            selected=[c for c in t["candidates"] if c["disposition"].startswith("selected_")]
            assert len(selected)==1 and any(x in selected[0]["reason"] for x in
                ("initial feasible identity","caller verified exact object","inverse_check=passed"))
        assert j["floor_encode_attempts"]==j["floor_encode_success"]+j["floor_encode_failed"]+len(terminal_unverified)
        assert j["floor_encode_success"]==sum(int(f["floor_ok"])-1 for f in all_fields)
        assert j["floor_encode_failed"]==sum(int(f["floor_failed"]) for f in all_fields)
        assert j["search_full_trials"]==sum(int(f["transforms_full_ok"])+int(f["transforms_failed"]) for f in all_fields)+len(unverified)-len(terminal_unverified)
        assert j["mature_trials"]==j["floor_encode_success"]+sum(int(f["transforms_full_ok"]) for f in all_fields)+len(unverified)
        plans=j["unified_layout_candidates"]
        assert len(plans)>=2 and sum(x["disposition"]=="selected" for x in plans)==1
        assert j["unified_full_writes"]==1 and j["unified_finalize_us"]>0
        assert j["unified_incumbent_finalize_us"]==0
        assert j["archive_bytes"]==j["data_bytes"]+j["overhead_bytes"]==arc.stat().st_size
    else:
        if dyn:check_generic_costs(dyn,j,"selected layout")
        assert j["layout_pack_trials"]==3==j["stream_trials"],j
        assert j["layout_pack_input_bytes"]==3*total,j
        assert j["layout_all_floor_attempts"]>=j["floor_encode_attempts"]>0,j
        assert j["layout_all_search_full"]>=j["search_full_trials"],j
        assert j["layout_all_probe_bytes"]>=j["search_probe_input_bytes"],j
        assert j["layout_pack_us"]>0 and j["layout_verify_us"]>0,j
    p=subprocess.run([str(exe),"d",str(arc),"-o",str(w/"restored")],capture_output=True,timeout=120)
    assert p.returncode==0,p.stderr
    expected={p.name:p.read_bytes() for p in src.iterdir()}
    assert {p.name:p.read_bytes() for p in (w/"restored").rglob("*") if p.is_file()}==expected
    if j.get("archive_version")==9: print(json.dumps({k:j[k] for k in ("unified_blocks","unified_probe_calls","unified_probe_input_bytes","unified_full_writes","unified_finalize_us","archive_bytes")}))
    else: print(json.dumps({k:j[k] for k in ("layout_pack_trials","layout_pack_input_bytes","layout_pack_us","layout_verify_us","search_full_trials","mature_trials","floor_encode_attempts","layout_all_floor_attempts","layout_all_search_full","search_probe_input_bytes","layout_all_probe_bytes")}))
if __name__=="__main__":main(Path(sys.argv[1]).resolve())
