"""Independent receipt/counter audit. Counts have different denominators:
reused Store, policy skips and failed encodes are not mature successes.
Full generic graph cap does not include the pure backend safety floor.
"""
def check_generic_costs(trace,info,label):
    all_trials=[x for t in trace for x in t["trials"]]
    full=sum("[generic full trial begin]" in x["chain"] for x in all_trials)
    floor=[x["chain"] for x in all_trials if "[whole-block backend floor " in x["chain"]]
    store=sum(s.startswith("store.v1 ") and s.endswith(" measured]") for s in floor)
    success=sum(s.endswith(" measured]") for s in floor)-store
    failed=sum(s.endswith(" encode_not_applicable_or_failed]") for s in floor)
    skips=sum(s.endswith((" not_applicable_block_range]"," resource_policy_skip]")) for s in floor)
    assert full==info["search_full_trials"], (label,"graph attempts",full,info)
    assert (store,success,failed,skips)==tuple(info[k] for k in
       ("floor_reused_store","floor_encode_success","floor_encode_failed","floor_policy_skips")), (label,floor,info)
    assert success+failed==info["floor_encode_attempts"], (label,"backend attempts",info)
    assert info["mature_trials"]==full+success+info["other_full_trials"]+info["special_full_completed"], (label,"legacy total",info)
    assert sum(t["probe_calls"] for t in trace)==info["search_probe_calls"], (label,"probe calls",info)
    assert sum(t["probe_input_bytes"] for t in trace)==info["search_probe_input_bytes"], (label,"probe bytes",info)
