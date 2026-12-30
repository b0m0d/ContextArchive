#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <vector>
namespace ac {
// Encoder diagnostics only; never serialized in an ACP graph.
// Fields after block_id are the v2 work ledger. Legacy adaptive search leaves
// them at zero; v2 accounts every sample, transform, full encode and verify.
struct CourseSearchEvent {
    std::string block_key,kind,state_id,parent_id,reason;
    std::uint64_t cost=0,expanded=0,probes=0,probe_bytes=0,cache_hits=0;
    bool complete=false;
    std::uint64_t block_id=0;
    std::uint64_t full_calls=0,full_bytes=0,transform_bytes=0;
    std::uint64_t verify_calls=0,verify_bytes=0,work_bytes=0;
    std::uint64_t sample_train=0,sample_valid=0,sample_reviews=0;
};
struct CourseSearchConfig {
    std::string kind;
    unsigned depth=2,width=4,max_expansions=64,max_probes=8;
    unsigned split_width=0; // opt-in: 2 or 4 byte lanes, one split and one join
    std::uint64_t probe_bytes=65536;
    std::vector<std::string> transforms={"delta.v1(width=1)","delta.v1(width=4)","bitshuffle.v1"};
    std::vector<std::string> terminals={"store.v1","lz77h.v1(level=6)","rans.v2"};
    bool prefix_cache=true,family_reserve=true,independent_review=true,dynamic_width=true;
    // Search policy. 1 = legacy implementation (kept verbatim for replay and
    // ablations); 2 = default adaptive beam with fixed/variable projection,
    // contiguous sample plan, terminal-family review and a shared work ledger.
    // split_width>0 and non-adaptive strategies always run the legacy code.
    unsigned search_version=2;
    // v2 ablation switches (ignored by legacy). Defaults are the full v2 policy.
    bool fixed_cost_model=true;   // project fixed codec header once, grow only the variable part
    bool sample_plan=true;        // contiguous train/valid views decoupled from max_probes
    bool stratified_review=true;  // keep terminal-family diversity in review
    bool early_exit=true;         // stop when projected saving no longer covers the incumbent
    bool deferred_verify=true;    // decode-verify only the final winner (not every new best)
    std::function<void(const CourseSearchEvent&)> trace{};
};
void validate_course_search(const CourseSearchConfig&);
}
