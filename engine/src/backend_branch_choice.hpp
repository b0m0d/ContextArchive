#pragma once
#include "dynamic_branch_dp.hpp"
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace ac::backend_repr {
struct TerminalOption {
    std::string text;            // Actual terminal as emitted in compact IR.
    std::uint64_t serialized_price; // Payload + terminal inverse bytes (u32 included).
};
struct TerminalAssignment {
    std::uint64_t bytes;         // Sum serialized prices + Base64 IR chars.
    std::vector<unsigned> choices;
    uint64_t transitions=0;
};
// Exact conditional optimization on an ALREADY FIXED reversible tree. In
// compact DAG IR a single ordinary terminal at each leaf replaces a common
// ordinary placeholder; this changes only the length of those tokens. All
// nonterminal text, joins, framing, prefix inverses are fixed. The number of
// additional codec-record prefixes is also constant across choices.
// For an ordinary linear chain use its plain graph-table costs, not this
// Base64 DAG objective. Do not feed sample-derived prices as full costs.
inline TerminalAssignment choose_terminals(
    std::size_t fixed_chars,
    const std::vector<std::vector<TerminalOption>>& options
) {
    const uint64_t guard=std::numeric_limits<uint64_t>::max()/8;
    if(fixed_chars>8192||options.size()>24)
        throw std::invalid_argument("invalid DAG terminal assignment size");
    std::vector<std::vector<dynamic::BranchCost>> costs;
    uint64_t bound=4ull*8192;
    size_t max_chars=fixed_chars;
    unsigned reachable=1u<<(fixed_chars%3);uint64_t transitions=0;
    for(const auto& group:options){
        if(group.empty())throw std::invalid_argument("no legal terminal");
        costs.emplace_back();
        uint64_t max_cost=0;size_t max_text=0;
        for(const auto& option:group){
            if(option.text.empty()||option.text.size()>8192||
               option.serialized_price>guard)
                throw std::invalid_argument("invalid terminal cost");
            auto overhead=4ull*option.text.size()+4;
            auto c=option.serialized_price+overhead;
            max_cost=std::max(max_cost,uint64_t(c));
            max_text=std::max(max_text,option.text.size());
            costs.back().push_back({option.text.size(),option.serialized_price,0});
        }
        if(max_cost>guard||bound>guard-max_cost)throw std::invalid_argument("terminal cost overflow");
        bound+=max_cost;
        if(max_chars>8192-max_text)
            throw std::invalid_argument("DAG terminal domain may exceed IR size cap");
        max_chars+=max_text;
        unsigned next=0;
        for(unsigned r=0;r<3;++r)if(reachable&(1u<<r))
            for(const auto& c:group){
                ++transitions;next|=1u<<((r+c.text.size())%3);
            }
        reachable=next;
    }
    auto c=dynamic::choose_branches(fixed_chars,costs);
    // Existing branch DP always adds another u32 for each nested codec record.
    // It is fixed across choices and deliberately omitted from variable cost.
    return {c.bytes-4ull*options.size(),std::move(c.choices),transitions};
}
} // namespace ac::backend_repr
