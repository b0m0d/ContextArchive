#pragma once
#include "ac/compressor.hpp"
#include "ac/generic_prior.hpp"
#include <set>
namespace ac {
void free_auto_archive_block(ByteView block,BlockCompressResult& out,const PlannerConfig& cfg,BlockCompressor::SolidMembers members={});
void auto_archive_block(ByteView input,BlockCompressResult& result,const PlannerConfig& config,
                        BlockCompressor::SolidMembers members);
// The planner already owns the exact root streams. Execute the validated
// remainder without splitting the same container or record layout twice.
ChainEncodeResult encode_split_dag(const GraphChain& chain,std::string_view op,std::vector<Bytes> lanes);
// Bounded, encoder-only challenger; the input must outlive all trials.
void challenge_dynamic_graph(ByteView block,BlockCompressResult& result,const PlannerConfig& config,const std::set<std::string>& measured,GenericSearchPrior* generic_prior=nullptr,BlockCompressor::SolidMembers members={});
// Costs from the large-block terminal baseline and its optional page-chain
// candidate (v79).  Used only to skip redundant generic search when the page
// candidate already beats every pure terminal by at least 1%.
struct LargeBaselineDifference {
    bool page_improved=false;
    std::uint64_t terminal_cost=0;
    std::uint64_t page_cost=0;
    struct FloorTrial {std::string graph,status;std::uint64_t bytes=0;};
    std::vector<FloorTrial> floor_trials; // whole input, separate from search probes
};
// No-graph baseline for the generic mature path: only a small fixed terminal
// portfolio is measured on the whole block.  No transform or format gate.
void generic_terminal_baseline(ByteView block,BlockCompressResult& result,const PlannerConfig& config,
    LargeBaselineDifference* difference=nullptr,std::set<std::string>* measured=nullptr);
}
