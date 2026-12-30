#pragma once
// Dedicated planner for the unified adaptive compression graph.
//
// The legacy `stride_routes`/`select_routes` APIs remain intact.  This module
// owns the policy used by `--routes unified`: profile the block once, compile
// per-stream programs, probe them inside a byte budget and return the
// one graph that is then executed on the full block.

#include "ac/routes.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ac {

// Optional encoder-only decision record.  It is never serialized into ACP:
// readers execute the selected graph and do not rerun the planner.
struct FileSignal {
    uint64_t bytes;
    std::string family;
    size_t index;
};

struct Layout {
    // Zero denotes an independent file. Equal nonzero group ids share a window.
    std::vector<unsigned> groups;
    std::vector<bool> references;
    bool has_references=false;
};
Layout plan_layout(const std::vector<FileSignal>& files,size_t entries,size_t window);
std::vector<size_t> plan_regions(ByteView input);

struct UnifiedTrace {
    struct Trial {
        unsigned id = 0;
        std::string chain;
        std::uint64_t sample_input = 0;
        std::uint64_t sample_bytes = 0;
        std::uint64_t validation_bytes = 0;
        bool admitted = false;
        bool chosen = false;
    };
    // One row per candidate that reached the generic whole-block pool.
    // Encoder-only evidence for why a candidate was not selected; never
    // serialized into an archive and never consulted by the reader.
    struct Candidate {
        unsigned id = 0;
        std::string chain;
        std::string disposition;
        std::string reason;
        std::uint64_t sample_bytes = 0;
        std::uint64_t validation_bytes = 0;
        std::int64_t validation_rank = -1;
        std::uint64_t full_bytes = 0;
    };
    std::string decision;
    std::uint64_t block_bytes = 0;
    std::uint64_t profile_bytes = 0;
    std::uint64_t probe_budget_bytes = 0;
    std::uint64_t probe_input_bytes = 0;
    std::uint32_t probe_calls = 0;
    std::uint64_t baseline_sample_bytes = 0;
    std::uint64_t baseline_validation_bytes = 0;
    // Generic whole-block search: why the bounded trial loop stopped and the
    // per-candidate accounting behind the selected graph.
    std::string stop_reason;
    std::vector<Candidate> candidates;
    struct QueueEntry {
        unsigned id;
        std::string chain;
        std::string state;
    };
    std::vector<Trial> trials;
    // Registered challengers, in real training-probe order. No synthetic
    // entries for routes never registered by this block's profiling rules.
    std::vector<QueueEntry> queue;
};

// The unified planner returns a legacy-compatible Selection so existing
// callers and benchmarks keep working.
Selection compile_unified(ByteView input, std::string_view goal,
                          UnifiedTrace* trace = nullptr, bool conservative = true,
                          bool full_verify = false);

}  // namespace ac
