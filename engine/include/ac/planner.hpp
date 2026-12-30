// 规则驱动的压缩规划器（V0.1）。
//
// 根据特征分析结果生成候选压缩计算图：
//   Fast      -> 单一候选，优先速度
//   Balanced  -> 规则选择候选
//   Extreme   -> 多种候选，实际试压缩后选最优（对应设计文档中的“试压缩”阶段）
//   Store     -> 只存储
//
// V0.4 将在此基础上加入机器学习性能预测与多目标优化。
#pragma once

#include "ac/analyzer.hpp"
#include "ac/course_search_config.hpp"
#include "ac/pipeline.hpp"

#include <chrono>
#include <atomic>
#include <array>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace ac {

enum class CompressionMode {
    Fast,
    Balanced,
    Extreme,
    Dense,
    Store,
    Auto,
};

std::string_view to_string(CompressionMode mode);
CompressionMode parse_mode(std::string_view text);

using Deadline = std::chrono::steady_clock::time_point;

inline void check_deadline(Deadline deadline) {
    if (deadline != Deadline::max() && std::chrono::steady_clock::now() >= deadline)
        fail("超出压缩时间上限，未发布归档");
}

// One archive's actual writer progress and in-flight optional work. This
// is encoder-only and shared by all block workers, never serialized.
struct ArchiveThroughputBudget {
    std::uint64_t total=0,members_total=0;
    Deadline started=Deadline::max(),deadline=Deadline::max();
    unsigned workers=1;
    bool many=false;
    std::atomic<std::uint64_t> committed{0},members_completed{0};
    std::mutex lock;
    double reserved_seconds=0;
};

struct SearchStats {
    std::atomic<uint64_t> route_total{0}, route_tried{0}, route_rejected{0}, route_wins{0};
    std::atomic<std::uint64_t> payload_handoffs{0};
    std::atomic<uint64_t> online_blocks{0}, online_full_encodes{0}, online_full_input_bytes{0};
    std::atomic<uint64_t> online_probe_calls{0}, online_probe_input_bytes{0};
    std::atomic<uint64_t> online_proposed{0}, online_baseline{0}, online_store_fallbacks{0};
    std::mutex trace_lock;
    // attempts, valid encodes, pre-history winners, winning input, local net bytes, microseconds
    std::map<std::string,std::array<uint64_t,6>> component_costs;
    std::string proposal;
    std::atomic<uint64_t> generated{0}, accepted{0}, speed_swaps{0};
    std::atomic<std::uint64_t> model_blocks{0}, model_fallbacks{0};
    std::atomic<std::uint64_t> calls{0}, layers{0}, pruned{0};
    std::atomic<std::uint64_t> mature_trials{0}, mature_wins{0};
    std::atomic<std::uint64_t> search_full_trials{0}, floor_encode_attempts{0}, floor_encode_success{0}, floor_reused_store{0}, floor_policy_skips{0}, floor_encode_failed{0}, special_full_completed{0}, other_full_trials{0}, search_probe_calls{0}, search_probe_input_bytes{0}, floor_encode_us{0}, generic_full_us{0};
};

// G4.2 P2-A experiment: verified winner bytes handed from the generator to
// the writer, keyed by raw-block SHA-256. Default map is empty; normal
// encoding/search paths never populate it.
struct PlannedPayload {
    GraphChain chain;
    Bytes payload;
    std::vector<Bytes> metadata;
};

struct UnifiedTrace;
struct BlockCompressResult;
class DynamicRankModel;

// All automatic profiles explore the same candidate space. The archive planner
// distributes these resource limits to object evaluations; zero means use the
// profile/default value (not permission to switch to a different algorithm).
// Time is microseconds of local encode work, including discovery and validation.
struct SearchBudget {
    std::uint64_t encode_time_us = 0;
    std::uint64_t decode_time_us = 0;
    std::uint64_t peak_memory_bytes = 0;
    double max_read_amplification = 0;
};

struct PlannerConfig {
    CompressionMode mode = CompressionMode::Balanced;
    int level = 6; // 1..9
    std::string dictionary_b64; // 非空时所有候选前加 dict.v1
    std::string auto_policy_path; // auto 策略文件；空则用 intelligence/auto_policy.txt
    Deadline deadline = Deadline::max();
    GraphChain explicit_graph{};
    // Opt-in experiment: raw-block SHA-256 hex -> selected chain. Only set
    // from ArchiveWriter's experimental --graph-plan path; default empty.
    bool graph_online = false;
    bool graph_online_single = false;
    std::map<std::string, GraphChain> graph_plan;
    std::map<std::string, PlannedPayload> graph_payload_handoffs;
    std::string graph_policy{};
    unsigned free_decode_tolerance_bp = 100; // Max whole-archive growth in basis points; zero is strict.
    unsigned decode_slack = 0;
    unsigned beam_width = 0;
    bool model_turbo = false;
    bool adaptive_zstd = false;
    bool mature_backend = false;
    bool auto_archive_budget = false;
    SearchBudget search_budget{};

    // Two-phase archive scheduling: acquire a complete feasible encoding first,
    // then optionally improve it within the same registered graph domain.
    // The caller owns and has already byte-verified the incumbent against the
    // exact object; it remains available regardless of optional work expiry.
    bool resource_incumbent_only=false;
    const BlockCompressResult* verified_incumbent=nullptr;
    std::uint64_t initial_verified_decode_ns=0;
    Deadline search_soft_deadline=Deadline::max();
    // Object-format writer provides the exact incremental wire charge, with
    // already-interned graph IDs charged once across objects.
    std::function<std::uint64_t(const GraphChain&,std::size_t,const std::vector<Bytes>&)> object_wire_cost{};

    // Encoder-only archive-wide throughput gate. Zero retains the ordinary
    // complete bounded graph search for small archives and audit mode.
    uint64_t archive_fast_budget_bytes = 0;
    std::shared_ptr<ArchiveThroughputBudget> archive_throughput;
    bool free_search_audit = false;
    bool dynamic_grade_marginal = false; // enhanced stage: same-codec sampled grade rather than shared high-grade reserve
    bool dynamic_factorized_full = false; // use full independent leaf DP within enhanced quality budget
    bool dynamic_quality_portfolio = false; // opt-in both original and enhanced quality rounds
    bool dynamic_quality_legacy = false; // internal original A policy; not a decoder flag
    bool dynamic_quality = false; // retain R3 winner, try wider bounded beam on top
    bool dynamic_beam = false; // opt-in residual beam instead of recursive greedy search
    bool dynamic_deflate = false; // opt-in exact DEFLATE-token experiment
    bool dynamic_graph = true; // mature encoder only; ACP readers need no planner
    // Format-blind, operator-complete mature search.  All reversible
    // transforms are offered uniformly as measured actions; no file-type,
    // extension or fixed candidate-chain table participates.
    bool generic_search = false;
    // Encoder-only cross-block candidate reuse.  Enabled by the ordered
    // single-thread archive writer; disabled for parallel writers so block
    // scheduling cannot change archive decisions.
    bool generic_cross_block = false;
    // Encoder-only trained early-stop model (see generic_stop_model.hpp).
    // A stop is only allowed after four full trials, a prior improvement,
    // all remaining chosen candidates validated with rank > 5, and a low
    // predicted probability of a later improvement.
    bool generic_model_early_stop = true;
    std::shared_ptr<const DynamicRankModel> dynamic_model{};
    std::string route_model{};
    std::string route_goal="balanced";
    std::size_t dictionary_charge = 0;
    bool adaptive_search = false;
    SearchStats* stats = nullptr;
    // True keeps the calibrated conservative high-entropy policy. The archive
    // writer clears this only for files not identified as compressed containers.
    bool unified_conservative = true;
    // Opt-in: when several transform finalists pass training, fully encode
    // the baseline and all finalists and keep the actual smallest frame.
    bool unified_full_guard = false;
    // Encoder-only diagnostic sink used by --route-trace. It may be called
    // concurrently by block workers; the target must synchronize its output.
    std::function<void(const UnifiedTrace&)> route_trace{};
    CourseSearchConfig course{};
};

// 返回按优先级排列的候选计算图。
std::vector<GraphChain> candidate_chains(const Features& features, const PlannerConfig& config);

// 规则决策（Fast / Balanced）。
GraphChain heuristic_chain(const Features& features, const PlannerConfig& config);

} // namespace ac
