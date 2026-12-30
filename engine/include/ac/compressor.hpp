// 单数据块压缩器：特征分析 + 候选规划 + 试压缩选择 + Store 回退。
#pragma once

#include "ac/analyzer.hpp"
#include "ac/block_model.hpp"
#include "ac/graph_policy.hpp"
#include "ac/generic_prior.hpp"
#include <optional>
#include <memory>
#include <cstdint>
#include "ac/pipeline.hpp"
#include "ac/planner.hpp"

namespace ac {

struct BlockCompressResult {
    GraphChain chain;
    Bytes payload;
    std::vector<Bytes> metadata;
    Features features;
    // Optional faster, inverse-verified encoding; ordinary fields remain the strict-size baseline.
    std::shared_ptr<BlockCompressResult> free_fast;
    std::uint64_t free_decode_saving_ns=0; // On the optional candidate: paired, measured decoder time saved.
};

class BlockCompressor {
public:
    explicit BlockCompressor(PlannerConfig config, const std::string& model = {},
                             unsigned speed = 0, unsigned memory = 0,
                             const std::string& second_model = {}) : config_(config), speed_(speed), memory_(memory) {
        if (!config.route_model.empty() && config.route_model!="rules" && config.route_model!="full" && config.route_model!="stride" && config.route_model!="adaptive" && config.route_model!="sampled" && config.route_model!="anchors" && config.route_model!="compact" && config.route_model!="unified")
            router_.emplace(config.route_model,true);
        if (!config.graph_policy.empty()) policy_.emplace(config.graph_policy);
        if (!model.empty()) model_.emplace(model);
        if (!second_model.empty()) {
            if (!model_ || config_.model_turbo) fail("双模型模式需要原生块模型");
            second_.emplace(second_model);
            if (memory && !second_->has_memory()) fail("副模型缺少内存预测");
        }
        if (memory && (!model_ || !model_->has_memory())) fail("内存权重需要 ACBLOCK2 模型");
    }

    // 压缩一个数据块。始终返回可逆方案：
    //   - 若所有候选都比原始数据大，则回退 store.v1；
    //   - 候选编码失败会被跳过（extreme 模式下）。
    using SolidMembers=std::span<const std::pair<std::size_t,std::uint64_t>>;
    BlockCompressResult compress_solid(ByteView block,std::uint64_t block_id,SolidMembers members) const {
        return compress_impl(block,nullptr,block_id,nullptr,members);
    }
    BlockCompressResult compress(ByteView block) const;
    BlockCompressResult compress_owned(Bytes block) const;
    // Archive-assigned logical block id. Unlike the default overloads' local
    // invocation counter, this stays stable under ``--threads > 1`` and is
    // emitted by course search traces for per-block attribution.
    BlockCompressResult compress(ByteView block, std::uint64_t block_id) const;
    BlockCompressResult compress_owned(Bytes block, std::uint64_t block_id) const;
    // Buffer this invocation's course events instead of invoking the archive's
    // trace callback. ArchiveWriter uses it for --similar candidates so only
    // the adopted candidate's events reach the trace (one block id attribution).
    BlockCompressResult compress(ByteView block, std::uint64_t block_id,
                                 std::vector<CourseSearchEvent>* buffered_events) const;

    // Exact shortest path over the candidate boundaries within one input window.
    std::vector<std::size_t> partition(ByteView window, unsigned steps,
        std::vector<BlockCompressResult>* reuse = nullptr) const;

    const PlannerConfig& config() const { return config_; }

private:
    BlockCompressResult compress_impl(ByteView block,Bytes* owner,
                                      std::optional<std::uint64_t> block_id={},
                                      std::vector<CourseSearchEvent>* buffered_events=nullptr,SolidMembers members={}) const;
    PlannerConfig config_;
    unsigned speed_, memory_;
    std::optional<GraphPolicy> policy_;
    std::optional<BlockModel> model_, second_, router_;
    // Shared by all blocks of this compressor instance.  The archive writer
    // sets PlannerConfig::generic_cross_block only for ordered single-thread
    // encoding, keeping parallel archives deterministic.
    mutable std::shared_ptr<GenericSearchPrior> generic_prior_ =
        std::make_shared<GenericSearchPrior>();
};

// Generic large-file hint for adaptive mature block sizing: true when a
// bounded file sample passes the record/column gate.  The archive writer uses
// it only to cap the default 128 MiB mature block at 32 MiB so large record
// files can reach the existing recordcols -> CM candidate (<=32 MiB); a false
// hint or any sample failure keeps the original chunk size.

} // namespace ac
