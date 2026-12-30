// 线性压缩计算图（流水线）。
//
// 归档中的 Graph Table 保存的是一条线性组件链，例如
//   delta.v1(width=4) -> lz77h.v1(level=9)
// 编码时按顺序执行，解码时逆序执行。每个组件自行处理原始长度等自描述信息，
// 每个节点的 metadata 会按块保存在归档的 Chunk Table 中。
#pragma once

#include "ac/codec.hpp"

#include <cstdint>
#include <list>
#include <string>
#include <unordered_map>
#include <vector>

namespace ac {

struct GraphNode {
    std::string codec;
    CodecParams params;

    GraphNode() = default;
    GraphNode(std::string codec_id, CodecParams codec_params = {})
        : codec(std::move(codec_id)), params(std::move(codec_params)) {}
};

using GraphChain = std::vector<GraphNode>;

// 稳定的图标识，用于归档内计算图去重。
std::string chain_key(const GraphChain& chain);
std::string chain_description(const GraphChain& chain);

// 文本格式与计算图互转，例如：
//   delta.v1(width=4)->lz77h.v1(level=9)
std::string table_graph(ByteView sample, bool strict=false);
std::vector<GraphChain> structured_candidates(ByteView input);
GraphChain graph_from_text(std::string_view text);
GraphChain parse_chain(std::string_view text);
std::string chain_to_text(const GraphChain& chain);

struct ChainEncodeResult {
    Bytes data;
    std::vector<Bytes> node_metadata; // 与 chain 一一对应
    std::uint64_t total_metadata_bytes = 0;
};

// G4.2 R3/G5 experiment: opt-in in-engine prefix cache for intermediate
// transform prefixes. Default encoding never uses it. Cache keys include the
// executor/build version, input range and SHA-256, canonical prefix chain and
// codec implementation versions. Values hold intermediate bytes AND node
// metadata, so a cache hit yields an encode result identical to a full run.
struct PrefixCacheConfig {
    std::string executor_version;
    std::string input_sha256;
    std::uint64_t input_begin = 0;
    std::uint64_t input_end = 0;
    std::size_t max_entries = 32;
    std::size_t max_bytes = 32u << 20;
    std::size_t max_depth = 1; // cache prefixes of up to this many nodes
};

struct PrefixCacheStats {
    std::uint64_t candidate_encodes = 0;
    std::uint64_t lookups = 0;
    std::uint64_t hits = 0;
    std::uint64_t misses = 0;
    std::uint64_t prefix_stores = 0;
    std::uint64_t nodes_encoded = 0;
    std::uint64_t full_chain_encodes = 0;
    std::uint64_t evictions = 0;
    std::size_t peak_entries = 0;
    std::size_t peak_bytes = 0;
};

struct PrefixCacheValue {
    Bytes data;
    std::vector<Bytes> metadata;
};

class PrefixEncodeCache {
public:
    explicit PrefixEncodeCache(PrefixCacheConfig config);
    std::string prefix_key(const GraphChain& prefix) const;
    bool lookup(const std::string& key, PrefixCacheValue& out);
    void store(const std::string& key, PrefixCacheValue value);
    void record_candidate(bool started_from_raw, std::size_t nodes_executed);
    PrefixCacheStats stats() const { return stats_; }
    std::size_t depth_limit() const { return config_.max_depth; }

private:
    struct Entry {
        std::string key;
        PrefixCacheValue value;
    };
    PrefixCacheConfig config_;
    std::list<Entry> lru_; // front = most recently used
    std::unordered_map<std::string, std::list<Entry>::iterator> index_;
    std::size_t bytes_ = 0;
    PrefixCacheStats stats_;
};

// 执行正向压缩链。任一组件失败时抛出 ac::Error。
ChainEncodeResult encode_chain(const GraphChain& chain, ByteView input);
// Experimental prefix-cached encode. Only transfers verified-equivalent
// intermediate prefixes; falls back to encoding any missing prefix.
ChainEncodeResult encode_chain_cached(const GraphChain& chain, ByteView input,
                                      PrefixEncodeCache& cache);

// 执行逆向解压链。
Bytes decode_chain(const GraphChain& chain, ByteView input,
                   const std::vector<Bytes>& node_metadata, Bytes previous = {});

// 校验计算图：组件存在、可逆、参数合法。
void validate_chain(const GraphChain& chain);

// metadata 序列化（用于块表）：逐节点 u32 长度 + 内容。
Bytes serialize_metadata(const std::vector<Bytes>& metadata);
std::vector<Bytes> deserialize_metadata(ByteView blob, std::size_t node_count);

} // namespace ac
