#include "ac/profile.hpp"
#include "ac/compressor.hpp"
#include "ac/routes.hpp"
#include "ac/unified.hpp"
#include "ac/hash.hpp"
#include "ac/archive_cost.hpp"
#include "ac/registry.hpp"
#include "ac/frozen_graph_language.hpp"
#include "format_hint.hpp"
#include "dynamic_graph.hpp"

#include <algorithm>
#include <cstdio>
#include <array>
#include <cstring>
#include <bit>
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
#include <immintrin.h>
#endif
#include <limits>

#include <set>
#include <cmath>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <string_view>
#include "course_search_legacy.inc"
#include "course_search_impl.inc"

namespace ac {
namespace {

struct AnchorCheck {
    std::vector<uint32_t> last=std::vector<uint32_t>(65536);
    unsigned hits=0,anchors=0;
    static uint32_t hash(const uint8_t* p) {
        uint32_t word;
        std::memcpy(&word,p,4);
        return word*2654435761u;
    }
    bool accept(ByteView bytes,size_t i,uint32_t h) {
        ++anchors;
        auto& prev=last[h&65535];
        if (prev && !std::memcmp(bytes.data()+prev-1,bytes.data()+i,4)) {
            if (++hits>10 || !std::memcmp(bytes.data()+prev+3,bytes.data()+i+4,4))
                return false;
        }
        prev=uint32_t(i+1);
        return true;
    }
};

#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
__attribute__((target("avx2")))
bool scan32(ByteView bytes,AnchorCheck& check,size_t& i) {
    const auto factor=_mm256_set1_epi32(int32_t(2654435761u));
    const auto zero=_mm256_setzero_si256();
    // Interleave four alignments. Bit j of the mask represents byte i+j.
    // Process set bits in order so collisions are identical to scalar scans.
    for (;i+39<=bytes.size();i+=32) {
        auto bits=zero;
        for (unsigned j=0;j<4;++j) {
            const auto words=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(bytes.data()+i+j));
            const auto upper=_mm256_srli_epi32(_mm256_mullo_epi32(words,factor),27);
            const auto hit=_mm256_cmpeq_epi32(upper,zero);
            bits=_mm256_or_si256(bits,_mm256_and_si256(hit,_mm256_set1_epi32(int32_t(128u<<(8*j)))));
        }
        uint32_t mask=uint32_t(_mm256_movemask_epi8(bits));
        while (mask) {
            const auto at=i+std::countr_zero(mask);
            if (!check.accept(bytes,at,AnchorCheck::hash(bytes.data()+at))) return false;
            mask&=mask-1;
        }
    }
    return true;
}
#endif

// Swift only. A random prefix does not imply a random block. Require both
// uniform local histograms and very few repeated content anchors anywhere,
// including across distant, unaligned copies. This is a heuristic, not a proof.
bool likely_incompressible(ByteView bytes) {
    constexpr size_t part=16384;
    if (bytes.size()<(128u<<10) || bytes.size()>(1u<<20)) return false;
    std::array<uint32_t,256> total{};
    for (size_t at=0;at<bytes.size();) {
        const size_t remaining=bytes.size()-at;
        const size_t n=remaining>=2*part ? part : remaining;
        std::array<uint32_t,256> hist{};
        for (auto c:bytes.subspan(at,n)) ++hist[c];
        uint64_t squares=0;
        for (unsigned j=0;j<256;++j) {
            total[j]+=hist[j];
            squares+=uint64_t(hist[j])*hist[j];
        }
        // Pearson chi-square, 255 degrees of freedom. Use integers so
        // the routing decision is independent of floating-point rounding.
        if (256*squares>uint64_t(n)*(n+512)) return false;
        at+=n;
    }
    uint64_t squares=0;
    // Reject sparse alphabets. For all 256 symbols, the rANS v2 histogram
    // alone costs 768 bytes. The empirical order-zero saving is at most
    // chi-square/(8*ln(2)) bytes, under 462 at this threshold. The separate
    // repetition check below is still needed for non-zero-order structure.
    for (auto x:total) {
        if (!x) return false;
        squares+=uint64_t(x)*x;
    }
    if (256*squares>uint64_t(bytes.size())*(bytes.size()+2560)) return false;

    // Sampling depends on the four bytes, not the offset. Repeated sequences
    // still yield the same anchors after an arbitrary insertion or deletion.
    AnchorCheck check;
    size_t i=0;
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
    if (__builtin_cpu_supports("avx2") && !scan32(bytes,check,i)) return false;
#endif
    for (;i+8<=bytes.size();++i) {
        const auto hash=AnchorCheck::hash(bytes.data()+i);
        if (!(hash>>27) && !check.accept(bytes,i,hash)) return false;
    }
    return check.anchors>=bytes.size()/40 && check.anchors<=bytes.size()/24;
}

std::uint64_t payload_size(const ChainEncodeResult& encoded) {
    std::uint64_t size = encoded.data.size() + encoded.total_metadata_bytes;
    size += 4 * encoded.node_metadata.size(); // 每节点 metadata 长度前缀
    return size;
}

// Cheap text-family gate for the word-replacing transform.  It uses three
// separated 16 KiB windows (not only the header) and rejects binary/control
// heavy blocks.  Besides ordinary word-heavy prose it admits printable
// token-rich text (e.g. a coordinate/JSON document with only 18% letters);
// the old letters>=35% rule excluded such text even though WRT's dictionary
// can still replace its repeated field names.  It is only a candidate-
// admission signal: the caller compares actual full-block bytes before WRT.
// Score transform prefixes with real entropy/dictionary coders on a bounded sample.
// Retain only the best prefixes per depth and retest finalists on the entire block.
std::vector<GraphChain> beam_search(ByteView block, const PlannerConfig& config) {
    struct Candidate {
        std::uint64_t bytes;
        GraphChain prefix;
        GraphChain chain;
        Bytes transformed;
        std::uint64_t overhead = 0;
    };
    const GraphChain transforms = {
        GraphNode("delta.v1", CodecParams{{"width", "1"}}),
        GraphNode("delta.v1", CodecParams{{"width", "4"}}),
        GraphNode("bitshuffle.v1"), GraphNode("mtf.v1"), GraphNode("rle.v1"),
        GraphNode("bcj.v1"), GraphNode("bwt.v1")
    };
    const GraphChain terminals = {GraphNode("rans.v1"),
        GraphNode("lz77h.v1", CodecParams{{"level", std::to_string(config.level)}})};
    const auto sample = block.first(std::min<std::size_t>(block.size(), 8192));
    std::vector<Candidate> frontier(1);
    std::vector<GraphChain> finalists;
    const auto stats = config.stats;
    if (stats) ++stats->calls;
    auto incumbent = std::uint64_t(sample.size());
    if (config.adaptive_search) {
        for (const auto& t : terminals)
            incumbent = std::min(incumbent, payload_size(encode_chain({t}, sample)));
        // Very small residuals leave too little room for another graph.
        if (incumbent <= 32 || sample.size() < 512) {
            if (stats) ++stats->pruned;
            return {};
        }
    }
    const int depth_limit = !config.adaptive_search ? 3 :
        (sample.size() < 2048 ? 1 : config.beam_width == 1 ? 2 : 4);
    for (int depth = 0; depth < depth_limit; ++depth) {
        if (stats) ++stats->layers;
        std::vector<Candidate> ranked;
        for (const auto& parent : frontier) {
            const auto& prefix = parent.prefix;
            const auto input = prefix.empty() ? sample : ByteView(parent.transformed);
            for (const auto& transform : transforms) {
                if (std::any_of(prefix.begin(), prefix.end(), [&](const auto& node) {
                    return node.codec == transform.codec;
                })) continue;
                if (transform.codec == "bwt.v1" && (depth || block.size() > (8u << 20))) continue;
                GraphChain extended = prefix;
                extended.push_back(transform);
                check_deadline(config.deadline);
                auto step = encode_chain({transform}, input);
                const auto overhead = parent.overhead + step.total_metadata_bytes + 4;
                if (config.adaptive_search && (overhead >= incumbent ||
                    (step.data.size() == input.size() &&
                     std::equal(step.data.begin(), step.data.end(), input.begin())))) {
                    if (stats) ++stats->pruned;
                    continue;
                }
                Candidate best{UINT64_MAX, extended, {}, std::move(step.data), overhead};
                for (const auto& terminal : terminals) {
                    check_deadline(config.deadline);
                    GraphChain chain = extended;
                    chain.push_back(terminal);
                    const auto size = overhead + payload_size(encode_chain({terminal}, best.transformed));
                    if (size < best.bytes) {
                        best.bytes = size;
                        best.chain = std::move(chain);
                    }
                }
                ranked.push_back(std::move(best));
            }
        }
        std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            return a.bytes < b.bytes;
        });
        if (ranked.empty()) break;
        const auto improved = ranked.front().bytes + std::max<std::uint64_t>(4, incumbent/200) < incumbent;
        incumbent = std::min(incumbent, ranked.front().bytes);
        if (config.adaptive_search) {
            // Weak prefixes are discarded before expanding another layer.
            while (ranked.size() > 1 && ranked.back().bytes > incumbent + incumbent/20) {
                if (stats) ++stats->pruned;
                ranked.pop_back();
            }
        }
        frontier.clear();
        if (ranked.size() > config.beam_width) ranked.resize(config.beam_width);
        for (auto& item : ranked) {
            finalists.push_back(std::move(item.chain));
            frontier.push_back(std::move(item));
        }
        if (config.adaptive_search && !improved) {
            if (stats) ++stats->pruned;
            break;
        }
    }
    // Generate interleaved graphs. Score each lane independently, then let
    // the full-block trial account for split/join and per-lane metadata.
    if (sample.size() >= 2048) {
        auto choices = finalists;
        choices.push_back({GraphNode("store.v1")});
        for (const auto& terminal : terminals) choices.push_back({terminal});
        for (unsigned width : {2u, 4u}) {
            std::string inputs, outputs, branches;
            std::uint64_t estimate = 0;
            for (unsigned i = 0; i < width; ++i) {
                Bytes lane;
                for (std::size_t j = i; j < sample.size(); j += width) lane.push_back(sample[j]);
                std::uint64_t best = UINT64_MAX;
                std::string selected;
                for (const auto& choice : choices) {
                    check_deadline(config.deadline);
                    auto size = payload_size(encode_chain(choice, ByteView(lane)));
                    if (size < best) {
                        best = size;
                        selected = chain_to_text(choice);
                    }
                }
                estimate += best;
                std::string src = "a" + std::to_string(i);
                std::string dst = "b" + std::to_string(i);
                inputs += (i ? "+" : "") + src;
                outputs += (i ? "+" : "") + dst;
                branches += "|" + src + ":" + selected + ":" + dst;
            }
            if (config.adaptive_search && estimate >= incumbent) {
                if (stats) ++stats->pruned;
                continue;
            }
            finalists.push_back(graph_from_text("in:split:" + inputs + branches +
                                                "|" + outputs + ":join:out"));
        }
    }
    return finalists;
}
} // namespace


std::vector<std::size_t> BlockCompressor::partition(ByteView window, unsigned steps,
        std::vector<BlockCompressResult>* reuse) const {
    if (reuse) reuse->clear();
    if (steps > 16) fail("动态规划最多支持 16 个区间");
    steps = std::min<std::size_t>(steps, window.size() / 4096);
    if (steps < 2) return {window.size()};
    std::vector<std::uint64_t> cost(steps + 1, UINT64_MAX);
    std::vector<unsigned> previous(steps + 1);
    // One winning incoming edge per endpoint. Recompute only evicted edges.
    std::vector<BlockCompressResult> winners(steps + 1);
    std::vector<std::size_t> held(steps + 1);
    constexpr std::size_t limit = 16u << 20;
    std::size_t retained = 0;
    const auto boundary = [&](unsigned i) { return window.size() * i / steps; };
    cost[0] = 0;
    for (unsigned end = 1; end <= steps; ++end) {
        for (unsigned start = 0; start < end; ++start) {
            const auto bytes = window.subspan(boundary(start), boundary(end) - boundary(start));
            auto chosen = compress(bytes);
            // 32 bytes of fixed chunk fields and a 4-byte metadata length.
            const auto total = cost[start] + 36 + chosen.payload.size() +
                               serialize_metadata(chosen.metadata).size();
            if (total < cost[end]) {
                cost[end] = total;
                previous[end] = start;
                if (reuse) {
                    retained -= held[end];
                    winners[end] = {};
                    held[end] = 0;
                    auto weight = total - cost[start] + chain_key(chosen.chain).size();
                    if (weight <= limit - retained) {
                        winners[end] = std::move(chosen);
                        held[end] = weight;
                        retained += weight;
                    }
                }
            }
        }
    }
    std::vector<std::size_t> lengths;
    for (auto end = steps; end; end = previous[end]) {
        lengths.push_back(boundary(end) - boundary(previous[end]));
        if (reuse) reuse->push_back(std::move(winners[end]));
    }
    if (reuse) std::reverse(reuse->begin(), reuse->end());
    std::reverse(lengths.begin(), lengths.end());
    return lengths;
}

BlockCompressResult BlockCompressor::compress(ByteView block) const {
    return compress_impl(block,nullptr,std::nullopt);
}

BlockCompressResult BlockCompressor::compress(ByteView block, std::uint64_t block_id) const {
    return compress_impl(block,nullptr,block_id);
}

BlockCompressResult BlockCompressor::compress(ByteView block, std::uint64_t block_id,
                                              std::vector<CourseSearchEvent>* buffered_events) const {
    return compress_impl(block,nullptr,block_id,buffered_events);
}

BlockCompressResult BlockCompressor::compress_owned(Bytes block) const {
    return compress_impl(block,config_.route_model=="unified" ? &block : nullptr,std::nullopt);
}

BlockCompressResult BlockCompressor::compress_owned(Bytes block, std::uint64_t block_id) const {
    return compress_impl(block,config_.route_model=="unified" ? &block : nullptr,block_id);
}

BlockCompressResult BlockCompressor::compress_impl(ByteView block,Bytes* owner,
                                                   std::optional<std::uint64_t> block_id,
                                                   std::vector<CourseSearchEvent>* buffered_events,
                                                   SolidMembers members) const {
    profile::Timer timer(profile::pack);
    check_deadline(config_.deadline);
    BlockCompressResult result;
    // A caller-specified graph or Store is a hard constraint, not a hint to
    // the automatic selector. Do not replace an inapplicable graph with a
    // successful fallback; let encode_chain report the actual failure.
    if (!config_.explicit_graph.empty() || config_.mode==CompressionMode::Store) {
        result.features.size=block.size();
        result.chain=config_.explicit_graph.empty() ? GraphChain{GraphNode("store.v1")} : config_.explicit_graph;
        auto encoded=encode_chain(result.chain,block);
        check_deadline(config_.deadline);
        result.payload=std::move(encoded.data);
        result.metadata=std::move(encoded.node_metadata);
        return result;
    }
    if (!config_.course.kind.empty()) {
        if (buffered_events) {
            PlannerConfig local = config_;
            local.course.trace = [buffered_events](const CourseSearchEvent& event) {
                buffered_events->push_back(event);
            };
            return course_compress(block, local, block_id);
        }
        return course_compress(block,config_,block_id);
    }
    if (config_.graph_online) {
        auto* stats = config_.stats;
        if (stats) ++stats->online_blocks;
        result.features.size = block.size();
        result.chain = graph_from_text(frozen8::chains[frozen8::store]);
        auto best = block.size() + 4 + graph_entry_bytes(result.chain);
        auto try_full = [&](const GraphChain& chain) {
            check_deadline(config_.deadline);
            if (stats) {
                ++stats->online_full_encodes;
                stats->online_full_input_bytes += block.size();
            }
            profile::Timer timer(profile::full);
            if (profile::enabled) profile::full_bytes += block.size();
            auto packed = encode_chain(chain, block);
            const auto cost = payload_size(packed) + graph_entry_bytes(chain);
            if (cost < best) {
                best = cost;
                result.chain = chain;
                result.payload = std::move(packed.data);
                result.metadata = std::move(packed.node_metadata);
            }
        };
        const auto baseline = graph_from_text(frozen8::chains[frozen8::zstd5]);
        if (config_.graph_online_single) {
            // Frozen eight-candidate language (including Store and incumbent).
            // Use one contiguous shared sample so transforms see identical bytes,
            // and charge two actual probe calls, not synthetic measurements.
            using namespace frozen8;
            const auto span = std::min((block.size() / probe_raw_divisor) & ~(probe_alignment - 1),
                                       probe_span_max);
            bool proposed = false;
            GraphChain candidate;
            {
            profile::Timer plan_timer(profile::plan);
            if (span >= probe_span_min) {
                const auto off = ((block.size() - span) / 2) & ~(probe_alignment - 1);
                const auto sample = block.subspan(off, span);
                {
                profile::Timer feature_timer(profile::feature);
                std::array<unsigned, 256> symbols{}, diff1{}, diff2{}, diff4{};
                std::size_t similar_bits = 0;
                for (std::size_t i = 4; i < span; ++i) {
                    ++symbols[sample[i]];
                    ++diff1[uint8_t(sample[i] - sample[i-1])];
                    ++diff2[uint8_t(sample[i] - sample[i-2])];
                    ++diff4[uint8_t(sample[i] - sample[i-4])];
                    similar_bits += 8 - std::popcount(unsigned(sample[i] ^ sample[i-1]));
                }
                const auto collisions = [](const auto& hist) {
                    uint64_t sum = 0;
                    for (auto n : hist) sum += uint64_t(n) * n;
                    return sum;
                };
                const auto flat = collisions(symbols);
                const auto a = collisions(diff1), b = collisions(diff2), c = collisions(diff4);
                const auto predict = std::max({a,b,c});
                // A diffuse byte histogram without a transform cue favors
                // comparing the inexpensive plain Zstd level as challenger.
                const auto challenger = predict > flat + flat / 4 ? (a == predict ? delta1 :
                    c == predict ? delta4 : stride2) : similar_bits > 5 * (span - 4) ? bitshuffle32 :
                    flat < span * span / 96 ? zstd1 : zstd3;
                candidate = graph_from_text(chains[challenger]);
                }
                auto measure = [&](const GraphChain& chain) {
                    check_deadline(config_.deadline);
                    if (stats) {
                        ++stats->online_probe_calls;
                        stats->online_probe_input_bytes += sample.size();
                    }
                    profile::Timer timer(profile::probe);
                    if (profile::enabled) profile::probe_bytes += sample.size();
                    auto packed = encode_chain(chain, sample);
                    // Prorate graph registration over this sample; the final
                    // Store comparison below uses the complete cold graph cost.
                    return payload_size(packed) +
                        (graph_entry_bytes(chain) * span + block.size() - 1) / block.size();
                };
                const auto base = measure(baseline);
                const auto alt = measure(candidate);
                proposed = alt + std::max<uint64_t>(1, base * probe_margin_percent / 100) < base;
            }
            }
            if (stats) {
                if (proposed) ++stats->online_proposed;
                else ++stats->online_baseline;
            }
            try_full(proposed ? candidate : baseline);
            check_deadline(config_.deadline);
        } else {
            UnifiedTrace trace;
            const auto plan = compile_unified(block, "size", &trace, true, false);
            if (stats) {
                stats->online_probe_calls += trace.probe_calls;
                stats->online_probe_input_bytes += trace.probe_input_bytes;
            }
            try_full(baseline);
            if (!plan.candidates.empty()) {
                const auto& challenger = plan.candidates.front().chain;
                if (chain_to_text(challenger) != chain_to_text(baseline)) try_full(challenger);
            }
        }
        if (result.chain.front().codec == "store.v1") {
            // The full attempt above is counted even if discarded in favor
            // of the known Store size. This copy is not a second encoding.
            if (stats && config_.graph_online_single) ++stats->online_store_fallbacks;
            result.payload.assign(block.begin(), block.end());
            result.metadata.resize(1);
        }
        // The writer consumes this winning payload and its metadata directly.
        return result;
    }
    if (!config_.graph_plan.empty()) {
        // G4.2 P2 experiment only: the generator hands each raw block's chosen
        // chain to the writer via a SHA-256 plan. No analyzer/planner trial is
        // run on this path; the normal default path never sets this map.
        const auto digest=sha256_hex(sha256(block));
        const auto iterator=config_.graph_plan.find(digest);
        if (iterator==config_.graph_plan.end())
            fail("实验 graph-plan 缺少块: "+digest);
        result.features.size=block.size();
        result.chain=iterator->second;
        const auto handoff=config_.graph_payload_handoffs.find(digest);
        if (handoff!=config_.graph_payload_handoffs.end()) {
            // P2-A payload handoff: verify external winner payload and
            // node metadata; do NOT call encode_chain again.
            if (chain_to_text(handoff->second.chain)!=chain_to_text(iterator->second))
                fail("实验 graph-plan payload 链不一致: "+digest);
            // The plan keys identify raw input, not these external sidecars.
            // Check the actual inverse, without recompressing or trusting producer provenance.
            const auto restored=decode_chain(result.chain, handoff->second.payload,
                                             handoff->second.metadata);
            if (!std::equal(block.begin(), block.end(), restored.begin(), restored.end()))
                fail("graph-plan payload does not restore the input block: "+digest);
            result.payload=handoff->second.payload;
            result.metadata=handoff->second.metadata;
            if (config_.stats) ++config_.stats->payload_handoffs;
            return result;
        }
        if (!config_.graph_payload_handoffs.empty())
            fail("实验 graph-plan payload 缺少块: "+digest);
        auto encoded=encode_chain(result.chain,block);
        result.payload=std::move(encoded.data);
        result.metadata=std::move(encoded.node_metadata);
        return result;
    }
    // The standard desktop Smart preset sends --routes unified, balanced.
    // Preserve its file/chunk layout and its manual/control presets; replace
    // only the block selector. Explicit full-guard, decode goals and named
    // research policies retain their legacy semantics.
    if (!config_.mature_backend && config_.route_model=="unified" &&
        config_.route_goal=="balanced" && !config_.unified_full_guard &&
        config_.dynamic_graph && config_.mode==CompressionMode::Balanced &&
        CodecRegistry::instance().find("zstd.v1")) {
        result.features.size=block.size();result.chain={GraphNode("store.v1")};
        result.payload.assign(block.begin(),block.end());result.metadata.resize(1);
        free_auto_archive_block(block,result,config_,members);return result;
    }
    if (config_.mature_backend) {
        // Generic mature path: start from Store, then let one format-blind
        // search over measured reversible actions decide the graph.  The
        // legacy unified planner, format hints and hand-written candidate
        // chains are intentionally not consulted here.
        result.features.size=block.size();
        result.chain={GraphNode("store.v1")};
        result.payload.assign(block.begin(),block.end());
        result.metadata.resize(1);
        std::set<std::string> measured;
        if (config_.dynamic_graph)
            challenge_dynamic_graph(block,result,config_,measured,
                                    generic_prior_.get(),members);
        else
            free_auto_archive_block(block,result,config_,members);
        return result;
    }
    if (!config_.route_model.empty()) {
        const bool sampled=config_.route_model=="sampled";
        const bool anchors=config_.route_model=="anchors";
        const bool compact=config_.route_model=="compact";
        auto plan=[&] {
            profile::Timer planning(profile::plan);
            if (config_.route_model=="unified") {
                if (!config_.route_trace)
                    return compile_unified(block,config_.route_goal,nullptr,
                                           config_.unified_conservative,
                                           config_.unified_full_guard);
                UnifiedTrace trace;
                auto selected=compile_unified(block,config_.route_goal,&trace,
                                              config_.unified_conservative,
                                              config_.unified_full_guard);
                config_.route_trace(trace);
                return selected;
            }
            return (config_.route_model=="stride" || config_.route_model=="adaptive" || sampled || anchors || compact) ?
            stride_routes(block,config_.route_model!="stride",sampled,anchors,compact) :
            select_routes(block,router_ ? &*router_ : nullptr,
                                config_.route_goal,config_.route_model=="full");
        }();
        // Full-guard finalists all read the same input. A frame swap
        // may only consume that allocation when there is one path.
        // Mature and residual challengers read the original bytes *after* the
        // incumbent is built. Neither moving Store's vector into result.payload
        // nor transferring it to Zstd's reusable thread-local scratch is safe:
        // replacing the incumbent / a later probe would invalidate that view.
        if (plan.candidates.size()!=1 || config_.mature_backend) owner=nullptr;
        uint64_t produced=0;
        auto* stats=config_.stats;
        if (stats) stats->route_total+=plan.available;
        uint64_t best=block.size()+4;
        unsigned winner=0;
        bool rejected_table=false;
        for (auto& route:plan.candidates) {
            if (plan.last_on_parse_error && &route==&plan.candidates.back() && !rejected_table)
                continue;
            check_deadline(config_.deadline);
            ChainEncodeResult encoded;
            profile::Timer full(profile::full);
            if (profile::enabled) profile::full_bytes+=block.size();
#ifdef AC_WITH_ZSTD
            const bool direct=owner && route.execution==Execution::chain &&
                route.chain.size()==1 && route.chain.front().codec=="zstd.v1";
            if (direct || route.execution==Execution::text || route.execution==Execution::sparse) {
                encoded.data=tuned_frame(block,route.chain.back().params,route.execution,
                                         owner,route.id ? route.graph_bytes : 0);
                if (encoded.data.empty()) {
                    if (stats) ++stats->route_tried;
                    continue;
                }
                encoded.node_metadata.resize(1);
                if (stats) ++stats->route_tried;
            } else if ((anchors && route.id==13) || route.execution==Execution::anchors) {
                encoded.data=anchor_frame(block);
                if (encoded.data.empty()) continue;
                encoded.node_metadata.resize(1);
                if (stats) ++stats->route_tried;
            } else
#endif
            try {
                if (stats) ++stats->route_tried;
                encoded=encode_chain(route.chain,block);
            }
            catch (const Error&) {
                if (route.id!=6 && route.id!=7) throw;
                rejected_table=true;
                if (stats) ++stats->route_rejected;
                continue; // Inconsistent columns or incomplete quoted record.
            }
            produced+=encoded.data.size();
            const auto cost=payload_size(encoded)+(route.id ? route.graph_bytes : 0);
            if (cost>=best) continue;
            best=cost;
            winner=route.id;
            result.chain=std::move(route.chain);
            result.payload=std::move(encoded.data);
            result.metadata=std::move(encoded.node_metadata);
        }
        if (profile::enabled) {
            profile::discarded_bytes+=produced-result.payload.size();
            if (result.chain.empty()) ++profile::stores;
        }
        if (stats && winner) ++stats->route_wins;
        if (result.chain.empty()) {
            result.chain={GraphNode("store.v1")};
            if (owner) {
                result.payload=std::move(*owner);
                if (profile::enabled) ++profile::store_moves;
            } else result.payload.assign(block.begin(),block.end());
            result.metadata.resize(1);
        }
        result.features.size=block.size();
        return result;
    }
    const bool turbo = config_.model_turbo && model_ && block.size() >= 512 &&
                       block.size() <= (64u << 20) && config_.explicit_graph.empty();
    const bool direct = policy_ && policy_->direct() && config_.explicit_graph.empty();
    const auto sample = block.first((turbo || direct || config_.adaptive_zstd) ? std::min<std::size_t>(block.size(), 16384) : block.size());
    if (!config_.adaptive_zstd || block.size()>=(128u<<10))
        result.features = analyze(sample);
    else result.features.size=block.size();
    if (direct && config_.graph_policy==":swift:" && result.features.entropy>7.975 &&
        likely_incompressible(block)) {
        result.chain={GraphNode("store.v1")};
        auto stored=encode_chain(result.chain,block);
        result.payload=std::move(stored.data);
        result.metadata=std::move(stored.node_metadata);
        return result;
    }
    std::vector<GraphChain> base_candidates;
    if (config_.adaptive_zstd) {
        const GraphNode z3("zstd.v1",CodecParams{{"level","3"}});
        base_candidates.push_back({z3});
        // Two independent windows avoid creating artificial matches across a join.
        // Admission only affects search cost. Final choice uses actual block bytes.
        if (block.size()>=(128u<<10) && result.features.entropy<7.98 &&
            (config_.deadline==Deadline::max() ||
             config_.deadline-std::chrono::steady_clock::now()>std::chrono::milliseconds(25))) {
            GraphChain alternative{GraphNode("zstd.v1",CodecParams{{"level","5"}})};
            if (result.features.executable_hint) alternative={GraphNode("bcj.v1"),z3};
            else if (result.features.delta_entropy+0.4<result.features.entropy)
                alternative={GraphNode("delta.v1"),z3};
            uint64_t base=0, trial=0;
            for (auto part : {sample,block.last(sample.size())}) {
                check_deadline(config_.deadline);
                base+=payload_size(encode_chain(base_candidates.front(),part));
                trial+=payload_size(encode_chain(alternative,part));
            }
            if (trial+std::max<uint64_t>(64,base/100)<base)
                base_candidates.push_back(std::move(alternative));
        }
    } else if (direct) {
        if (block.size()<128 || block.size()>(4u<<20))
            base_candidates.push_back({GraphNode(config_.graph_policy==":swift:" && block.size()>=128
                                                  ? "lzrans.v2" : "lzrans.v1")});
    } else if (turbo) {
        if (config_.stats) ++config_.stats->model_blocks;
        const auto ranked = model_->shortlist(block_signals(sample, result.features), speed_, memory_);
        // The model ranks native chains. Transfer its transform preference, never
        // interpret its predicted byte counts as predictions for Zstandard.
        GraphNode frame("zstd.v1", CodecParams{{"level", "3"}});
        base_candidates.push_back({frame});
        const auto& first = ranked.front().front();
        GraphChain challenger;
        if (first.codec == "delta.v1" || first.codec == "bitshuffle.v1" || first.codec == "rle.v1")
            challenger = {first, frame};
        else if (result.features.executable_hint)
            challenger = {GraphNode("bcj.v1"), frame};
        else if (first.codec == "rans.v1")
            challenger = ranked.front();
        else
            challenger = {GraphNode("zstd.v1", CodecParams{{"level",
                first.codec == "bwt.v1" ? "7" : "5"}})};
        // Check actual compressed lengths on the same prefix before admitting
        // an expensive transform. Always retain the full untransformed frame.
        std::optional<uint64_t> baseline;
        auto sample_cost=[&]() {
            if (!baseline) baseline=payload_size(encode_chain(base_candidates.front(),sample));
            return *baseline;
        };
        if (sample.size() == block.size() || challenger.size() == 1 ||
            payload_size(encode_chain(challenger, sample)) <
            sample_cost())
            base_candidates.push_back(std::move(challenger));
        // Small files are cheap to insure. On weakly compressible large
        // blocks admit the native baseline only if a prefix trial is competitive.
        bool insure = block.size() <= (128u << 10);
        if (!insure && result.features.entropy > 5.0 && result.features.entropy < 7.96) {
            const auto frame_size = sample_cost();
            if (frame_size * 100 >= sample.size() * 62) {
                const auto native = heuristic_chain(result.features, config_);
                insure = payload_size(encode_chain(native, sample)) * 100 <= frame_size * 106;
            }
        }
        if (insure) {
            const auto features = block.size() == sample.size() ? result.features : analyze(block);
            for (auto& chain : candidate_chains(features, config_))
                base_candidates.push_back(std::move(chain));
        }
    } else if (model_ && block.size() >= 512 && block.size() <= (4u << 20)) {
        const auto signals = block_signals(block, result.features);
        base_candidates = model_->shortlist(signals, speed_, memory_);
        auto merge = [&](std::vector<GraphChain> more) {
            for (auto& candidate : more) {
                const auto key = chain_key(candidate);
                if (std::none_of(base_candidates.begin(), base_candidates.end(), [&](const auto& c) {
                    return chain_key(c) == key;
                })) base_candidates.push_back(std::move(candidate));
            }
        };
        // A supplementary model can add trials, never discard a primary pick.
        if (second_) merge(second_->shortlist(signals, speed_, memory_));
        if (config_.mode == CompressionMode::Balanced)
            merge(candidate_chains(result.features, config_));
    } else {
        base_candidates = candidate_chains(result.features, config_);
    }
    if (!config_.adaptive_zstd && !direct && !turbo && (config_.mode==CompressionMode::Balanced || config_.mode==CompressionMode::Auto ||
                   config_.mode==CompressionMode::Extreme)) {
        for (auto& chain : structured_candidates(block)) base_candidates.push_back(std::move(chain));
    }
    if (!direct && config_.beam_width && block.size() >= 256) {
        for (auto& chain : beam_search(block, config_))
            base_candidates.push_back(std::move(chain));
    }
    std::string proposed_key;
    if (policy_ && block.size()>=128 && block.size()<=(4u<<20)) {
        const auto proposal=policy_->generate(block,config_.decode_slack!=0);
        auto chain=graph_from_text(proposal);
        proposed_key=chain_key(chain);
        if (config_.stats) {
            ++config_.stats->generated;
            std::lock_guard guard(config_.stats->trace_lock);
            if (config_.stats->proposal.empty()) config_.stats->proposal=proposal;
        }
        if (std::none_of(base_candidates.begin(),base_candidates.end(),
            [&](const auto& g){return chain_key(g)==proposed_key;}))
            base_candidates.push_back(std::move(chain));
        // Only challenge a transform chain. Plain LZ keeps its single pass.
        if (config_.graph_policy==":swift:" && config_.decode_slack &&
            base_candidates.size()==1 && (base_candidates.front().size()>1 ||
            base_candidates.front().front().codec=="dag.v1"))
            base_candidates.push_back({GraphNode("lzrans.v2")});
    }
    std::vector<GraphChain> candidates;
    candidates.reserve(base_candidates.size() * 2);
    for (const GraphChain& chain : base_candidates) {
        // 始终保留无字典候选，字典候选只是额外尝试；这样字典不会因为
        // “所有候选都被强制加前缀”而让本可更优的原始链消失。
        candidates.push_back(chain);
        if (!direct && !config_.dictionary_b64.empty() &&
            !(chain.size() == 1 && chain[0].codec == "store.v1")) {
            if (turbo) {
                if (chain.size() == 1 && chain.front().codec == "zstd.v1") {
                    auto params = chain.front().params.values();
                    params["dict"] = config_.dictionary_b64;
                    candidates.push_back({GraphNode("zstd.v1", CodecParams(std::move(params)))});
                }
                continue;
            }
            GraphChain with_dictionary;
            with_dictionary.emplace_back(
                "dict.v1", CodecParams{{"dict", config_.dictionary_b64}});
            with_dictionary.insert(with_dictionary.end(), chain.begin(), chain.end());
            candidates.push_back(std::move(with_dictionary));
        }
    }
    ChainEncodeResult best;
    GraphChain best_chain;
    std::uint64_t best_size = static_cast<std::uint64_t>(-1);
    bool have_best = false;
    std::vector<uint64_t> costs(candidates.size(),UINT64_MAX);
    size_t winner=0;
    size_t budget=8u<<20;
    std::map<size_t,ChainEncodeResult> runners;
    auto retain=[&](size_t id, ChainEncodeResult&& value) {
        const auto bytes=payload_size(value);
        if (config_.decode_slack && bytes<=budget) {
            budget-=bytes;
            runners.emplace(id,std::move(value));
        }
    };

    for (std::size_t index = 0; index < candidates.size(); ++index) {
        check_deadline(config_.deadline);
        const GraphChain& chain = candidates[index];
        try {
            ChainEncodeResult encoded = encode_chain(chain, block);
            const auto charge = turbo && chain.front().params.has("dict")
                ? config_.dictionary_charge : 0;
            const std::uint64_t size = payload_size(encoded) + charge;
            costs[index]=size;
            if (!have_best || size < best_size) {
                if (have_best) retain(winner,std::move(best));
                winner=index;
                best = std::move(encoded);
                best_chain = chain;
                best_size = size;
                have_best = true;
            } else if (size<=best_size+best_size*config_.decode_slack/100) {
                retain(index,std::move(encoded));
            }
        } catch (const std::bad_alloc&) {
            throw;
        } catch (const std::exception& error) {
            // 极端模式下，某个候选失败不应影响整体压缩；第一个候选失败则需要回退。
            if (index == 0 && candidates.size() == 1) {
                std::fprintf(stderr, "警告: 候选 %s 编码失败: %s\n",
                             chain_description(chain).c_str(), error.what());
            }
        }
    }

    // Estimate read latency only for graphs inside the actual block budget.
    // Keep the minimum fixed so a sequence of local trades cannot exceed it.
    if (config_.decode_slack && have_best && best_size<block.size()+4) {
        // A 1% budget is strict, including for exact multiples of 100.
        const auto bound=best_size+(config_.decode_slack==1
            ? (best_size ? (best_size-1)/100 : 0)
            : best_size*config_.decode_slack/100);
        if (block.size()+4<=bound) {
            if (config_.stats) ++config_.stats->speed_swaps;
            // Raw bytes require no decompression.
            have_best=false;
        } else if (std::count_if(costs.begin(),costs.end(),[&](auto n){return n<=bound;})>1) {
            auto fastest=Deadline::duration::max();
            const size_t original=winner;
            for (size_t j=0;j<candidates.size();++j) {
                if (costs[j]>bound) continue;
                check_deadline(config_.deadline);
                ChainEncodeResult trial;
                const auto saved=runners.find(j);
                if (j!=original && saved==runners.end()) trial=encode_chain(candidates[j],block);
                const auto& frame=j==original ? best : saved!=runners.end() ? saved->second : trial;
                const auto start=std::chrono::steady_clock::now();
                const auto restored=decode_chain(candidates[j],frame.data,frame.node_metadata);
                const auto elapsed=std::chrono::steady_clock::now()-start;
                if (!std::equal(block.begin(),block.end(),restored.begin(),restored.end()))
                    fail("候选图未通过解码验证");
                if (elapsed<fastest || (elapsed==fastest && costs[j]<costs[winner])) {
                    fastest=elapsed;
                    winner=j;
                }
            }
            if (winner!=original) {
                if (config_.stats) ++config_.stats->speed_swaps;
                best_chain=candidates[winner];
                const auto saved=runners.find(winner);
                best=saved==runners.end() ? encode_chain(best_chain,block) : std::move(saved->second);
                best_size=costs[winner];
            }
        }
    }

    if (turbo && config_.stats && (!have_best || best_size >= block.size() ||
        chain_key(best_chain) == chain_key(base_candidates.front()))) ++config_.stats->model_fallbacks;
    const std::uint64_t raw_size = block.size();
    if (!have_best || best_size >= raw_size + 4) {
        ChainEncodeResult stored = encode_chain({GraphNode("store.v1")}, block);
        result.chain = {GraphNode("store.v1")};
        result.payload = std::move(stored.data);
        result.metadata = std::move(stored.node_metadata);
        return result;
    }

    if (config_.stats && !proposed_key.empty() && chain_key(best_chain)==proposed_key)
        ++config_.stats->accepted;
    result.chain = std::move(best_chain);
    result.payload = std::move(best.data);
    result.metadata = std::move(best.node_metadata);
    return result;
}

} // namespace ac
