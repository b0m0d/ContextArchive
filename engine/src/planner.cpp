#include "ac/planner.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <string>

namespace ac {

std::string_view to_string(CompressionMode mode) {
    switch (mode) {
        case CompressionMode::Dense: return "dense";
        case CompressionMode::Fast: return "fast";
        case CompressionMode::Balanced: return "balanced";
        case CompressionMode::Extreme: return "extreme";
        case CompressionMode::Store: return "store";
        case CompressionMode::Auto: return "auto";
    }
    return "balanced";
}

CompressionMode parse_mode(std::string_view text) {
    if (text == "dense" || text == "高密度") return CompressionMode::Dense;
    if (text == "fast" || text == "速度优先") return CompressionMode::Fast;
    if (text == "balanced" || text == "均衡") return CompressionMode::Balanced;
    if (text == "auto" || text == "自动") return CompressionMode::Auto;
    if (text == "extreme" || text == "max" || text == "极限") return CompressionMode::Extreme;
    if (text == "store" || text == "存储") return CompressionMode::Store;
    fail("未知的压缩模式: " + std::string(text));
}

namespace {

GraphNode lz_node(int level) {
    return GraphNode("lz77h.v1", CodecParams{{"level", std::to_string(level)}});
}

GraphNode lz_greedy_node(int level) {
    return GraphNode("lz77h.v1",
                     CodecParams{{"level", std::to_string(level)}, {"lazy", "0"}});
}

GraphNode rle_node() { return GraphNode("rle.v1"); }
GraphNode bcj_node() { return GraphNode("bcj.v1"); }
GraphNode rans_node() { return GraphNode("rans.v1"); }
GraphNode bitshuffle_node(int block) {
    return GraphNode("bitshuffle.v1", CodecParams{{"block", std::to_string(block)}});
}
GraphNode bwt_node() { return GraphNode("bwt.v1"); }
GraphNode mtf_node() { return GraphNode("mtf.v1"); }
GraphNode delta_node(int width) {
    return GraphNode("delta.v1", CodecParams{{"width", std::to_string(width)}});
}

// 把链中的 lz77h 节点替换为关闭惰性匹配的贪心版本（若尚未显式指定）。
GraphChain greedy_variant(const GraphChain& chain) {
    GraphChain result;
    bool changed = false;
    for (const GraphNode& node : chain) {
        if (node.codec == "lz77h.v1" && !node.params.has("lazy")) {
            std::map<std::string, std::string> values = node.params.values();
            values["lazy"] = "0";
            result.emplace_back(node.codec, CodecParams(std::move(values)));
            changed = true;
        } else {
            result.push_back(node);
        }
    }
    return changed ? result : GraphChain{};
}

} // namespace

namespace {

struct AutoRule {
    bool valid = false;
    std::string feature;
    double threshold = 0.0;
    bool fast_above = true;
};

AutoRule load_auto_rule(const std::string& path) {
    AutoRule rule;
    if (path.empty()) return rule;
    std::ifstream input(path);
    if (!input) return rule;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.front() == '#') continue;
        const auto equal = line.find('=');
        if (equal == std::string::npos) continue;
        const std::string key = line.substr(0, equal);
        const std::string value = line.substr(equal + 1);
        if (key == "feature") {
            rule.feature = value;
        } else if (key == "threshold") {
            try {
                std::size_t used = 0;
                rule.threshold = std::stod(value, &used);
                rule.valid = used == value.size();
            } catch (const std::exception&) {
                rule.valid = false;
            }
        } else if (key == "fast_if") {
            if (value == "above") rule.fast_above = true;
            else if (value == "below") rule.fast_above = false;
            else rule.valid = false;
        }
    }
    if (rule.feature != "entropy" && rule.feature != "text_ratio" &&
        rule.feature != "zero_ratio" && rule.feature != "run_ratio" &&
        rule.feature != "size_log") {
        rule.valid = false;
    }
    return rule;
}

double auto_feature(const Features& features, const std::string& name) {
    if (name == "entropy") return features.entropy;
    if (name == "text_ratio") return features.text_ratio;
    if (name == "zero_ratio") return features.zero_ratio;
    if (name == "run_ratio") return features.run_ratio;
    if (name == "size_log") {
        return std::log10(static_cast<double>(features.size) + 1.0);
    }
    return 0.0;
}

} // namespace

CompressionMode choose_auto_mode(const Features& features, const PlannerConfig& config) {
    // 学习策略只覆盖 fast/balanced；保留不可压缩数据的安全快速路径。
    if (features.size < 1024 || features.entropy > 7.9) return CompressionMode::Fast;
    std::string policy_path = config.auto_policy_path;
    if (policy_path.empty()) policy_path = "intelligence/auto_policy.txt";
    const AutoRule rule = load_auto_rule(policy_path);
    if (rule.valid) {
        const bool fast = rule.fast_above
                              ? auto_feature(features, rule.feature) >= rule.threshold
                              : auto_feature(features, rule.feature) < rule.threshold;
        return fast ? CompressionMode::Fast : CompressionMode::Balanced;
    }
    // 无策略文件时使用内置规则。
    if (features.zero_ratio > 0.3 || features.run_ratio > 0.4) {
        return CompressionMode::Fast;
    }
    if (features.executable_hint) return CompressionMode::Balanced;
    if (features.text_ratio > 0.55 && features.entropy < 6.8) {
        return CompressionMode::Balanced;
    }
    if (features.printable_ratio < 0.2 && features.run_ratio < 0.05) {
        return CompressionMode::Fast;
    }
    return CompressionMode::Balanced;
}

GraphChain heuristic_chain(const Features& features, const PlannerConfig& config) {
    const int level = std::clamp(config.level, 1, 9);
    if (config.mode == CompressionMode::Dense) return {GraphNode("cm.v1")};
    if (config.mode == CompressionMode::Store) return {GraphNode("store.v1")};
    if (config.mode == CompressionMode::Auto) {
        PlannerConfig resolved = config;
        resolved.mode = choose_auto_mode(features, config);
        return heuristic_chain(features, resolved);
    }

    if (config.mode == CompressionMode::Fast) {
        if (features.size < 1024) return {GraphNode("store.v1")};
        if (features.executable_hint) return {bcj_node(), lz_node(std::min(level, 3))};
        if (features.zero_ratio > 0.5 || features.run_ratio > 0.5) {
            return {rle_node(), lz_node(1)};
        }
        if (features.entropy > 7.9) return {GraphNode("store.v1")};
        return {lz_node(std::min(level, 3))};
    }

    // Balanced / Extreme 的基础规则。
    if (features.size < 256) return {GraphNode("store.v1")};
    if (features.executable_hint) return {bcj_node(), lz_node(level)};
    if (features.entropy > 7.95 && features.run_ratio < 0.02) {
        return {GraphNode("store.v1")};
    }
    if (features.zero_ratio > 0.2 || features.run_ratio > 0.3) {
        return {rle_node(), lz_node(level)};
    }
    if (features.printable_ratio < 0.6 &&
        features.delta_entropy + 0.35 < features.entropy) {
        return {delta_node(1), lz_node(level)};
    }
    return {lz_node(level)};
}

std::vector<GraphChain> candidate_chains(const Features& features,
                                         const PlannerConfig& config) {
    std::vector<GraphChain> candidates;
    if (config.mode == CompressionMode::Dense) return {{GraphNode("cm.v1")}};
    if (config.mode == CompressionMode::Auto) {
        PlannerConfig resolved = config;
        resolved.mode = choose_auto_mode(features, config);
        return candidate_chains(features, resolved);
    }
    if (config.mode == CompressionMode::Store) {
        candidates.push_back({GraphNode("store.v1")});
        return candidates;
    }
    if (config.mode == CompressionMode::Fast) {
        candidates.push_back(heuristic_chain(features, config));
        return candidates;
    }

    const int level = std::clamp(config.level, 1, 9);
    if (config.mode==CompressionMode::Extreme && features.size>=8192) {
        candidates.push_back({GraphNode("lzrans.v1")});
        candidates.push_back({GraphNode("cm.v2")});
    }
    if (config.mode == CompressionMode::Balanced) {
        GraphChain chain = heuristic_chain(features, config);
        candidates.push_back(chain);
        if (features.size>=8192) candidates.push_back({GraphNode("lzrans.v1")});
        // 对结构化 / 重复模式数据，贪心匹配常常比惰性匹配更省距离码，
        // 因此平衡模式同时尝试贪心变体，由试压缩决定最终方案。
        GraphChain greedy = greedy_variant(chain);
        if (!greedy.empty()) candidates.push_back(greedy);
        if (chain.size() == 1 && chain[0].codec == "lz77h.v1") {
            // 对文本类数据，平衡模式额外尝试 RLE 前缀，避免连续空白拖慢 LZ77。
            if (features.text_ratio > 0.6 && features.run_ratio > 0.05) {
                candidates.push_back({rle_node(), lz_node(level)});
                candidates.push_back({rle_node(), lz_greedy_node(level)});
            }
        }
        return candidates;
    }

    // Extreme：多种候选，实际试压缩后选最小。极限模式固定使用最高搜索级别。
    const int high_level = 9;
    candidates.push_back({lz_node(high_level)});
    candidates.push_back({lz_greedy_node(high_level)});
    candidates.push_back({rans_node()});
    if (features.executable_hint) {
        candidates.push_back({bcj_node(), lz_node(high_level)});
        candidates.push_back({bcj_node(), lz_greedy_node(high_level)});
    }
    if (features.printable_ratio < 0.7 && features.size >= 4096) {
        candidates.push_back({bitshuffle_node(16), rans_node()});
        candidates.push_back(graph_from_text(
            "in:split:a+b|a:delta.v1(width=1)->rans.v1:x|b:lz77h.v1:y|x+y:join:out"));
    }
    candidates.push_back({lz_node(std::max(1, high_level - 3))});
    if (features.zero_ratio > 0.05 || features.run_ratio > 0.1) {
        candidates.push_back({rle_node(), lz_node(high_level)});
        candidates.push_back({rle_node(), lz_greedy_node(high_level)});
    }
    if (features.printable_ratio < 0.7) {
        candidates.push_back({delta_node(1), lz_node(high_level)});
        candidates.push_back({delta_node(4), lz_node(high_level)});
    }
    // BWT 流水线：块太大时耗时明显，限制在 8 MB 以内的文本型数据。
    if (features.size >= 4096 && features.size <= 8u * 1024u * 1024u &&
        features.printable_ratio > 0.5 && features.entropy < 7.0) {
        candidates.push_back({bwt_node(), mtf_node(), rle_node(), lz_node(high_level)});
        candidates.push_back({bwt_node(), mtf_node(), rans_node()});
    }
    return candidates;
}

} // namespace ac
