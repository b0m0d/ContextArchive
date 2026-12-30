#include "../src/dynamic_residual_ops.hpp"
#include "../src/dynamic_residual_search.hpp"
#include "ac/registry.hpp"
#include <algorithm>
#include <iostream>
#include <random>
#include <set>

int main() {
    ac::register_builtin_codecs();
    std::mt19937 rng(17041);
    ac::Bytes noise(4096);
    for (auto& b : noise) b = std::uint8_t(rng());
    ac::Bytes text;
    for (int i = 0; i < 180; ++i) {
        const std::string line = "row " + std::to_string(i) + ",kind=alpha,value=" +
            std::to_string(i * 3) + "\n";
        text.insert(text.end(), line.begin(), line.end());
    }

    // 1. Every structural/format-aware operator is offered on every residual,
    // not only after a format predicate.  This is the difference between an
    // operator library and a hand-written pipeline.
    const std::vector<std::string> required = {
        "bcj.v2", "bitshuffle.v1", "bwt.v1", "cjk.v1", "delta.v1",
        "jsonarray.v1", "jsonarray.v2", "jsoncols.v1", "jsonorder.v1",
        "jsonorder.v2", "jsonorder.v3", "mtf.v1", "pagereorder.v1",
        "recordcols.v1", "rle.v1", "wrt.v1", "xmill.v1"
    };
    for (const auto* sample : {&noise, &text}) {
        auto found = ac::dynamic::discover_uniform(ac::ByteView(*sample), ac::dynamic::Kind::Bytes);
        std::set<std::string> names;
        for (const auto& p : found) {
            const auto at = p.op.find('(');
            names.insert(at == std::string::npos ? p.op : p.op.substr(0, at));
        }
        for (const auto& name : required)
            if (!names.contains(name)) {
                std::cerr << "uniform discovery missing " << name << "\n";
                return 1;
            }
    }

    // 2. Parameter evidence may come from a distributed window; the prefix
    // itself is uniform random and carries no such evidence.
    ac::Bytes hidden(200000);
    for (auto& b : hidden) b = std::uint8_t(rng());
    constexpr std::size_t begin = 90000;
    for (std::size_t i = 0; i < 32768; ++i) hidden[begin + i] = std::uint8_t((i / 3) & 255);
    auto pre = ac::dynamic::discover_uniform(ac::ByteView(hidden).first(24576), ac::dynamic::Kind::Bytes);
    const auto has_stride = [](const auto& v) {
        return std::any_of(v.begin(), v.end(), [](const ac::dynamic::Proposal& p) {
            return p.op.rfind("stride.v1(lag=", 0) == 0;
        });
    };
    if (has_stride(pre)) return 2; // prefix has no evidence...
    auto spread = ac::dynamic::discover_lag_windows(ac::ByteView(hidden));
    if (!has_stride(spread)) return 3; // ...but a distributed window does.
    ac::Bytes pure_noise(200000);
    for (auto& b : pure_noise) b = std::uint8_t(rng());
    if (!ac::dynamic::discover_lag_windows(ac::ByteView(pure_noise)).empty()) return 4;

    // 3. Uniform operator proposals must remain reversible through the
    // existing graph executor on both random and structured data.
    for (const auto* sample : {&noise, &text}) {
        for (const auto& p : ac::dynamic::discover_uniform(ac::ByteView(*sample), ac::dynamic::Kind::Bytes)) {
            if (p.arity != 1) continue;
            if (p.op.rfind("stride.", 0) == 0) continue;
            try {
                auto graph = ac::parse_chain(p.op + "->store.v1");
                auto encoded = ac::encode_chain(graph, ac::ByteView(*sample));
                auto restored = ac::decode_chain(graph, encoded.data, encoded.node_metadata);
                if (!std::equal(restored.begin(), restored.end(), sample->begin(), sample->end())) return 5;
            } catch (const ac::Error&) {
                // Operators with a strict structural contract reject
                // inapplicable inputs; no silent lossy parse is admitted.
            }
        }
    }
    // 4. The geometry refinement gets a predictor/layout subset through a
    // uniform filter: arithmetic/predictor shapes only, no format names.
    // bitshuffle stays in the main beam but is excluded from this second pass.
    {
        ac::PlannerConfig cfg;
        cfg.generic_search = true;
        ac::dynamic::SampleCostCache cache;
        ac::dynamic::Search search(cfg, text.size(), cache);
        search.set_action_cap(4000);
        ac::dynamic::Stream s{ac::dynamic::Kind::Bytes, text};
        auto all = search.propose(s);
        bool saw_non_geometry = false;
        for (const auto& p : all)
            if (p.op.rfind("bwt.", 0) == 0 || p.op.rfind("cjk.", 0) == 0) saw_non_geometry = true;
        if (!saw_non_geometry) return 6;
        search.set_geometric_only(true);
        auto shapes = search.propose(s);
        if (shapes.empty()) return 7;
        for (const auto& p : shapes) {
            const bool allowed = p.op == "split" || p.op == "u32" || p.op == "numbers" ||
                p.op == "pack32" || p.op == "delta32" || p.op == "zigzag" ||
                p.op == "csv" || p.op == "tsv" || p.op == "ssv" ||
                p.op.rfind("stride.", 0) == 0 || p.op.rfind("wordplane.", 0) == 0 ||
                p.op.rfind("delta.", 0) == 0;
            if (!allowed) return 8;
        }
    }
    std::cout << "generic operator lattice: uniform proposals, distributed lag evidence, inverse checks\n";
}
