#pragma once
#include "ac/analyzer.hpp"
#include "ac/pipeline.hpp"

namespace ac {
using Signals = std::array<double, 45>;
Signals block_signals(ByteView data, const Features& features);
const std::vector<GraphChain>& model_chains();

class BlockModel {
    struct Node { int feature; double value; unsigned right; };
    struct Forest {
        std::vector<unsigned> roots;
        std::vector<Node> nodes;
        double predict(const Signals&) const;
    };
    std::array<std::array<Forest, 4>, 10> models;
public:
    explicit BlockModel(const std::string& path, bool routes=false);
    bool has_memory() const { return !models[0][3].roots.empty(); }
    std::array<double, 4> predict(unsigned index, const Signals& x) const;
    std::vector<GraphChain> shortlist(const Signals& x, unsigned speed, unsigned memory) const;
};
} // namespace ac
