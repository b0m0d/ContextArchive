#pragma once
#include "ac/pipeline.hpp"

namespace ac {
// Immutable weights shared across block workers. All attention state is local.
class GraphPolicy {
    std::vector<float> weights_;
    struct Node {
        int feature;
        float threshold;
        unsigned left, right;
        std::string graph;
    };
    std::vector<Node> nodes_;
    bool swift_=false;
public:
    bool direct() const { return !nodes_.empty(); }
    explicit GraphPolicy(const std::string& path);
    std::string generate(ByteView block, bool speed) const;
};
}
