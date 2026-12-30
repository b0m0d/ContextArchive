#pragma once
#include "ac/common.hpp"
#include <array>
#include <deque>

namespace ac {
using Sketch = std::array<std::uint32_t, 32>;
Sketch sketch_block(ByteView data);
unsigned matching_buckets(const Sketch& a, const Sketch& b);
Bytes make_patch(ByteView base, ByteView target);
Bytes apply_patch(ByteView base, ByteView patch, std::size_t expected);

// Probe sparse anchors before encoding a literal. Only independent blocks
// enter the index; a returned patch cannot create a dependency chain.
class SparseBases {
    struct Base {
        uint32_t id;
        Bytes data;
        size_t packed;
    };
    struct Anchor { uint32_t serial=0, offset=0; };
    std::vector<Anchor> slots_;
    std::deque<Base> bases_;
    size_t retained_=0;
    uint32_t serial_=0;
public:
    size_t size() const { return bases_.size(); }
    void remember(uint32_t id, ByteView data, size_t packed);
    Bytes probe(ByteView data, uint32_t& ref, uint64_t& candidates) const;
};

// Fixed-size content signatures for pre-encoding cross-block decisions.
struct ReuseSignature {
    std::array<uint64_t,12> minima{};
    std::array<uint32_t,96> fragments{};
    uint64_t head=0,tail=0;
};
ReuseSignature reuse_signature(ByteView block);
unsigned reuse_score(const ReuseSignature& a,const ReuseSignature& b);
unsigned shared_fragments(const ReuseSignature& a,const ReuseSignature& b);
Bytes reuse_patch(ByteView base,ByteView target,size_t limit);
} // namespace ac
