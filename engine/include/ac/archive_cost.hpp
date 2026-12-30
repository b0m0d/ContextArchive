#pragma once
// Encoder-side accounting that mirrors the ACP graph-table serialization.
// Keeping this formula next to the planner avoids the old 24/64/128-byte
// guesses drifting away from the writer format.

#include "ac/pipeline.hpp"

#include <cstdint>

namespace ac {

// Inputs are complete physical archives, not costs computed independently per chunk.
// Split the integer product so even near UINT64_MAX the allowance never overflows.
constexpr bool archive_fits_decode_tolerance(std::uint64_t strict_bytes,std::uint64_t fast_bytes,unsigned bp) {
    if (bp>100) return false;
    if (fast_bytes<=strict_bytes) return true;
    const auto extra=(strict_bytes/10000)*bp+((strict_bytes%10000)*bp)/10000;
    return fast_bytes-strict_bytes<=extra;
}

// Bytes added to the Graph Table when one new graph entry is registered:
//   u32 id + u16 node_count + per node (string16 codec + u16 param_count +
//   per parameter string16 name/value).
// The table's u32 entry count and dictionary prefix are shared by all graphs
// and are deliberately not charged to a single block.
inline std::uint64_t graph_entry_bytes(const GraphChain& chain) {
    std::uint64_t bytes = 4 + 2;
    for (const auto& node : chain) {
        bytes += 2 + node.codec.size();
        bytes += 2;
        for (const auto& [name, value] : node.params.values())
            bytes += 2 + name.size() + 2 + value.size();
    }
    return bytes;
}

// Chunk Table record: 32 fixed bytes (three u32 ids/flags, one u64 offset,
// three u32 sizes/checksum) plus a u32-length-prefixed metadata blob. The
// caller adds metadata.size().
inline constexpr std::uint64_t kChunkTableFixedBytes = 32 + 4;

}  // namespace ac
