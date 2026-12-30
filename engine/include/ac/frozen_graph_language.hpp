#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace ac::frozen8 {

// Encoder/training contract only; these are not ACP graph-table indices.
inline constexpr std::string_view language = "g6-frozen8-v1";
inline constexpr std::string_view policy = "single-full-v2";
enum Candidate : std::size_t { store, zstd1, zstd3, zstd5, delta1, delta4, stride2, bitshuffle32 };
inline constexpr std::array<std::string_view, 8> chains{
    "store.v1",
    "zstd.v1(level=1)",
    "zstd.v1(level=3)",
    "zstd.v1(level=5)",
    "delta.v1(width=1)->zstd.v1(level=3)",
    "delta.v1(width=4)->zstd.v1(level=3)",
    "stride.v1(lag=2)->zstd.v1(level=3)",
    "bitshuffle.v1(block=32)->zstd.v1(level=3)",
};
inline constexpr std::size_t max_block_bytes = 1u << 20;
inline constexpr std::size_t full_attempts = 1;
inline constexpr std::size_t probe_attempts = 2;
inline constexpr std::size_t probe_span_max = 4096;
inline constexpr std::size_t probe_span_min = 256;
inline constexpr std::size_t probe_alignment = 32;
inline constexpr std::size_t probe_raw_divisor = 24;
inline constexpr std::size_t probe_margin_percent = 1;

} // namespace ac::frozen8
