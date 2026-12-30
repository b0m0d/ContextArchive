#pragma once
#include "ac/xf_types.hpp"
#include <cstddef>
#include <string>
#include <vector>
namespace ac::xf {
bool mixed_encode(const std::vector<std::string>& names, const Blobs& data, Blob& out);
bool mixed_decode(const Blob& encoded, const std::vector<std::size_t>& sizes, Blobs& out);
// First length covers control/recipe bytes; the remainder are homogeneous lane byte lengths.
// Optional transport hint only. The inverse uses only the frame and the compact manifest.
bool mixed_lane_sizes(const Blob& encoded, const std::vector<std::size_t>& sizes,
                      std::vector<std::size_t>& lengths);
}

