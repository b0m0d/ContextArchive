#pragma once
#include "ac/xf_types.hpp"
#include <string>
#include <vector>
namespace ac {
namespace xf {
bool afm_encode(const std::vector<std::string> &names, const Blobs &data,
                Blob &out);
bool afm_decode(const Blob &encoded, const std::vector<size_t> &sizes,
                Blobs &out);
bool tzif_encode(const std::vector<std::string> &names, const Blobs &data,
                 Blob &out);
bool tzif_decode(const Blob &encoded, const std::vector<size_t> &sizes,
                 Blobs &out);
bool afm_lane_sizes(const Blob &, const std::vector<size_t> &,
                    std::vector<size_t> &);
bool tzif_lane_sizes(const Blob &, const std::vector<size_t> &,
                     std::vector<size_t> &);
} // namespace xf
} // namespace ac
