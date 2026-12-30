#pragma once
#include "ac/xf_types.hpp"
namespace ac::xf {
// IDs 5,6: exact XF v1 profiles. Output is published only on success.
bool own_lz_encode(int id, const Blob& input, Blob& output);
bool own_lz_decode(int id, const Blob& input, std::size_t expected, Blob& output);
}
