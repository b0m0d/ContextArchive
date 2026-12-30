#pragma once
#include "ac/xf_types.hpp"
namespace ac::xf {
bool reference_encode(const std::vector<std::string>& names,const Blobs& data,Blob& frame);
bool reference_decode(const Blob& frame,const std::vector<size_t>& sizes,Blobs& data);
}
