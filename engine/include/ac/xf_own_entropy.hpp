#pragma once
#include "ac/xf_types.hpp"
namespace ac::xf {
// Terminal ids 3/4; each input/output stream is limited to 64 MiB of raw bytes.
bool own_entropy_encode(int id,const Blob& input,Blob& output);
bool own_entropy_decode(int id,const Blob& input,std::size_t expected,Blob& output);
}
