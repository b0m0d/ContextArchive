#include "ac/xf_own_lz.hpp"
#include "ac/registry.hpp"
#include <algorithm>

namespace ac::xf {
namespace {
// Fixed, implicit 1-MiB partitions cap parser memory and permit arbitrary stream sizes.
// ID 5: lz77h.v1 level=6 lazy=true; ID 6: lzrans.v2 lazy=1. No variable params,
// dictionary, or external metadata. Wire: (u32le frame_length, native frame)*.
constexpr size_t part = 1u<<20;
const char* codec_name(int id) {
    return id==5 ? "lz77h.v1" : id==6 ? "lzrans.v2" : nullptr;
}
CodecParams profile(int id) {
    if(id==5) return {{"level","6"},{"lazy","true"}};
    return {{"lazy","1"}};
}
}
bool own_lz_encode(int id,const Blob& input,Blob& output) {
    auto name=codec_name(id);
    if(!name || input.empty()) return false;
    try {
        auto& codec=CodecRegistry::instance().require(name);
        const auto params=profile(id);
        Blob result;
        ByteView src(input);
        while(!src.empty()) {
            const size_t n=std::min(part,src.size());
            auto e=codec.encode(src.first(n),params);
            if(!e.metadata.empty() || e.data.empty() || e.data.size()>UINT32_MAX) return false;
            put_bytes32(result,e.data);
            // Future frames only add bytes; store already beats this profile.
            if(result.size()>=input.size()) return false;
            src=src.subspan(n);
        }
        output=std::move(result);
        return true;
    } catch(const Error&) {return false;}
}
bool own_lz_decode(int id,const Blob& input,size_t expected,Blob& output) {
    auto name=codec_name(id);
    if(!name || !expected || input.size()>=expected) return false;
    try {
        auto& codec=CodecRegistry::instance().require(name);
        const auto params=profile(id);
        Reader r(input);
        Blob result;
        while(result.size()<expected) {
            const size_t n=std::min(part,expected-result.size());
            auto frame=r.bytes(r.u32());
            Reader prefix(frame);
            if(id==5 && prefix.u8()!=1) return false;
            if(prefix.u32()!=n) return false;
            auto d=codec.decode(frame,{},params);
            if(d.data.size()!=n) return false;
            result.insert(result.end(),d.data.begin(),d.data.end());
        }
        r.expect_end();
        output=std::move(result);
        return true;
    } catch(const Error&) {return false;}
}
}
