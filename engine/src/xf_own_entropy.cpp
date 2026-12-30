#include "ac/xf_own_entropy.hpp"
#include "ac/registry.hpp"
namespace ac::xf {
namespace {
const char* name(int id) { return id==3?"huffman.byte.v1":id==4?"rans.v2":nullptr; }
}
bool own_entropy_encode(int id,const Blob& input,Blob& output) {
    const auto* tag=name(id);
    if(!tag || input.size()>(64u<<20)) return false;
    try {
        register_builtin_codecs();
        auto result=CodecRegistry::instance().require(tag).encode(input,{});
        if(!result.metadata.empty()) return false;
        output=std::move(result.data); return true;
    } catch(const ac::Error&) {return false;}
}
bool own_entropy_decode(int id,const Blob& input,std::size_t expected,Blob& output){
    const auto* tag=name(id);
    if(!tag || expected>(64u<<20) || input.size()<4) return false;
    try {
        Reader header(input); if(header.u32()!=expected) return false;
        register_builtin_codecs();
        auto result=CodecRegistry::instance().require(tag).decode(input,{},{});
        if(result.data.size()!=expected) return false;
        output=std::move(result.data); return true;
    } catch(const ac::Error&) {return false;}
}
}
