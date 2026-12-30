#pragma once
#include "ac/common.hpp"
#include <algorithm>

// Opt-in byte transport. Do not decode pixels, entropy codes, EXIF or ICC.
// The caller's existing lossless syntax port stores every byte not selected,
// including original sizes, frame headers, unknown chunks and all pad bytes.
namespace ac::webp_ports {
inline bool signature(ByteView v) {
    return v.size()>=12 && v[0]=='R' && v[1]=='I' && v[2]=='F' && v[3]=='F'
        && v[8]=='W' && v[9]=='E' && v[10]=='B' && v[11]=='P';
}
inline size_t le32(ByteView v,size_t i) {
    return size_t(v[i])|(size_t(v[i+1])<<8)|(size_t(v[i+2])<<16)|(size_t(v[i+3])<<24);
}
// Classic RIFF, no RF64. Reject trailing bytes outside the declared RIFF.
// Fixed depth: inside ANMF only once. Hard cap counts even zero-length chunks.
template<class Span> void visit(ByteView v,Span span) {
    if(!signature(v) || v.size()>64u*1024*1024 || le32(v,4)!=v.size()-8)
        fail("webp: not a complete bounded RIFF");
    unsigned chunks=0, image_chunks=0;
    auto walk=[&](auto& self,size_t first,size_t end,bool frame)->void {
        for(size_t p=first;p<end;) {
            if(end-p<8 || ++chunks>65536) fail("webp: chunk header/limit");
            const std::string_view tag(reinterpret_cast<const char*>(v.data()+p),4);
            const size_t size=le32(v,p+4), body=p+8, avail=end-body;
            if(size>avail || (size&1)>avail-size) fail("webp: chunk extent");
            if(tag=="ANMF") {
                if(frame || size<16) fail("webp: frame nesting/header");
                self(self,body+16,body+size,true);
            } else if(tag=="ALPH" || tag=="VP8 " || tag=="VP8L") {
                if(size==0) fail("webp: empty image payload");
                if(tag!="ALPH") ++image_chunks;
                span(body,size);
            }
            p=body+size+(size&1);
        }
    };
    walk(walk,12,v.size(),false);
    if(!image_chunks) fail("webp: no image payload");
}
} // namespace ac::webp_ports
