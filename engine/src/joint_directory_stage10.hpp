// Stage10 experimental V7 directory metadata. No payload, graph, or path resolution
// semantics are changed: the decoder regenerates exact canonical manifest/index
// bytes before the ordinary validated archive reader uses them.
#pragma once
#include "ac/archive.hpp"
#include <array>
#include <algorithm>
#include <limits>
#include <string>
#include <vector>
namespace ac::joint_directory {
constexpr size_t limit=4u<<20, max_entries=4096;
inline void var(Bytes& out,uint64_t n){
    while(n>=128){out.push_back(static_cast<uint8_t>(n&127)|128);n>>=7;}
    out.push_back(static_cast<uint8_t>(n));
}
inline uint64_t take(ByteView in,size_t& off){
    uint64_t v=0;
    for(unsigned i=0;i<10;++i){
        if(off>=in.size())fail("joint metadata truncated integer");
        auto b=in[off++]; if(i==9 && b>1)fail("joint metadata integer overflow");
        v|=uint64_t(b&127)<<(7*i);
        if(!(b&128)){if(i && (b&127)==0)fail("joint metadata noncanonical integer");return v;}
    }
    fail("joint metadata invalid varint");
}
inline uint64_t zig(uint64_t d){return (d<<1)^(uint64_t(0)-(d>>63));}
inline uint64_t unzig(uint64_t d){return (d>>1)^(uint64_t(0)-(d&1));}
inline uint64_t field(const ArchiveEntry& e,unsigned j){
    switch(j){
    case 0:return static_cast<uint8_t>(e.type);
    case 1:return e.size;case 2:return e.mtime_ms;case 3:return e.first_chunk;
    case 4:return e.chunk_count;default:return e.solid_offset;}
}
inline Bytes encode(const std::vector<ArchiveEntry>& es,ByteView graph,ByteView chunks) {
    if(es.empty() || es.size()>max_entries || graph.size()>limit || chunks.size()>limit-graph.size())return {};
    Bytes b;var(b,graph.size());var(b,chunks.size());
    std::string_view last;
    for(auto& e:es) {
        std::string_view s=e.path;
        size_t common=0;while(common<s.size() && common<last.size() && s[common]==last[common])++common;
        var(b,common);var(b,s.size()-common);
        if(s.size()>65535 || b.size()>limit || s.size()-common>limit-b.size())return {};
        b.insert(b.end(),s.begin()+common,s.end());last=s;
    }
    for(unsigned j=0;j<6;++j){
        uint64_t lastval=0;for(auto& e:es){const auto v=field(e,j);var(b,zig(v-lastval));lastval=v;}
    }
    if(b.size()>limit-graph.size()-chunks.size())return {};
    b.insert(b.end(),graph.begin(),graph.end());b.insert(b.end(),chunks.begin(),chunks.end());
    return b;
}
inline void fixed(Bytes& b,uint64_t val,unsigned n){for(unsigned i=0;i<n;++i)b.push_back(static_cast<uint8_t>(val>>(i*8)));}
inline std::array<Bytes,4> decode(ByteView raw,uint32_t count){
    if(!count || count>max_entries || raw.size()>limit)fail("joint metadata exceeds bounded limit");
    size_t pos=0;uint64_t gs=take(raw,pos),cs=take(raw,pos);
    if(gs>raw.size()-pos || cs>raw.size()-pos-gs)fail("joint metadata invalid subtable lengths");
    size_t end=raw.size()-gs-cs;
    std::vector<std::string> paths;paths.reserve(count);
    std::vector<std::array<uint64_t,6>> rows(count);
    size_t canonical=4+8+size_t(count)*(36+8)+gs+cs; // canonical manifest+index+remaining tables
    if(canonical>limit)fail("joint metadata canonical tables exceed limit");
    auto front=raw.first(end);
    for(uint32_t i=0;i<count;++i){
        uint64_t n=take(front,pos),k=take(front,pos);
        const std::string_view last=i?std::string_view(paths.back()):std::string_view{};
        if(n>last.size() || n>65535 || k>65535-n || k>front.size()-pos || n+k>limit-canonical)
            fail("joint metadata invalid prefix/suffix");
        canonical+=n+k; std::string path(last.substr(0,static_cast<size_t>(n)));
        path.append(reinterpret_cast<const char*>(raw.data()+pos),static_cast<size_t>(k));pos+=size_t(k);
        paths.push_back(std::move(path));
    }
    for(unsigned j=0;j<6;++j){
        uint64_t v=0;for(auto& row:rows){
            v+=unzig(take(front,pos));row[j]=v;
            if((j==0 && v>1) || ((j==3 || j==4) && v>UINT32_MAX))fail("joint metadata field outside range");
        }
    }
    if(pos!=end)fail("joint metadata trailing directory bytes");
    std::array<Bytes,4> out;
    auto& m=out[0];auto& idx=out[3];fixed(m,count,4);fixed(idx,1,4);fixed(idx,count,4);
    for(size_t i=0;i<count;++i){
        const auto& path=paths[i];const auto& row=rows[i];
        fixed(m,path.size(),2);m.insert(m.end(),path.begin(),path.end());fixed(m,row[0],1);fixed(m,0,1);
        fixed(m,row[1],8);fixed(m,row[2],8);fixed(m,row[3],4);fixed(m,row[4],4);fixed(m,row[5],8);
        fixed(idx,row[3],4);fixed(idx,row[4],4);
    }
    out[1].assign(raw.begin()+end,raw.begin()+end+gs);out[2].assign(raw.begin()+end+gs,raw.end());
    return out;
}
} // namespace ac::joint_directory
