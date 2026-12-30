#pragma once
// Encoder-only archive budget. Never referenced by the archive format or decoder.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <vector>

namespace ac { namespace stage9_budget {
struct Probe {
    uint64_t bytes=0, size=0;
    bool dense=false;
    std::vector<uint64_t> anchors;
    std::array<uint64_t,4> identity{};
};
inline uint64_t fingerprint(const unsigned char* p,size_t n) {
    uint64_t h=14695981039346656037ull;
    while(n--){h^=*p++;h*=1099511628211ull;}
    return h;
}
inline bool encoded_header(const unsigned char* p,size_t n) {
    if(n<32)return false;
    if(!std::memcmp(p,"PK\x03\x04",4))return (p[8]==8 || p[8]==93) && p[9]==0;
    if(!std::memcmp(p,"\x89PNG\r\n\x1a\n",8))return !std::memcmp(p+12,"IHDR",4);
    if(p[0]==255 && p[1]==216 && p[2]==255)return p[3]>=0xc0 && p[3]<=0xfe;
    if(!std::memcmp(p,"%PDF-1.",7)||!std::memcmp(p,"%PDF-2.",7))return p[7]>='0' && p[7]<='9';
    if(!std::memcmp(p,"RIFF",4))return !std::memcmp(p+8,"WEBP",4);
    if(!std::memcmp(p,"\x1f\x8b\x08",3))return !(p[3]&0xe0);
    if(!std::memcmp(p,"\x28\xb5\x2f\xfd",4)||!std::memcmp(p,"\xfd\x37\x7a\x58\x5a\x00",6))return true;
    if(!std::memcmp(p,"OggS",4))return p[4]==0;
    if(!std::memcmp(p+4,"ftyp",4))return p[0]==0 && p[1]==0;
    return false;
}
inline Probe sample(const fs::path& file,uint64_t size) {
    Probe out; out.size=size;
    if(size<4096)return out;
    constexpr size_t W=1024;
    const std::array<uint64_t,4> pos={0,(size-W)/3,2*(size-W)/3,size-W};
    std::ifstream in(file,std::ios::binary);
    std::array<unsigned char,W> b{};
    bool known=false;unsigned dense=0;
    for(size_t k=0;k<pos.size();++k){
        in.clear();in.seekg(std::streamoff(pos[k]));
        if(!in.read(reinterpret_cast<char*>(b.data()),W))fail("archive budget preflight could not read source");
        out.bytes+=W;
        if(!k)known=encoded_header(b.data(),W);
        out.identity[k]=fingerprint(b.data(),W);
        if(!k)continue;
        std::array<unsigned,W> sym{};for(auto v:b)++sym[v];
        double h=0;unsigned peak=0;
        for(auto n:sym)if(n){double p=double(n)/W;h-=p*std::log2(p);peak=std::max(peak,n);}
        if(h>=7.2 && peak<W/10)++dense;
        if(h<5.0)continue;
        // Smallest hash per 256-byte region; unaligned insertions do not have to
        // preserve 32-byte boundaries. Hash collisions only retain more search.
        for(size_t i=0;i<W;i+=256){
            uint64_t best=UINT64_MAX;
            for(size_t j=i;j+32<=i+256;++j)best=std::min(best,fingerprint(b.data()+j,32));
            out.anchors.push_back(best);
        }
    }
    out.dense=known && dense>=2;
    std::sort(out.anchors.begin(),out.anchors.end());
    out.anchors.erase(std::unique(out.anchors.begin(),out.anchors.end()),out.anchors.end());
    return out;
}
struct Audit {
    std::vector<uint8_t> floor;
    uint64_t bytes=0,dense=0,related=0,cap=0,us=0;
    std::string reason="quality";
};
template<class Files,class Entries,class Check>
Audit plan(const Files& files,const Entries& entries,uint64_t total,Check check){
    Audit a;
    if(files.size()<2 || files.size()>128 || !total || total>(16u<<20)){a.reason="quality-out-of-scope";return a;}
    auto start=std::chrono::steady_clock::now();
    a.floor.resize(entries.size(),0);
    std::set<std::pair<uint64_t,std::array<uint64_t,4>>> seen;
    std::map<uint64_t,std::vector<size_t>> owners;
    std::vector<Probe> probes;std::set<size_t> related;
    bool duplicate=false;
    for(size_t i=0;i<files.size();++i){
        check();const auto id=files[i].entry_index;
        auto p=sample(files[i].source,entries[id].size);a.bytes+=p.bytes;
        if(p.bytes && !seen.emplace(p.size,p.identity).second)duplicate=true;
        std::map<size_t,unsigned> matched;
        for(auto anchor:p.anchors){
            auto& prior=owners[anchor];for(auto n:prior)if(++matched[n]==3){related.insert(n);related.insert(i);}
            prior.push_back(i);
        }
        if(p.dense){a.floor[id]=1;a.dense+=p.size;}
        probes.push_back(std::move(p));
    }
    for(auto i:related){a.related+=probes[i].size;a.floor[files[i].entry_index]=0;}
    if(duplicate)a.reason="quality-possible-duplicate";
    else if(a.related*4>=total)a.reason="quality-related";
    else if(a.dense*5<total*4)a.reason="quality-no-dense-majority";
    else {
        bool residual=false;for(auto& f:files)if(entries[f.entry_index].size && !a.floor[f.entry_index])residual=true;
        a.cap=residual?2:1;a.reason=residual?"hybrid-floor-selective":"encoded-terminal-floor";
    }
    a.us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
    return a;
}
} }
