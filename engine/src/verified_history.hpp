// Stage9 opt-in: compare content-addressed 32-byte windows, not file names.
// A fingerprint proposes a match; two non-overlapping byte-verified regions
// dispersed in *both* inputs are required before the existing patch encoder runs.
#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>
namespace ac::verified_history {
struct Anchor { std::uint64_t h; std::uint32_t pos; };
using Marks=std::vector<Anchor>;
inline std::uint64_t mix(std::uint64_t v) {
    v^=v>>30; v*=0xbf58476d1ce4e5b9ULL; v^=v>>27; v*=0x94d049bb133111ebULL; return v^(v>>31);
}
inline Marks sketch(ByteView b) {
    if (b.size()<1024) return {};
    const auto count=std::min<std::size_t>(128,b.size()/256), len=b.size()-31;
    Marks m; m.reserve(count);
    for(std::size_t i=0;i<count;++i) {
        Anchor a{UINT64_MAX,0}; bool found=false;
        for(auto j=i*len/count;j<(i+1)*len/count;++j) {
            std::uint64_t v; std::memcpy(&v,b.data()+j,8);
            if ((v^(v>>8))<<8==0) continue; // repeated byte, e.g. padding
            auto h=mix(v); if(h<a.h) {a={h,static_cast<std::uint32_t>(j)};found=true;}
        }
        if(found) m.push_back(a);
    }
    std::sort(m.begin(),m.end(),[](auto a,auto b){return a.h<b.h || (a.h==b.h && a.pos<b.pos);});
    m.erase(std::unique(m.begin(),m.end(),[](auto a,auto b){return a.h==b.h;}),m.end());
    return m;
}
inline unsigned evidence(ByteView a,const Marks& am,ByteView b,const Marks& bm) {
    // Short direct dependency only; extracting a single target decodes at most
    // its bytes plus a literal base <= 2x target. Target can grow up to 3x.
    if (a.size()>2*b.size() || b.size()>3*a.size()) return 0;
    std::size_t i=0,j=0, alo=a.size(),ahi=0,blo=b.size(),bhi=0; unsigned hits=0; bool interior=false;
    while(i<am.size() && j<bm.size()) {
        auto x=am[i], y=bm[j];
        if(x.h<y.h){++i;continue;} if(y.h<x.h){++j;continue;} ++i;++j;
        if(std::memcmp(a.data()+x.pos,b.data()+y.pos,32)!=0) continue;
        interior |= x.pos >= a.size()/10 && x.pos+32 <= a.size()-a.size()/10 &&
                    y.pos >= b.size()/10 && y.pos+32 <= b.size()-b.size()/10;
        ++hits; alo=std::min<std::size_t>(alo,x.pos); ahi=std::max<std::size_t>(ahi,x.pos);
        blo=std::min<std::size_t>(blo,y.pos); bhi=std::max<std::size_t>(bhi,y.pos);
    }
    auto spread=std::max<std::size_t>(256,std::min(a.size(),b.size())/12);
    return interior && hits>=2 && ahi-alo>=spread && bhi-blo>=spread ? hits : 0;
}
} // namespace ac::verified_history