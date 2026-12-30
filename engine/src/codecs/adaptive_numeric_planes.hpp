#pragma once
#include "ac/codec.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#ifdef AC_WITH_ZSTD
#include <zstd.h>
#endif

// Numeric planes, version 1. No typed loads, floating-point arithmetic on data,
// filenames or model deserializers. An entire tile can be rejected. Only
// the encoder discovers the representation; only metadata steers the decoder.
namespace ac::numplanes {
constexpr size_t tile=262144;
inline unsigned width(unsigned m){return m==1||m==4||m==5?2:m==2||m==6?4:m==3?8:1;}
inline unsigned mant(unsigned m){return m==4?10:m==5?7:23;}
inline uint32_t bits(uint32_t z,unsigned m,bool inverse){
    const unsigned M=mant(m),S=width(m)*8-1;
    const uint32_t low=(uint32_t(1)<<M)-1, top=uint32_t(1)<<S, field=top-1-low;
    return inverse ? (z&low)|((z>>1)&field)|((z&(uint32_t(1)<<M))<<(S-M))
                   : (z&low)|((z&field)<<1)|((z>>S)<<M);
}
inline uint32_t word(const uint8_t* p,unsigned w){uint32_t z=0;for(unsigned j=0;j<w;++j)z|=uint32_t(p[j])<<(8*j);return z;}
using Hist=std::array<unsigned,16>;
inline double h(const Hist& a){ unsigned n=0;for(auto v:a)n+=v;if(!n)return 0;double x=0;for(unsigned v:a)if(v)x+=v*std::log2(double(n)/v);return x/n;}
inline double score(ByteView b,unsigned m,unsigned phase,unsigned side){
    unsigned w=width(m);size_t n=(b.size()-phase)/w;
    if(n<96)return -1;
    // Two disjoint stencils; equal sample byte budget for every word size.
    size_t start=side?n/2:0,span=n/2,take=std::min<size_t>(1280/w,span);
    std::array<Hist,8> hi{},lo{}; Hist rawH{},rawL{};
    for(size_t i=0;i<take;++i){
        auto p=b.data()+phase+(start+i*span/take)*w;
        uint32_t z=m>=4?bits(word(p,w),m,false):0;
        for(unsigned j=0;j<w;++j){unsigned a=p[j],v=m>=4?((z>>(j*8))&255u):a;
            ++rawH[a>>4];++rawL[a&15];++hi[j][v>>4];++lo[j][v&15];}
    }
    double e=0;for(unsigned j=0;j<w;++j)e+=h(hi[j])+h(lo[j]);
    return h(rawH)+h(rawL)-e/w-(w-1)*0.022;
}
inline uint8_t discover(ByteView b){
    if(b.size()<1024)return 0;
    // Mode low bits; phase in bits 3..4; backup views for arbitrary alignment.
    double best=.34;unsigned pick=0;
    for(unsigned m=1;m<=6;++m){
        for(unsigned a=0;a<(m>=4?width(m):1);++a){
            double s=score(b,m,a,0);if(s<=best)continue;
            s=std::min(s,score(b,m,a,1));
            if(s>best+.018){best=s;pick=m|(a<<3);}
        }
    }
    return uint8_t(pick);
}
inline bool promising(ByteView b){
    if(b.size()<1024)return false;
    // Bounded, two distant windows: registered graph candidate; never a winner by fiat.
    auto n=std::min<size_t>(12288,b.size());
    return discover(b.subspan((b.size()-n)/2,n))!=0;
}
inline bool valid(unsigned code){unsigned m=code&7,a=code>>3;return code==0||(m>=1&&m<=6&&(m<4?a==0:a<width(m)));}
inline void rearrange(ByteView b,MutByteView out,unsigned code,bool inv){
    if(!valid(code))fail("numplanes1: invalid tile descriptor");
    unsigned m=code&7,p=code>>3,w=width(m);
    if(out.size()!=b.size()||p>b.size())fail("numplanes1: invalid tile shape");
    if(!m){std::copy(b.begin(),b.end(),out.begin());return;}
    auto n=(b.size()-p)/w;
    std::copy_n(b.begin(),p,out.begin());std::copy(b.begin()+p+n*w,b.end(),out.begin()+p+n*w);
    for(size_t i=0;i<n;++i){
        if(m<4){for(unsigned j=0;j<w;++j){auto x=p+i*w+j,y=p+j*n+i;if(inv)out[x]=b[y];else out[y]=b[x];}continue;}
        if(!inv){auto z=bits(word(b.data()+p+i*w,w),m,false);for(unsigned j=0;j<w;++j)out[p+j*n+i]=uint8_t(z>>(8*j));}
        else {uint32_t z=0;for(unsigned j=0;j<w;++j)z|=uint32_t(b[p+j*n+i])<<(8*j);z=bits(z,m,true);for(unsigned j=0;j<w;++j)out[p+i*w+j]=uint8_t(z>>(8*j));}
    }
}
// Size-only pilot, not an estimate of final archive cost. Compare the same
// cheap backend on two disjoint windows and accept only consistent wins.
inline bool supported_by_probes(ByteView b,uint8_t m){
#ifndef AC_WITH_ZSTD
    (void)b;(void)m;return false;
#else
    if(!m||b.size()<2048)return false;
    size_t n=std::min<size_t>(16384,b.size()/2);Bytes rearr(n),tmp(ZSTD_compressBound(n));
    for(unsigned j=0;j<2;++j){
        size_t at=(j?3:1)*(b.size()-n)/4;at-=at%8;auto window=b.subspan(at,n);
        rearrange(window,rearr,m,false);
        size_t a=ZSTD_compress(tmp.data(),tmp.size(),window.data(),n,1);
        size_t c=ZSTD_compress(tmp.data(),tmp.size(),rearr.data(),n,1);
        if(ZSTD_isError(a)||ZSTD_isError(c)||c+16+n/512>=a)return false;
    }return true;
#endif
}
class Codec final: public ICodec{
public:
    CodecDescriptor describe()const override{CodecDescriptor d;d.id="numplanes.v1";d.name="Adaptive numeric bit-field planes";d.kind=CodecKind::Transform;d.version=1;d.params={{"probe","int","0","Require consistent two-window Zstd pilot wins","0","1","0,1"}};d.description="Independent tile layouts, phase and exponent packing inferred from two windows";return d;}
    EncodeResult encode(ByteView in,const CodecParams& p)override{
        auto guard=p.get_int("probe",0);if(guard!=0&&guard!=1)fail("numplanes1: invalid probe flag");
        EncodeResult r;r.data.resize(in.size());
        for(size_t i=0;i<in.size();){auto b=in.subspan(i,std::min(tile,in.size()-i));auto c=discover(b);
            if(c&&guard&&!supported_by_probes(b,c))c=0;
            r.metadata.push_back(c);rearrange(b,MutByteView(r.data).subspan(i,b.size()),c,false);i+=b.size();}return r;
    }
    DecodeResult decode(ByteView in,ByteView meta,const CodecParams&)override{
        if(meta.size()!=in.size()/tile+bool(in.size()%tile))fail("numplanes1: wrong tile count");
        for(size_t t=0;t<meta.size();++t)if(!valid(meta[t])||unsigned(meta[t]>>3)>std::min(tile,in.size()-t*tile))fail("numplanes1: invalid metadata");
        DecodeResult r;r.data.resize(in.size());for(size_t i=0,t=0;i<in.size();++t){auto b=in.subspan(i,std::min(tile,in.size()-i));rearrange(b,MutByteView(r.data).subspan(i,b.size()),meta[t],true);i+=b.size();}return r;
    }
};
} // namespace ac::numplanes
