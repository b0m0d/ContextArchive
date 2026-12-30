#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <cstring>
namespace ac::apngseq {
// A transport transform, never decode/re-encode DEFLATE, render pixels or
// renormalize input. Eligibility requires original CRC32 and APNG sequence
// fields match the values we could generate during restoration.
constexpr size_t cap=64u<<20;
inline void check(bool ok){if(!ok)fail("apngseq1: unsupported APNG length/sequence/checksum");}
constexpr std::array<uint8_t,8> magic={137,80,78,71,13,10,26,10};
inline bool signature(ByteView b){return b.size()>=8&&std::equal(magic.begin(),magic.end(),b.begin());}
inline uint32_t be32(ByteView b,size_t p){check(p<=b.size()&&b.size()-p>=4);return uint32_t(b[p])<<24 | uint32_t(b[p+1])<<16 | uint32_t(b[p+2])<<8 | b[p+3];}
inline void be(Bytes& a,uint32_t x){for(int k=3;k>=0;--k)a.push_back(uint8_t(x>>(8*k)));}
inline void append(Bytes& a,ByteView b){check(a.size()<=cap&&b.size()<=cap-a.size());a.insert(a.end(),b.begin(),b.end());}
inline uint32_t crc(ByteView x){
    static constexpr auto table=[](){std::array<uint32_t,256> t{};for(unsigned i=0;i<256;++i){uint32_t c=i;for(int k=0;k<8;++k)c=(c>>1)^(0xedb88320u&(0u-(c&1)));t[i]=c;}return t;}();
    uint32_t c=~0u;for(auto b:x)c=table[(c^b)&255]^(c>>8);return ~c;
}
struct State {
    unsigned chunks=0,seq=0,frames=0,declared=0;bool idat=false,frame_payload=false;
    void accept(std::string_view t,ByteView d){
        check(++chunks<=65536 && (chunks!=1 || (t=="IHDR" && d.size()==13)));
        if(t=="acTL"){check(!declared&&!idat&&d.size()==8);declared=be32(d,0);check(declared>0&&declared<=32768);}
        else if(t=="fcTL"){check(declared && frames<declared && d.size()==26 && be32(d,0)==seq++);++frames;}
        else if(t=="fdAT"){check(declared&&frames&&idat&&d.size()>=4&&be32(d,0)==seq++);frame_payload=true;}
        else if(t=="IDAT")idat=true;
        else if(t=="IEND")check(d.empty()&&idat&&frames==declared&&declared&&frame_payload);
    }
};
inline std::string_view tag(ByteView t){return {reinterpret_cast<const char*>(t.data()),4};}
inline void split(ByteView x,Bytes& headers,Bytes& data){
    check(signature(x)&&x.size()<=cap);State s;
    for(size_t p=8;p<x.size();){
        check(x.size()-p>=12);size_t n=be32(x,p);check(n<=x.size()-p-12);
        auto t=x.subspan(p+4,4),v=x.subspan(p+8,n);auto k=tag(t);
        check(be32(x,p+8+n)==crc(x.subspan(p+4,4+n)));s.accept(k,v);
        put_varint(headers,n);append(headers,t);
        check(k!="IEND" || p+n+12==x.size());
        auto body=(k=="fdAT"||k=="fcTL")?v.subspan(4):v;
        append(k=="IDAT"||k=="fdAT"?data:headers,body);
        p+=12+n;if(k=="IEND")return;
    }fail("apngseq1: no IEND");
}
inline Bytes restore(ByteView h,ByteView data){
    check(h.size()<=cap&&data.size()<=cap);Reader hdr(h),img(data);State s;
    Bytes out(magic.begin(),magic.end());
    while(!hdr.eof()){
        uint64_t len=hdr.varint();check(out.size()<=cap-12 && len<=cap-out.size()-12);
        size_t n=size_t(len);auto rawtag=hdr.bytes(4);auto k=tag(rawtag);
        bool seq=k=="fcTL"||k=="fdAT";check(!seq||n>=4);size_t p=out.size();
        be(out,uint32_t(n));append(out,rawtag);if(seq)be(out,s.seq);
        append(out,(k=="IDAT"||k=="fdAT")?img.bytes(n-(seq?4:0)):hdr.bytes(n-(seq?4:0)));
        auto v=ByteView(out).subspan(p+8,n);s.accept(k,v);
        const auto c=crc(ByteView(out).subspan(p+4,4+n));be(out,c);
        if(k=="IEND"){hdr.expect_end();img.expect_end();return out;}
    }fail("apngseq1: incomplete ports");
}
} // namespace ac::apngseq
