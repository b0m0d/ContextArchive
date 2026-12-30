#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <string_view>
namespace ac::y4m {
constexpr size_t cap=48u<<20, maxframes=8192,key=8;
struct Shape{size_t y=0,c=0;};
inline std::string_view line(ByteView b,size_t& p){
    if(p>=b.size())fail("y4mpred1: incomplete header");
    size_t j=p;while(j<b.size()&&j-p<=4095&&b[j]!='\n'){if(b[j]<32||b[j]>126)fail("y4mpred1: non-text header");++j;}
    if(j>=b.size()||j-p>4095)fail("y4mpred1: header limit");
    auto ret=std::string_view(reinterpret_cast<const char*>(b.data()+p),j-p);p=j+1;return ret;
}
inline Shape shape(std::string_view l){
    if(!l.starts_with("YUV4MPEG2 "))fail("y4mpred1: not Y4M");
    l.remove_prefix(10);unsigned w=0,h=0;std::string_view cs="420jpeg";bool gotc=false;
    auto dim=[](std::string_view x){unsigned n=0;auto r=std::from_chars(x.data(),x.data()+x.size(),n);
        if(r.ec!=std::errc{}||r.ptr!=x.end()||!n||n>8192)fail("y4mpred1: dimension");return n;};
    while(!l.empty()){auto i=l.find(' ');auto t=l.substr(0,i);
        if(t.starts_with("W")){if(w)fail("y4mpred1: duplicate width");w=dim(t.substr(1));}
        if(t.starts_with("H")){if(h)fail("y4mpred1: duplicate height");h=dim(t.substr(1));}
        if(t.starts_with("C")){if(gotc)fail("y4mpred1: duplicate chroma");gotc=true;cs=t.substr(1);}
        if(i==l.npos)break;l.remove_prefix(i+1);
    }if(!w||!h)fail("y4mpred1: missing size");
    size_t y=size_t(w)*h,c=0;
    if(cs=="420"||cs=="420jpeg"||cs=="420mpeg2"||cs=="420paldv")c=size_t((w+1)/2)*((h+1)/2);
    else if(cs=="422")c=size_t((w+1)/2)*h;else if(cs=="444")c=y;else if(cs!="mono")fail("y4mpred1: not supported 8-bit planar chroma");
    if(y+2*c>cap)fail("y4mpred1: frame cap");return {y,c};
}
inline bool frame(std::string_view l){return l=="FRAME"||l.starts_with("FRAME ");}
inline uint8_t z(uint8_t x){return uint8_t((x<<1)^(0u-(x>>7)));}
inline uint8_t unz(uint8_t x){return uint8_t((x>>1)^(0u-(x&1)));}
inline std::vector<Bytes> split(ByteView b,size_t n){
    if(n!=4||b.empty()||b.size()>cap)fail("y4mpred1: arity/extent");
    size_t p=0,id=0,last=0;auto sh=shape(line(b,p));std::vector<Bytes> v(4);auto& h=v[0];put_varint(h,b.size());h.insert(h.end(),b.begin(),b.begin()+p);
    while(p<b.size()){if(id>=maxframes)fail("y4mpred1: frame cap");size_t start=p;
        if(!frame(line(b,p))||sh.y+2*sh.c>b.size()-p)fail("y4mpred1: frame extent");h.insert(h.end(),b.begin()+start,b.begin()+p);
        const size_t origin=p;size_t delta=0;
        for(size_t k=1;k<=3;++k){size_t len=k==1?sh.y:sh.c;auto& port=v[k];uint64_t basebits=0,prevbits=0;
            if(id%key&&len){size_t step=std::max<size_t>(1,len/4096);for(size_t j=0;j<len;j+=step){
                basebits+=std::bit_width(z(uint8_t(b[p+j]-128)));
                prevbits+=std::bit_width(z(uint8_t(b[p+j]-b[last+delta+j])));}}
            bool use=id%key&&prevbits+4<basebits;h.push_back(use);
            if(use)for(size_t j=0;j<len;++j)port.push_back(z(uint8_t(b[p+j]-b[last+delta+j])));
            else port.insert(port.end(),b.begin()+p,b.begin()+p+len);
            delta+=len;p+=len;
        }last=origin;++id;
    }if(!id)fail("y4mpred1: no frames");return v;
}
inline Bytes restore(const std::vector<Bytes>& v){
    if(v.size()!=4)fail("y4mpred1: arity");Reader rd(v[0]);auto size=rd.varint();if(size>cap||size<12)fail("y4mpred1: size");
    ByteView h=v[0];size_t p=rd.pos();auto s=p;auto sh=shape(line(h,p));Bytes out;out.reserve(size);
    out.insert(out.end(),h.begin()+s,h.begin()+p);std::array<size_t,3> at{};size_t last=0,id=0;
    while(p<h.size()){if(id>=maxframes)fail("y4mpred1: frames");s=p;if(!frame(line(h,p))||h.size()-p<3||out.size()>size||p-s+sh.y+2*sh.c>size-out.size())fail("y4mpred1: frame");
        out.insert(out.end(),h.begin()+s,h.begin()+p);size_t origin=out.size(),delta=0;
        for(size_t k=0;k<3;++k){size_t len=k?sh.c:sh.y;auto m=h[p++];const auto& port=v[k+1];if(m>1||(m&&(!(id%key)||!len))||len>port.size()-at[k])fail("y4mpred1: reference");
            if(m)for(size_t j=0;j<len;++j)out.push_back(uint8_t(unz(port[at[k]+j])+out[last+delta+j]));
            else out.insert(out.end(),port.begin()+at[k],port.begin()+at[k]+len);
            at[k]+=len;delta+=len;
        }last=origin;++id;
    }if(!id||out.size()!=size||at[0]!=v[1].size()||at[1]!=v[2].size()||at[2]!=v[3].size())fail("y4mpred1: stream lengths");return out;
}
}

