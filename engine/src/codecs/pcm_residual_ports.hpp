#pragma once
#include "ac/common.hpp"
#include <array>
#include <algorithm>
#include <bit>
#include <cstring>

namespace ac::pcmres {
// Integer PCM only. The representation preserves all original container bytes
// outside the sample extent, including pad, unknown chunks, endianness and order.
constexpr size_t max_file=16u<<20, window=512;
struct Layout {size_t offset=0, bytes=0; unsigned channels=0, width=0; bool be=false;};
inline uint32_t word(ByteView b,size_t at,unsigned w,bool be){
    uint32_t v=0; for(unsigned i=0;i<w;++i)v|=uint32_t(b[at+i])<<(8*(be?w-1-i:i));return v;
}
inline bool tag(ByteView b,size_t at,const char* s){return at+4<=b.size()&&!std::memcmp(b.data()+at,s,4);}
inline Layout parse(ByteView b){
    if(b.size()<44||b.size()>max_file||(!tag(b,0,"RIFF")&&!tag(b,0,"RIFX"))||!tag(b,8,"WAVE"))fail("pcmres1: bounded classic WAVE required");
    Layout l;l.be=tag(b,0,"RIFX");if(word(b,4,4,l.be)!=b.size()-8)fail("pcmres1: RIFF extent");
    bool fmt=false,data=false;size_t p=12;unsigned count=0;
    while(p<b.size()){
        if(++count>16384||b.size()-p<8)fail("pcmres1: chunk directory");
        size_t n=word(b,p+4,4,l.be),start=p+8;if(n>b.size()-start||((n&1)&&n==b.size()-start))fail("pcmres1: chunk extent");
        if(tag(b,p,"fmt ")){
            if(fmt||n<16||word(b,start,2,l.be)!=1)fail("pcmres1: not integer PCM");
            auto c=word(b,start+2,2,l.be),bits=word(b,start+14,2,l.be);
            if(c<1||c>8||(bits!=8&&bits!=16&&bits!=24&&bits!=32)||word(b,start+12,2,l.be)!=c*(bits/8))fail("pcmres1: format");
            l.channels=c;l.width=bits/8;fmt=true;
        }else if(tag(b,p,"data")){
            if(data||!n)fail("pcmres1: need one nonempty data extent");l.offset=start;l.bytes=n;data=true;
        }
        p=start+n+(n&1);
    }
    if(!fmt||!data||l.bytes%(l.channels*l.width))fail("pcmres1: incomplete frames");
    return l;
}
inline uint32_t mask(unsigned w){return UINT32_MAX>>(32-8*w);}
inline uint32_t pred(unsigned m,uint32_t a,uint32_t b){return m==0?0u:m==1?a:a+a-b;}
inline uint32_t zz(uint32_t e,unsigned w){const auto u=mask(w);e&=u;return ((e<<1)^(0u-(e>>(8*w-1))))&u;}
inline uint32_t unzz(uint32_t v){return (v>>1)^(0u-(v&1));}
inline uint32_t sample(ByteView b,const Layout& l,size_t j,unsigned c){return word(b,l.offset+(j*l.channels+c)*l.width,l.width,l.be)^(l.width==1?128u:0u);}
inline std::vector<Bytes> split(ByteView raw,size_t lanes){
    if(lanes!=3)fail("pcmres1: arity");auto l=parse(raw);size_t frames=l.bytes/(l.width*l.channels);
    std::vector<Bytes> v(3);auto& h=v[0];
    put_varint(h,raw.size());put_varint(h,l.offset);put_varint(h,l.bytes);
    h.insert(h.end(),raw.begin(),raw.begin()+l.offset);h.insert(h.end(),raw.begin()+l.offset+l.bytes,raw.end());
    size_t ns=frames*l.channels;v[1].resize(ns);v[2].resize(ns*(l.width-1));
    for(size_t base=0;base<frames;base+=window)for(unsigned c=0;c<l.channels;++c){
        unsigned score[3]={};uint32_t a=0,b=0;
        auto end=std::min(frames,base+window);
        for(size_t j=base;j<end;++j){auto x=sample(raw,l,j,c);
            for(unsigned m=0;m<3;++m)score[m]+=std::bit_width(zz(x-pred(m,a,b),l.width));b=a;a=x;}
        unsigned m=unsigned(std::min_element(score,score+3)-score);h.push_back(uint8_t(m));a=b=0;
        for(size_t j=base;j<end;++j){auto x=sample(raw,l,j,c);auto z=zz(x-pred(m,a,b),l.width);size_t at=c*frames+j;
            v[1][at]=uint8_t(z);for(unsigned k=1;k<l.width;++k)v[2][(k-1)*ns+at]=uint8_t(z>>(8*k));b=a;a=x;}
    }return v;
}
inline Bytes restore(const std::vector<Bytes>& v){
    if(v.size()!=3)fail("pcmres1: arity");Reader r(v[0]);auto n=r.varint(),off=r.varint(),payload=r.varint();
    if(n<44||n>max_file||off>n||!payload||payload>n-off||n-payload>r.remaining())fail("pcmres1: envelope");
    Bytes out(size_t(n),0);auto a=r.bytes(off),b=r.bytes(n-off-payload);std::copy(a.begin(),a.end(),out.begin());std::copy(b.begin(),b.end(),out.begin()+off+payload);
    auto l=parse(out);if(l.offset!=off||l.bytes!=payload)fail("pcmres1: map disagreement");size_t ns=payload/l.width,frames=ns/l.channels;
    if(v[1].size()!=ns||v[2].size()!=ns*(l.width-1)||r.remaining()!=((frames+window-1)/window)*l.channels)fail("pcmres1: lane lengths");
    for(size_t base=0;base<frames;base+=window)for(unsigned c=0;c<l.channels;++c){
        unsigned m=r.u8();if(m>2)fail("pcmres1: predictor");uint32_t a0=0,b0=0;
        for(size_t j=base;j<std::min(frames,base+window);++j){size_t at=c*frames+j;uint32_t z=v[1][at];
            for(unsigned k=1;k<l.width;++k)z|=uint32_t(v[2][(k-1)*ns+at])<<(8*k);
            auto x=(pred(m,a0,b0)+unzz(z))&mask(l.width);auto stored=x^(l.width==1?128u:0u);size_t dst=off+(j*l.channels+c)*l.width;
            for(unsigned k=0;k<l.width;++k)out[dst+(l.be?l.width-1-k:k)]=uint8_t(stored>>(8*k));
            b0=a0;a0=x;
        }
    }r.expect_end();return out;
}
} // namespace ac::pcmres

