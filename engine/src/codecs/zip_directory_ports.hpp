#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <limits>

// Experimental two-port transform for bounded, single-disk ordinary ZIPs.
// Body preserves every local header, compressed bitstream, descriptor, gap and
// ZIP comment. The central directory is predicted from the original local
// headers and the preceding directory entry, not parsed as file-system paths.
namespace ac::zipdir_ports {
constexpr size_t cap=64u<<20, count_cap=65534;
using Fixed=std::array<uint8_t,46>;
inline void need(bool c){if(!c)fail("zipdir1: invalid/unsupported ZIP bounds or fields");}
inline size_t le(ByteView b,size_t p,unsigned n){
    need(p<=b.size() && n<=b.size()-p);size_t v=0;
    for(unsigned i=0;i<n;++i)v|=size_t(b[p+i])<<(8*i);return v;
}
inline void append(Bytes& o,ByteView x){need(o.size()<=cap && x.size()<=cap-o.size());o.insert(o.end(),x.begin(),x.end());}
inline bool sig(ByteView b){return b.size()>=4 && le(b,0,4)==0x04034b50;}
struct Dir{size_t pos,end,count;};
inline Dir directory(ByteView b){
    need(sig(b)&&b.size()<=cap&&b.size()>=22);
    size_t lo=b.size()>65557?b.size()-65557:0;
    for(size_t q=b.size()-22;;--q){
        if(b[q]==0x50 && le(b,q,4)==0x06054b50 && le(b,q+20,2)==b.size()-22-q && le(b,q+4,4)==0){
            const size_t count=le(b,q+10,2),p=le(b,q+16,4),n=le(b,q+12,4);
            if(count && count<=count_cap && count==le(b,q+8,2) && p<=q && n==q-p && n>=46 && le(b,p,4)==0x02014b50)
                return {p,q,count};
        }
        if(q==lo)break;
    }fail("zipdir1: no complete central directory");
}
inline Fixed predict(ByteView local,size_t off,Fixed prev){
    need(off<=local.size() && local.size()-off>=30 && le(local,off,4)==0x04034b50);
    need(le(local,off+26,2)<=local.size()-off-30);
    prev[0]=0x50;prev[1]=0x4b;prev[2]=1;prev[3]=2;
    std::copy_n(local.begin()+off+4,24,prev.begin()+6);
    for(unsigned i=0;i<4;++i)prev[42+i]=uint8_t(off>>(8*i));
    return prev;
}
inline void split(ByteView in,Bytes& main,Bytes& meta){
    const auto d=directory(in);auto local=in.first(d.pos);
    append(main,local);append(main,in.subspan(d.end));put_varint(meta,d.pos);put_varint(meta,d.count);
    size_t p=d.pos;Fixed prev{};
    for(size_t i=0;i<d.count;++i){
        need(p<=d.end && d.end-p>=46 && le(in,p,4)==0x02014b50);
        size_t off=le(in,p+42,4), n=le(in,p+28,2), x=le(in,p+30,2), c=le(in,p+32,2);
        need(n+x+c<=d.end-p-46);
        auto pred=predict(local,off,prev);put_varint(meta,off);
        uint64_t mask=0;for(unsigned j=4;j<42;++j)if(in[p+j]!=pred[j])mask|=uint64_t(1)<<(j-4);
        bool same=n==le(local,off+26,2)&&std::equal(in.begin()+p+46,in.begin()+p+46+n,local.begin()+off+30);
        put_varint(meta,(mask<<1)|!same);
        for(unsigned j=4;j<42;++j)if((mask>>(j-4))&1)meta.push_back(in[p+j]);
        std::copy_n(in.begin()+p,46,prev.begin());
        append(meta,in.subspan(p+46+(same?n:0),(same?0:n)+x+c));p+=46+n+x+c;
    }
    need(p==d.end);
}
inline Bytes restore(ByteView main,ByteView meta){
    need(main.size()<=cap && meta.size()<=cap);
    Reader r(meta);auto pos=r.varint(),count=r.varint();
    need(pos<=main.size() && count && count<=count_cap);
    auto local=main.first(size_t(pos));Bytes out;append(out,local);Fixed prev{};
    for(size_t i=0;i<count;++i){
        auto offset=r.varint(),flags=r.varint();need(offset<=pos && !(flags>>39));
        size_t off=size_t(offset);auto h=predict(local,off,prev);auto mask=flags>>1;
        for(unsigned j=4;j<42;++j)if((mask>>(j-4))&1)h[j]=r.u8();
        size_t n=le(h,28,2),x=le(h,30,2),c=le(h,32,2);
        append(out,h);
        if(flags&1)append(out,r.bytes(n));else{
            need(n==le(local,off+26,2));append(out,local.subspan(off+30,n));
        }
        append(out,r.bytes(x+c));prev=h;
    }
    r.expect_end();size_t end=out.size();append(out,main.subspan(size_t(pos)));
    auto d=directory(out);need(d.pos==pos && d.count==count && d.end==end);return out;
}
} // namespace ac::zipdir_ports
