#pragma once
#include "ac/common.hpp"
#include <cstring>

// Lossless packet *transport*: do not decode media or modify timestamps,
// offsets, samples, metadata, lacing values, padding, unknown chunks or tags.
namespace ac::media_packets {
inline bool tag(ByteView b,size_t p,const char* t){return p<=b.size()&&b.size()-p>=4&&!std::memcmp(b.data()+p,t,4);}
inline bool node(std::string_view op){return op=="isomedia1"||op=="oggpages1"||op=="avipackets1"||op=="flacframes1";}
inline bool signature(std::string_view op,ByteView b){
    if(op=="isomedia1")return tag(b,4,"ftyp")||tag(b,4,"styp");
    if(op=="oggpages1")return tag(b,0,"OggS");
    if(op=="flacframes1")return tag(b,0,"fLaC");
    return op=="avipackets1"&&tag(b,0,"RIFF")&&tag(b,8,"AVI ");
}
inline uint32_t num(ByteView b,size_t p,bool be){
    uint32_t x=0;for(unsigned i=0;i<4;++i)x|=uint32_t(b[p+i])<<(8*(be?3-i:i));return x;
}
template<class Span>void visit(std::string_view op,ByteView b,Span span){
    if(!signature(op,b)||b.size()>(64u<<20))fail("media packets: signature/limit");
    unsigned count=0,spans=0;
    auto charge=[&](){if(++count>131072)fail("media packets: item limit");};
    auto emit=[&](size_t p,size_t n){if(n){++spans;span(p,n);}};
    if(op=="isomedia1"){
        bool header=false,index=false;
        for(size_t p=0;p<b.size();){charge();if(b.size()-p<8)fail("isomedia1: box header");uint64_t n=num(b,p,true);size_t h=8;
            if(n==1){if(b.size()-p<16)fail("isomedia1: extended size");n=(uint64_t(num(b,p+8,true))<<32)|num(b,p+12,true);h=16;}
            else if(n==0)n=b.size()-p;
            if(n<h||n>b.size()-p)fail("isomedia1: box extent");
            if(tag(b,p+4,"ftyp")||tag(b,p+4,"styp")){if(n-h<8||(n-h)%4)fail("isomedia1: brands");header=true;}
            if(tag(b,p+4,"moov")||tag(b,p+4,"moof"))index=true;
            if(tag(b,p+4,"mdat"))emit(p+h,size_t(n)-h);
            p+=size_t(n);
        }if(!header||!index)fail("isomedia1: no type/index");
    }else if(op=="oggpages1"){
        for(size_t p=0;p<b.size();){charge();if(b.size()-p<27||!tag(b,p,"OggS")||b[p+4]||(b[p+5]&~7u))fail("oggpages1: page header");
            size_t seg=b[p+26];if(seg>b.size()-p-27)fail("oggpages1: lacing table");
            size_t start=p+27+seg,n=0;for(size_t i=0;i<seg;++i)n+=b[p+27+i];if(n>b.size()-start)fail("oggpages1: page extent");
            emit(start,n);p=start+n;
        }
    }else if(op=="flacframes1"){
        bool last=false;size_t p=4;
        while(!last){charge();if(b.size()-p<4)fail("flacframes1: block header");
            unsigned type=b[p]&127u;last=(b[p]&128u)!=0;size_t n=(size_t(b[p+1])<<16)|(size_t(b[p+2])<<8)|b[p+3];
            if(type==127||(count==1&&(type!=0||n!=34))||(count>1&&type==0)||n>b.size()-p-4)fail("flacframes1: metadata extent");
            p+=4+n;
        }if(b.size()-p<2||b[p]!=255||(b[p+1]&0xfeu)!=0xf8u)fail("flacframes1: frame sync");emit(p,b.size()-p);
    }else{
        if(b.size()<12||num(b,4,false)!=b.size()-8)fail("avipackets1: classic RIFF only");
        bool movi=false;auto walk=[&](auto& self,size_t p,size_t end,unsigned depth,bool in_movi)->void{
            while(p<end){charge();if(end-p<8)fail("avipackets1: chunk header");size_t n=num(b,p+4,false),body=p+8;
                if(n>end-body||((n&1)&&n==end-body))fail("avipackets1: chunk extent");
                if(tag(b,p,"LIST")){
                    if(n<4||depth>=4)fail("avipackets1: list");
                    bool movie=tag(b,body,"movi"),rec=in_movi&&tag(b,body,"rec ");
                    if(movie||rec){movi=movi||movie;self(self,body+4,body+n,depth+1,true);}
                }else if(in_movi&&b[p]>='0'&&b[p]<='9'&&b[p+1]>='0'&&b[p+1]<='9'&&
                   ((b[p+2]=='d'&&(b[p+3]=='b'||b[p+3]=='c'))||(b[p+2]=='w'&&b[p+3]=='b')))emit(body,n);
                p=body+n+(n&1);
            }
        };walk(walk,12,b.size(),0,false);if(!movi)fail("avipackets1: no movie");
    }
    if(!spans)fail("media packets: no payload");
}
}

