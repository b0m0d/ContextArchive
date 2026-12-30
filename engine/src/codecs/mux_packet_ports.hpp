#pragma once
#include "ac/common.hpp"
#include <cstring>
namespace ac::mux_packets {
inline bool node(std::string_view s){return s=="ebmlblocks1"||s=="tspackets1";}
inline unsigned packet_size(ByteView b){
 for(unsigned n:{188u,192u}){unsigned off=n==192?4:0;
  if(b.size()>=3*n&&b.size()%n==0&&b[off]==0x47&&b[off+n]==0x47&&b[off+2*n]==0x47)return n;}
 return 0;
}
inline bool signature(std::string_view op,ByteView b){
 if(op=="tspackets1")return packet_size(b)!=0;
 return op=="ebmlblocks1"&&b.size()>=4&&b[0]==0x1a&&b[1]==0x45&&b[2]==0xdf&&b[3]==0xa3;
}
struct V{uint64_t n;bool unknown;};
inline V var(ByteView b,size_t& p,size_t end,bool id){
 if(p>=end||!b[p])fail("ebmlblocks1: missing vint");unsigned w=1,bit=128;while(!(b[p]&bit)){++w;bit>>=1;}
 if(w>(id?4u:8u)||w>end-p)fail("ebmlblocks1: vint width");uint64_t n=b[p++]&(id?255u:bit-1);
 for(unsigned i=1;i<w;++i)n=(n<<8)|b[p++];return {n,!id&&n==((uint64_t(1)<<(7*w))-1)};
}
template<class Span>void visit(std::string_view op,ByteView b,Span span){
 if(b.size()>(32u<<20)||!signature(op,b))fail("mux packets: signature/limit");
 size_t blocks=0;
 if(op=="tspackets1"){
  unsigned n=packet_size(b),off=n==192?4:0;
  for(size_t base=0;base<b.size();base+=n){size_t p=base+off,end=base+n;
   if(b[p]!=0x47||(b[p+1]&0x80))fail("tspackets1: sync/transport error");
   unsigned flags=(b[p+3]>>4)&3;if(!flags)fail("tspackets1: reserved header");
   p+=4;if(flags&2){size_t a=b[p++];if(a>end-p)fail("tspackets1: adaptation extent");p+=a;
    if(flags==2&&p!=end)fail("tspackets1: adaptation-only extent");}
   if(flags&1){if(p>=end)fail("tspackets1: missing payload");span(p,end-p);++blocks;}
  }
 }else{
  constexpr uint32_t ebml=0x1a45dfa3,segment=0x18538067,cluster=0x1f43b675,group=0xa0;
  bool type=false,seg=false;size_t items=0;
  auto walk=[&](auto& self,size_t p,size_t end,uint32_t parent,unsigned depth)->void{
   while(p<end){if(++items>200000||depth>4)fail("ebmlblocks1: item budget");auto id=var(b,p,end,true).n;auto v=var(b,p,end,false);
    if(v.unknown&&(id!=segment||parent!=0))fail("ebmlblocks1: unbounded child");
    if(!v.unknown&&v.n>end-p)fail("ebmlblocks1: element extent");size_t stop=v.unknown?end:p+size_t(v.n);
    if(id==ebml&&parent==0){self(self,p,stop,ebml,depth+1);}
    else if(id==0x4282&&parent==ebml){
     size_t len=stop-p;if((len==4&&!std::memcmp(b.data()+p,"webm",4))||(len==8&&!std::memcmp(b.data()+p,"matroska",8)))type=true;
    }else if(id==segment&&parent==0){if(!type||seg)fail("ebmlblocks1: segment/doc type");seg=true;self(self,p,stop,segment,depth+1);}
    else if((id==cluster&&parent==segment)||(id==group&&parent==cluster)){self(self,p,stop,uint32_t(id),depth+1);}
    else if((id==0xa3&&parent==cluster)||(id==0xa1&&parent==group)){
     auto track=var(b,p,stop,false);if(track.unknown||!track.n||stop-p<=3)fail("ebmlblocks1: block header");p+=3;span(p,stop-p);++blocks;
    }p=stop;
   }
  };walk(walk,0,b.size(),0,0);if(!type||!seg)fail("ebmlblocks1: no media segment");
 }
 if(!blocks)fail("mux packets: no payload");
}
}

