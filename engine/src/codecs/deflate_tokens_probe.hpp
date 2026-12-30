#pragma once
#include "ac/common.hpp"
#include <algorithm>
namespace ac::tokenflate {
inline constexpr size_t input_cap=8u<<20, stream_cap=2u<<20, expanded_cap=16u<<20, norm_cap=22u<<20;
inline constexpr size_t input_cap_v2=32u<<20,norm_cap_v2=64u<<20,max_zip_entries_v2=4096;
enum class Applicability { Unknown, Invalid, NeedsCompleteFrame, NeedsMemberBoundary, Applicable };
inline bool sig(ByteView x,size_t p,std::string_view s) {
 return p<=x.size() && s.size()<=x.size()-p && std::equal(s.begin(),s.end(),x.begin()+p,[](char a,uint8_t b){return uint8_t(a)==b;});
}
// The caller must distinguish a crop from the complete physical frame.
// For ZIP, a magic prefix alone is insufficient: the complete end record
// must terminate at the frame boundary, with its exact comment length.
inline Applicability frame_applicability(ByteView x,bool whole,bool extended=false) {
 if(x.empty())return Applicability::Unknown;
 if(x.size()>(extended?input_cap_v2:input_cap))return Applicability::Invalid;
 if(sig(x,0,"PK\003\004")) {
  if(x.size()>=22){
   const size_t lo=x.size()>65557?x.size()-65557:0;
   for(size_t p=x.size()-22;;--p){
    if(sig(x,p,"PK\005\006") && p+22+(x[p+20]|size_t(x[p+21])<<8)==x.size())
      return whole?Applicability::Applicable:Applicability::NeedsCompleteFrame;
    if(p==lo)break;
   }
  }
  return whole?Applicability::Invalid:Applicability::NeedsCompleteFrame;
 }
 // Version 2 changes only the bounded ZIP representation. Raw member
 // records require caller-provided boundaries and length/checksum metadata.
 if(extended)return Applicability::Unknown;
 if(x.size()<8)return Applicability::Unknown;
 const bool recognized=(sig(x,0,"\211PNG\r\n\032\n")&&x.size()>=57&&sig(x,12,"IHDR"))||
  (sig(x,0,"\037\213\010")&&x.size()>=18&&!(x[3]&224))||
  ((x[0]&15)==8 && (x[0]>>4)<=7 && ((unsigned(x[0])*256+x[1])%31)==0 && !(x[1]&32));
 if(!recognized)return Applicability::Unknown;
 return whole?Applicability::Applicable:Applicability::NeedsCompleteFrame;
}
inline Applicability member_applicability(unsigned method,size_t packed,size_t raw,bool boundary_known) {
 if(method!=8)return Applicability::Unknown;
 if(!boundary_known)return Applicability::NeedsMemberBoundary;
 if(packed<32||packed>stream_cap||raw>expanded_cap||raw>192*packed+65536)return Applicability::Invalid;
 return Applicability::Applicable;
}
// Compatibility entry point: existing explicit v1 graph policy.
inline bool detect(ByteView x) {return frame_applicability(x,true)==Applicability::Applicable;}
}
