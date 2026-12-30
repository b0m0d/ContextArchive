#pragma once
#include "tensor_field_planes.hpp"
namespace ac::tensorports {
// Port 0 verbatim header; port 1 untransformed integer/opaque tensors;
// ports 2..5 descending bit significance. FP16/BF16 use two top ports.
inline std::vector<Bytes> split(ByteView input,size_t n){
 if(n!=6)fail("tensorports1: arity");
 auto l=tensorplanes::parse(input);auto t=tensorplanes::trans(input,false);
 std::vector<Bytes> p(6);p[0].assign(t.begin(),t.begin()+l.header);size_t i=l.header;
 for(unsigned m:{0u,4u,5u,6u}){
  auto w=m?numplanes::width(m):1;size_t len=l.size[m]/w;
  for(unsigned k=0;k<w;++k){auto& out=p[m?2+k:1];out.insert(out.end(),t.begin()+i,t.begin()+i+len);i+=len;}
 }return p;
}
inline Bytes restore(const std::vector<Bytes>& p){
 if(p.size()!=6)fail("tensorports1: arity");
 size_t total=0;for(const auto& s:p){if(s.size()>tensorplanes::file_cap-total)fail("tensorports1: size cap");total+=s.size();}
 if(p[0].size()<10||p[0].size()>tensorplanes::header_cap+8)fail("tensorports1: header cap");
 Bytes t(total);std::copy(p[0].begin(),p[0].end(),t.begin());auto l=tensorplanes::parse(t);if(l.header!=p[0].size())fail("tensorports1: header size");size_t i=l.header;
 std::array<size_t,6> pos{};pos[0]=l.header;
 for(unsigned m:{0u,4u,5u,6u}){
  auto w=m?numplanes::width(m):1;size_t len=l.size[m]/w;
  for(unsigned k=0;k<w;++k){unsigned j=m?2+k:1;
   if(len>p[j].size()-pos[j])fail("tensorports1: lane short");
   std::copy_n(p[j].begin()+pos[j],len,t.begin()+i);pos[j]+=len;i+=len;}
 }for(unsigned j=0;j<6;++j)if(pos[j]!=p[j].size())fail("tensorports1: lane tail");return tensorplanes::trans(t,true);
}
} // namespace ac::tensorports
