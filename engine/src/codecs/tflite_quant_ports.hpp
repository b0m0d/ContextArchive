#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <utility>
// Only checked FlatBuffer offsets: no schema object instantiation, inference,
// code execution, dequantization, or platform-dependent floating arithmetic.
namespace ac::tflquant {
constexpr size_t cap=64u<<20, max_tables=65536;
struct ReaderFB {
 ByteView b;
 uint32_t num(size_t i,unsigned w)const{if(i>b.size()||w>b.size()-i)fail("tflq1: read extent");uint32_t v=0;for(unsigned j=0;j<w;++j)v|=uint32_t(b[i+j])<<(8*j);return v;}
 size_t add(size_t i,size_t off)const{if(i>b.size()||off>b.size()-i)fail("tflq1: indirect extent");return i+off;}
 size_t ptr(size_t i)const{return add(i,num(i,4));}
 size_t field(size_t t,unsigned k)const{
  uint32_t raw=num(t,4);int64_t d=raw<0x80000000u?int64_t(raw):int64_t(raw)-(int64_t(1)<<32);
  int64_t vs=int64_t(t)-d;if(vs<0||uint64_t(vs)>b.size())fail("tflq1: vtable");size_t v=size_t(vs);
  size_t len=num(v,2),sz=num(add(v,2),2),at=4+2*k;
  if(len<4||sz<4||len>b.size()-v||sz>b.size()-t)fail("tflq1: table extent");
  if(at+2>len)return 0;size_t o=num(v+at,2);if(o>=sz)fail("tflq1: field offset");return o?t+o:0;}
 std::pair<size_t,size_t> vec(size_t t,unsigned k,size_t unit,size_t lim)const{
  size_t q=field(t,k);if(!q)return {};size_t v=ptr(q),n=num(v,4),start=add(v,4);
  if(n>lim||n>(b.size()-start)/unit)fail("tflq1: vector extent");return {start,n};}
 std::vector<size_t> tabs(size_t t,unsigned k,size_t lim)const{auto [i,n]=vec(t,k,4,lim);std::vector<size_t> r;r.reserve(n);for(size_t j=0;j<n;++j)r.push_back(ptr(i+4*j));return r;}
};
inline bool signature(ByteView b){return b.size()>=12&&b.size()<=cap&&b[4]=='T'&&b[5]=='F'&&b[6]=='L'&&b[7]=='3';}
struct Run{size_t a,n;uint8_t pivot;};
inline std::vector<Run> locate(ByteView b){
 if(!signature(b))fail("tflq1: not a bounded TFL3 file");ReaderFB r{b};auto t=r.ptr(0);auto buf=r.tabs(t,4,max_tables);std::map<std::pair<size_t,size_t>,uint32_t> refs;size_t budget=max_tables;
 for(auto sg:r.tabs(t,2,64)){auto tensors=r.tabs(sg,0,budget);budget-=tensors.size();
  for(auto tx:tensors){auto f=r.field(tx,2);size_t id=f?r.num(f,4):0,k=r.field(tx,1);unsigned type=k?r.num(k,1):0;
   if(id>=buf.size())fail("tflq1: buffer index");auto span=r.vec(buf[id],0,1,cap);
   if(span.second>=64)refs[span]|=(uint32_t(1)<<std::min(type,31u));}}
 std::vector<Run> run;size_t end=0;
 for(auto [key,types]:refs){auto [s,n]=key;if(s<end)fail("tflq1: partial alias");end=s+n;if(types!=(1u<<3)&&types!=(1u<<9))continue;
  std::array<unsigned,256> hist{};size_t take=std::min<size_t>(n,2048);for(size_t j=0;j<take;++j)++hist[b[s+j*n/take]];
  auto pivot=uint8_t(std::max_element(hist.begin(),hist.end())-hist.begin());run.push_back({s,n,pivot});}
 if(run.empty())fail("tflq1: no substantial byte weights");return run;
}
inline uint8_t fold(unsigned v){v&=255;return uint8_t((v<<1)^(0u-(v>>7)));}
inline uint8_t unfold(unsigned k){return uint8_t((k>>1)^(0u-(k&1)));}
inline std::vector<Bytes> split(ByteView b,size_t n){
 if(n!=4)fail("tflq1: arity");auto run=locate(b);std::vector<Bytes> p(4);put_varint(p[0],b.size());put_varint(p[0],run.size());size_t pos=0;
 for(auto r:run){put_varint(p[0],r.a-pos);put_varint(p[0],r.n);p[0].push_back(r.pivot);p[1].insert(p[1].end(),b.begin()+pos,b.begin()+r.a);
  for(size_t j=0;j<r.n;j+=2){unsigned x=fold(unsigned(b[r.a+j])-r.pivot),y=j+1<r.n?fold(unsigned(b[r.a+j+1])-r.pivot):0;p[2].push_back(uint8_t((x>>4)|(y&240)));p[3].push_back(uint8_t((x&15)|(y<<4)));}
  pos=r.a+r.n;}
 p[1].insert(p[1].end(),b.begin()+pos,b.end());return p;
}
inline Bytes restore(const std::vector<Bytes>& p){
 if(p.size()!=4||p[0].size()>max_tables*16+24||p[2].size()!=p[3].size()||p[1].size()>cap||p[2].size()>cap)fail("tflq1: lane extents");Reader rd(p[0]);
 auto total=rd.varint(),cnt=rd.varint();if(total>cap||!cnt||cnt>max_tables||total<p[1].size()||p[2].size()>(total+cnt)/2)fail("tflq1: map cap");
 Bytes out;out.reserve(size_t(total));size_t lit=0,q=0;
 for(size_t j=0;j<cnt;++j){auto gap=rd.varint(),n=rd.varint();auto pivot=rd.u8();
  if(gap>p[1].size()-lit||gap>total-out.size()||n<64||n>total-out.size()-gap||(n+1)/2>p[2].size()-q)fail("tflq1: run extent");
  out.insert(out.end(),p[1].begin()+lit,p[1].begin()+lit+size_t(gap));lit+=size_t(gap);
  for(size_t i=0;i<n;i+=2,++q){auto h=p[2][q],l=p[3][q];out.push_back(uint8_t(unfold(((h&15)<<4)|(l&15))+pivot));
   if(i+1<n)out.push_back(uint8_t(unfold((h&240)|(l>>4))+pivot));else if((h|l)&240)fail("tflq1: odd padding");}}
 if(!rd.eof()||q!=p[2].size()||p[1].size()-lit!=total-out.size())fail("tflq1: trailing data");
 out.insert(out.end(),p[1].begin()+lit,p[1].end());return out;
}
} // namespace ac::tflquant
