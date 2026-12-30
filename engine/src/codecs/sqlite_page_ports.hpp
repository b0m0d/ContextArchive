#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
// SQLite database snapshot bytes only. No SQL connection, DB journals or application
// logic. Unrecognized pages, overflow payloads, free space and reserved bytes stay
// literal; this is never VACUUM, and works regardless of value semantics.
namespace ac::sqlpages {
constexpr size_t cap=64u<<20,maxpages=131072;
inline unsigned be(ByteView b,size_t i){if(i>b.size()||b.size()-i<2)fail("sqlpage1: u16 bounds");return unsigned(b[i])*256+b[i+1];}
inline uint32_t be32(ByteView b,size_t i){return (uint32_t(be(b,i))<<16)|be(b,i+2);}
inline unsigned pagesize(ByteView b){static constexpr char magic[]="SQLite format 3";if(b.size()<100||!std::equal(magic,magic+16,b.begin()))fail("sqlpage1: signature");
 unsigned p=be(b,16);if(p==1)p=65536;
 if(p<512||p>65536||(p&(p-1))||b[20]>p-480||b[18]<1||b[18]>2||b[19]<1||b[19]>2||b[21]!=64||b[22]!=32||b[23]!=32)fail("sqlpage1: not a supported DB snapshot");return p;}
struct H {unsigned len=0,cells=0,first=0;};
inline H hdr(ByteView b,unsigned p,unsigned reserved,unsigned off){
 if(b.size()<8)return {};unsigned k=b[0],h=k==2||k==5?12:k==10||k==13?8:0;if(!h||b.size()<h)return {};
 unsigned usable=p-reserved,n=be(b,3),first=be(b,5);if(!first)first=65536;
 unsigned free=be(b,1),end=off+h+2*n;
 if(first>usable||end>first||b[7]>60||(free&&(free<first||free+4>usable)))return {};return {h,n,first};
}
inline std::vector<Bytes> split(ByteView b,size_t width){
 if(width!=6||b.size()>cap)fail("sqlpage1: cap/arity");unsigned p=pagesize(b),reserve=b[20];if(b.size()%p)fail("sqlpage1: incomplete page");
 size_t n=b.size()/p;if(!n||n>maxpages)fail("sqlpage1: page count");std::vector<Bytes> v(6);auto& m=v[0];
 m.insert(m.end(),b.begin(),b.begin()+100);put_varint(m,n);size_t flags=m.size();m.resize(flags+(n+7)/8,0);size_t active=0;
 for(size_t i=0;i<n;++i){unsigned o=i?0:100;auto page=b.subspan(i*p,p);auto s=page.subspan(o);auto h=hdr(s,p,reserve,o);bool valid=h.len!=0;
  if(valid)for(unsigned j=0;j<h.cells;++j){unsigned off=be(s,h.len+2*j);if(off<h.first||off>=p-reserve){valid=false;break;}}
  if(!valid){v[5].insert(v[5].end(),s.begin(),s.end());continue;}
  ++active;m[flags+i/8]|=uint8_t(1u<<(i%8));v[1].insert(v[1].end(),s.begin(),s.begin()+h.len);
  unsigned prev=h.first;for(unsigned j=0;j<h.cells;++j){unsigned off=be(s,h.len+2*j);uint16_t d=uint16_t(off-prev);uint16_t z=uint16_t((d<<1)^(0u-(d>>15)));v[2].push_back(uint8_t(z>>8));v[3].push_back(uint8_t(z));prev=off;}
  v[4].insert(v[4].end(),s.begin()+h.len+2*h.cells,page.begin()+h.first);v[5].insert(v[5].end(),page.begin()+h.first,page.end());}
 if(!active)fail("sqlpage1: no verified btree pages");return v;
}
inline Bytes restore(const std::vector<Bytes>& v){
 if(v.size()!=6||v[0].size()<101||v[2].size()!=v[3].size())fail("sqlpage1: lanes");
 auto p=pagesize(v[0]),reserve=unsigned(v[0][20]);Reader r(ByteView(v[0]).subspan(100));auto n=r.varint();
 if(!n||n>maxpages||n>cap/p||r.remaining()!=(n+7)/8)fail("sqlpage1: page count/map size");
 auto flags=r.bytes(r.remaining());if(n%8&&(flags.back()>>(n%8)))fail("sqlpage1: padding");
 std::array<size_t,6> pos{};Bytes out;out.reserve(n*p);
 auto append=[&](unsigned port,size_t amount){auto off=pos[port];if(off>v[port].size()||amount>v[port].size()-off||amount>n*p-out.size())fail("sqlpage1: lane bounds");out.insert(out.end(),v[port].begin()+off,v[port].begin()+off+amount);pos[port]+=amount;};
 out.insert(out.end(),v[0].begin(),v[0].begin()+100);
 for(size_t i=0;i<n;++i){unsigned o=i?0:100;if(!(flags[i/8]&(1u<<(i%8)))){append(5,p-o);continue;}
  auto h=hdr(ByteView(v[1]).subspan(pos[1]),p,reserve,o);if(!h.len)fail("sqlpage1: invalid reconstructed btree header");append(1,h.len);
  if(h.cells>v[2].size()-pos[2])fail("sqlpage1: fewer cell pointers");unsigned prev=h.first;
  for(unsigned j=0;j<h.cells;++j){auto k=pos[2]++;unsigned z=(unsigned(v[2][k])<<8)|v[3][k];unsigned off=uint16_t(prev+((z>>1)^(0u-(z&1))));if(off<h.first||off>=p-reserve)fail("sqlpage1: cell pointer");out.push_back(uint8_t(off>>8));out.push_back(uint8_t(off));prev=off;}
  append(4,h.first-o-h.len-2*h.cells);append(5,p-h.first);}
 if(out.size()!=n*p)fail("sqlpage1: restored size");for(unsigned k:{1u,2u,4u,5u})if(pos[k]!=v[k].size())fail("sqlpage1: trailing lane");return out;
}
} // namespace ac::sqlpages
