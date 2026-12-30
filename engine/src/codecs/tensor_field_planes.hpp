#pragma once
#include "adaptive_numeric_planes.hpp"
#include <algorithm>
#include <set>
#include <string>

// A deliberately bounded, non-executing subset of the safetensors header. No
// model framework. Never instantiates tensor types or normalizes float bits.
// Rejects unsupported JSON escapes, unknown dtypes, gaps/overlaps, duplicate
// keys, and shape/extent mismatches. Failures do not affect other candidates.
namespace ac::tensorplanes {
constexpr size_t file_cap=128u<<20,header_cap=2u<<20,descriptor_cap=16384;
struct Rec {size_t a=0,z=0;unsigned m=0;};
struct Layout {size_t header=0;std::vector<Rec> rec;std::array<size_t,7> size{};};
class Parser {
 ByteView b;size_t p=0;
 void ws(){while(p<b.size()&&(b[p]==32||b[p]==10||b[p]==13||b[p]==9))++p;}
 public:
 Parser(ByteView bytes):b(bytes){}
 bool take(char c){ws();if(p<b.size()&&b[p]==uint8_t(c)){++p;return true;}return false;}
 void need(char c){if(!take(c))fail("tensorplanes1: JSON delimiter");}
 std::string_view str(){ws();if(p==b.size()||b[p++]!='"')fail("tensorplanes1: expected string");
 size_t s=p;while(p<b.size()&&b[p]!='"'){if(b[p]<32||b[p]==92)fail("tensorplanes1: escaped/unsupported string");++p;}
 if(p==b.size())fail("tensorplanes1: unterminated string");return {reinterpret_cast<const char*>(b.data()+s),p++-s};}
 size_t nat(){ws();if(p==b.size()||b[p]<'0'||b[p]>'9')fail("tensorplanes1: expected integer");
 size_t v=b[p++]-'0';if(v==0&&p<b.size()&&b[p]>='0'&&b[p]<='9')fail("tensorplanes1: leading zero");
 while(p<b.size()&&b[p]>='0'&&b[p]<='9'){unsigned j=b[p++]-'0';if(v>(file_cap-j)/10)fail("tensorplanes1: integer cap");v=10*v+j;}return v;}
 void end(){ws();if(p!=b.size())fail("tensorplanes1: header trailing bytes");}
};
inline bool signature(ByteView b){if(b.size()<11||b.size()>file_cap||b[8]!='{')return false;size_t n=0;for(unsigned i=0;i<8;++i){if(i>=4&&b[i])return false;if(i<4)n|=size_t(b[i])<<(8*i);}return n>=2&&n<=header_cap&&n<=b.size()-8;}
inline std::pair<unsigned,unsigned> dtype(std::string_view t){
 if(t=="F16")return {4,2};if(t=="BF16")return {5,2};if(t=="F32")return {6,4};
 if(t=="I8"||t=="U8"||t=="BOOL"||t=="F8_E4M3"||t=="F8_E5M2")return {0,1};
 if(t=="I16"||t=="U16")return {0,2};if(t=="I32"||t=="U32")return {0,4};
 if(t=="I64"||t=="U64"||t=="F64")return {0,8};fail("tensorplanes1: unsupported dtype");
}
inline Layout parse(ByteView b){
 if(!signature(b))fail("tensorplanes1: no supported complete file");
 Layout l;size_t n=0;for(unsigned i=0;i<4;++i)n|=size_t(b[i])<<(8*i);l.header=8+n;size_t body=b.size()-l.header;
 Parser s(b.subspan(8,n));s.need('{');std::set<std::string_view> names;
 if(!s.take('}')){do{
  auto name=s.str();if(names.size()>=descriptor_cap||!names.insert(name).second)fail("tensorplanes1: repeated name/cap");s.need(':');s.need('{');
  if(name=="__metadata__"){if(!s.take('}')){do{(void)s.str();s.need(':');(void)s.str();}while(s.take(','));s.need('}');}continue;}
  unsigned mask=0,m=0,w=0;size_t shape=1,a=0,z=0;
  do{auto key=s.str();s.need(':');unsigned bit=0;
    if(key=="dtype"){bit=1;auto d=dtype(s.str());m=d.first;w=d.second;}
    else if(key=="shape"){bit=2;s.need('[');unsigned rank=0;if(!s.take(']')){do{if(++rank>32)fail("tensorplanes1: rank cap");size_t d=s.nat();if(d&&shape>file_cap/d)fail("tensorplanes1: shape cap");shape*=d;}while(s.take(','));s.need(']');}}
    else if(key=="data_offsets"){bit=4;s.need('[');a=s.nat();s.need(',');z=s.nat();s.need(']');}
    else fail("tensorplanes1: unknown descriptor key");
    if(mask&bit)fail("tensorplanes1: repeated descriptor key");mask|=bit;
  }while(s.take(','));s.need('}');if(mask!=7||a>z||z>body||shape>(z-a)/w||shape*w!=z-a)fail("tensorplanes1: invalid bounds or shape");
  l.rec.push_back({a,z,m});
 }while(s.take(','));s.need('}');}s.end();
 std::sort(l.rec.begin(),l.rec.end(),[](auto x,auto y){return x.a!=y.a?x.a<y.a:x.z<y.z;});
 size_t offset=0;for(auto r:l.rec){if(r.a!=offset)fail("tensorplanes1: gap or overlap");offset=r.z;l.size[r.m]+=r.z-r.a;}
 if(offset!=body||!(l.size[4]+l.size[5]+l.size[6]))fail("tensorplanes1: no floating storage or incomplete frame");return l;
}
inline Bytes trans(ByteView b,bool inv){
 auto l=parse(b);Bytes out(b.size());std::copy_n(b.begin(),l.header,out.begin());
 std::array<size_t,7> begin{},used{};size_t at=l.header;
 for(unsigned m=0;m<7;++m){begin[m]=at;at+=l.size[m];}
 for(auto r:l.rec){const unsigned m=r.m,w=m?numplanes::width(m):1;size_t n=(r.z-r.a)/w,rows=l.size[m]/w,i0=l.header+r.a,base=begin[m]+used[m]/w;
  if(!m){if(inv)std::copy_n(b.begin()+base,n,out.begin()+i0);else std::copy_n(b.begin()+i0,n,out.begin()+base);}
  else for(size_t i=0;i<n;++i){
   if(!inv){uint32_t v=numplanes::bits(numplanes::word(b.data()+i0+i*w,w),m,false);for(unsigned k=0;k<w;++k)out[base+(w-1-k)*rows+i]=uint8_t(v>>(8*k));}
   else{uint32_t v=0;for(unsigned k=0;k<w;++k)v|=uint32_t(b[base+(w-1-k)*rows+i])<<(8*k);v=numplanes::bits(v,m,true);for(unsigned k=0;k<w;++k)out[i0+i*w+k]=uint8_t(v>>(8*k));}
  }
  used[m]+=r.z-r.a;
 }return out;
}
class Codec final: public ICodec{
 public:CodecDescriptor describe()const override{CodecDescriptor d;d.id="tensorplanes.v1";d.name="Typed safetensors field planes";d.kind=CodecKind::Transform;d.version=1;d.description="Checked offsets/shapes; literal header; lossless signed exponent and significand planes pooled by dtype";return d;}
 EncodeResult encode(ByteView in,const CodecParams&)override{return {trans(in,false),{}};}
 DecodeResult decode(ByteView in,ByteView meta,const CodecParams&)override{if(!meta.empty())fail("tensorplanes1: unexpected metadata");return {trans(in,true)};}
};
} // namespace ac::tensorplanes
