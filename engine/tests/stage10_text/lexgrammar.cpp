// Research-only: discover a short reversible binary grammar in observed source
// bytes, not a language parser or a hardcoded token dictionary. Reads no paths.
#include "ac/registry.hpp"
#include <array>
#include <algorithm>
namespace ac::lexgrammar{
constexpr size_t cap=2u<<20;
unsigned family(unsigned c){if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_')return 1;if(c>='0'&&c<='9')return 2;
 if(c==' '||c=='\t')return 3;if(c>=33&&c<=126)return 4;return 0;}
class Codec final:public ICodec{
public:CodecDescriptor describe()const override{CodecDescriptor d;d.id="lexgrammar.v1";d.name="Bounded byte-grammar for recurrent lexical runs";d.kind=CodecKind::Transform;d.version=1;return d;}
EncodeResult encode(ByteView in,const CodecParams& p)override{
 if(!p.key().empty()||in.size()<512||in.size()>cap)fail("lexgrammar: extent/params");
 std::array<bool,256> seen{};std::array<unsigned,256> kind{};Bytes avail;size_t text=0,marks=0,lines=0;
 for(auto c:in){seen[c]=true;text+=c==9||c==10||c==13||(c>=32&&c<127);marks+=family(c)==4;lines+=c==10;}
 if(text*100<in.size()*90||marks*65<in.size()||!lines)fail("lexgrammar: weak lexical evidence");
 for(unsigned c=0;c<256;++c){kind[c]=family(c);if(c>=128&&!seen[c])avail.push_back(uint8_t(c));}
 if(avail.size()<4)fail("lexgrammar: spare symbol budget");std::vector<std::array<uint8_t,3>> rules;
 Bytes v(in.begin(),in.end());std::vector<unsigned> counts(65536);
 for(unsigned s:avail){std::fill(counts.begin(),counts.end(),0u);unsigned best=0,key=0;
  for(size_t i=1;i<v.size();++i){auto a=v[i-1],b=v[i];if(!kind[a]||kind[a]!=kind[b])continue;unsigned k=(unsigned(a)<<8)|b;
   ++counts[k];}
  for(unsigned k=0;k<65536;++k)if(counts[k]>best){best=counts[k];key=k;}
  if(best<std::max<size_t>(12,in.size()/1500))break;uint8_t a=uint8_t(key>>8),b=uint8_t(key);
  size_t i=0,o=0;while(i<v.size()){if(v[i]==a&&i+1<v.size()&&v[i+1]==b){v[o++]=uint8_t(s);i+=2;}else v[o++]=v[i++];}
  v.resize(o);kind[s]=kind[a];rules.push_back({uint8_t(s),a,b});if(rules.size()==64)break;
 }
 if(rules.size()<4)fail("lexgrammar: no recurrent grammar");
 EncodeResult z;auto& out=z.data;put_varint(out,in.size());put_u32(out,crc32c(in));out.push_back(uint8_t(rules.size()));
 for(auto t:rules)out.insert(out.end(),t.begin(),t.end());out.insert(out.end(),v.begin(),v.end());return z;}
DecodeResult decode(ByteView in,ByteView meta,const CodecParams& p)override{
 if(!meta.empty()||!p.key().empty()||in.size()>cap+512)fail("lexgrammar: input limit");Reader r(in);auto n=r.varint();auto crc=r.u32();unsigned k=r.u8();
 if(!n||n>cap||!k||k>64)fail("lexgrammar: header");std::array<bool,256> defined{};std::array<size_t,256> len{};len.fill(1);
 std::array<std::pair<uint8_t,uint8_t>,256> rules{};
 for(unsigned j=0;j<k;++j){auto c=r.u8(),a=r.u8(),b=r.u8();if(c<128||defined[c]||a==c||b==c||(a>=128&&!defined[a])||(b>=128&&!defined[b])||len[a]+len[b]>n)fail("lexgrammar: grammar rule");
  defined[c]=true;len[c]=len[a]+len[b];rules[c]={a,b};}
 DecodeResult d;d.data.reserve(size_t(n));std::array<uint8_t,66> todo{};
 for(auto c:r.bytes(r.remaining())){if(len[c]>n-d.data.size())fail("lexgrammar: expansion bound");size_t s=1;todo[0]=c;
  while(s){auto x=todo[--s];if(!defined[x])d.data.push_back(x);else{if(s+2>todo.size())fail("lexgrammar: expansion depth");todo[s++]=rules[x].second;todo[s++]=rules[x].first;}}}
 if(d.data.size()!=n||crc32c(d.data)!=crc)fail("lexgrammar: restored bytes");return d;}
};static const bool registered=[](){CodecRegistry::instance().add(std::make_unique<Codec>());return true;}();
}

