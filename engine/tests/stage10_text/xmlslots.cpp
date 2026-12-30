// Stage10 XML attribute slots. No XML entity processing, no network/file IO.
#include "ac/registry.hpp"
#include <array>
#include <map>
#include <algorithm>
namespace ac::xmlslots{
using SV=std::string_view;using V=std::vector<SV>;
constexpr size_t cap=2u<<20, cellcap=300000, eventcap=65536,defcap=384;
bool ws(char c){return c==' '||c=='\t'||c=='\r'||c=='\n';}
bool name0(unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_'||c==':'||c>=128;}
bool name(unsigned char c){return name0(c)||c=='-'||c=='.'||(c>='0'&&c<='9');}
void append(Bytes& b,SV s){if(!s.empty())b.insert(b.end(),s.begin(),s.end());}
SV view(ByteView b){return b.empty()?SV{}:SV(reinterpret_cast<const char*>(b.data()),b.size());}
struct Event{size_t a,b;unsigned id;V vals;};
template<class F>void scan(SV s,F visit){
 size_t i=0;while((i=s.find('<',i))!=SV::npos){size_t a=i++;
 if(i==s.size())break;
 if(s.compare(a,4,"<!--")==0||s.compare(a,9,"<![CDATA[")==0||s[i]=='?'){
  SV close=s[i]=='?'?SV("?>"):s.compare(a,4,"<!--")==0?SV("-->"):SV("]]>");
  auto end=s.find(close,i+1);if(end==SV::npos)break;i=end+close.size();continue;}
 if(s[i]=='!'){int depth=0;char q=0;for(++i;i<s.size();++i){char c=s[i];if(q){if(q==c)q=0;continue;}
   if(c=='"'||c==39)q=c;else if(c=='[')++depth;else if(c==']'&&depth)--depth;else if(c=='>'&&!depth){++i;break;}}continue;}
 if(!name0(s[i]))continue;
 size_t n=i++;while(i<s.size()&&name(s[i]))++i;const auto tag=s.substr(n,i-n);(void)tag;
 V literals,vals;size_t prev=a;bool good=false;for(;;){while(i<s.size()&&ws(s[i]))++i;
  if(i==s.size())break;if(s[i]=='/'&&i+1<s.size()&&s[i+1]=='>'){i+=2;good=true;break;}if(s[i]=='>'){++i;good=true;break;}
  if(!name0(s[i])||vals.size()>=48||i-a>131072)break;++i;while(i<s.size()&&name(s[i]))++i;while(i<s.size()&&ws(s[i]))++i;
  if(i==s.size()||s[i]!='=')break;++i;while(i<s.size()&&ws(s[i]))++i;
  if(i==s.size()||(s[i]!=39&&s[i]!='"'))break;char quote=s[i++];size_t b=i;auto e=s.find(quote,b);if(e==SV::npos){i=s.size();break;}
  if(e-a>131072){i=e+1;break;}literals.push_back(s.substr(prev,b-prev));vals.push_back(s.substr(b,e-b));prev=e;i=e+1;
 }if(good&&!vals.empty()){literals.push_back(s.substr(prev,i-prev));visit(a,i,std::move(literals),std::move(vals));}}
}
class Codec final:public ICodec{
public:CodecDescriptor describe()const override{CodecDescriptor d;d.id="xmlslots.v1";d.name="In-place XML template IDs plus attribute slot columns";d.kind=CodecKind::Transform;d.version=1;return d;}
 EncodeResult encode(ByteView in,const CodecParams& p)override{
  if(!p.key().empty()||in.empty()||in.size()>cap)fail("xmlslots: extent");auto s=view(in);
  std::array<bool,256> exists{};for(auto c:in)exists[c]=true;Bytes spare;for(unsigned c=128;c<256;++c)if(!exists[c])spare.push_back(uint8_t(c));if(spare.empty())fail("xmlslots: no spare symbols");
  std::map<V,unsigned> lookup;std::vector<V> defs(1);std::vector<size_t> counts(1);std::vector<Event> ev;size_t cells=0;
  scan(s,[&](size_t a,size_t b,V shape,V vals){auto it=lookup.find(shape);unsigned id;
   if(it!=lookup.end())id=it->second;else{if(defs.size()>defcap)return;id=unsigned(defs.size());lookup.emplace(shape,id);defs.push_back(std::move(shape));counts.push_back(0);}
   if(ev.size()>=eventcap||(cells+=vals.size())>cellcap)fail("xmlslots: event/cell cap");++counts[id];ev.push_back({a,b,id,std::move(vals)});});
  std::vector<unsigned> order;for(unsigned j=1;j<defs.size();++j)if(counts[j]>=4)order.push_back(j);
  auto weight=[&](unsigned j){size_t n=0;for(auto v:defs[j])n+=v.size();return (n-1)*(counts[j]-1);};
  std::sort(order.begin(),order.end(),[&](auto a,auto b){auto x=weight(a),y=weight(b);return x!=y?x>y:a<b;});
  order.resize(std::min({order.size(),spare.size(),size_t(96)}));if(order.empty())fail("xmlslots: no recurring attribute template");
  std::vector<uint8_t> codes(defs.size());EncodeResult res;auto& out=res.data;put_varint(out,in.size());put_u32(out,crc32c(in));out.push_back(uint8_t(order.size()));
  for(size_t k=0;k<order.size();++k){auto id=order[k];codes[id]=spare[k];out.push_back(spare[k]);out.push_back(uint8_t(defs[id].size()-1));for(auto v:defs[id]){put_varint(out,v.size());append(out,v);}}
  Bytes stream;std::vector<std::vector<size_t>> grouped(defs.size());size_t prev=0;
  for(size_t j=0;j<ev.size();++j){auto& e=ev[j];if(!codes[e.id])continue;append(stream,s.substr(prev,e.a-prev));stream.push_back(codes[e.id]);prev=e.b;grouped[e.id].push_back(j);}
  append(stream,s.substr(prev));put_varint(out,stream.size());out.insert(out.end(),stream.begin(),stream.end());
  for(auto id:order)for(size_t c=0;c+1<defs[id].size();++c)for(auto j:grouped[id]){append(out,ev[j].vals[c]);out.push_back(spare[0]);}return res;
 }
 DecodeResult decode(ByteView in,ByteView meta,const CodecParams& p)override{
  if(!p.key().empty()||!meta.empty()||in.size()>2*cap)fail("xmlslots: decode extent");Reader r(in);auto n=r.varint();auto crc=r.u32();unsigned k=r.u8();
  if(!n||n>cap||!k||k>96)fail("xmlslots: header");std::array<unsigned,256> code{};std::vector<V> defs(1+k);uint8_t marker=0;
  for(unsigned j=1;j<=k;++j){auto c=r.u8();auto nc=r.u8();if(c<128||code[c]||!nc||nc>48)fail("xmlslots: dictionary");if(j==1)marker=c;code[c]=j;
   for(unsigned f=0;f<=nc;++f){auto z=r.varint();if(z>n)fail("xmlslots: literal length");defs[j].push_back(view(r.bytes(size_t(z))));}}
  auto m=r.varint();if(m>n)fail("xmlslots: skeleton length");auto main=r.bytes(size_t(m));std::vector<size_t> count(k+1),hit(k+1);size_t cells=0,events=0;
  for(auto v:main)if(auto j=code[v]){++count[j];if(++events>eventcap||(cells+=defs[j].size()-1)>cellcap)fail("xmlslots: decoded cell cap");}
  auto values=view(r.bytes(r.remaining()));size_t pos=0;std::vector<V> columns(k+1);for(unsigned j=1;j<=k;++j){
   if(count[j]<4)fail("xmlslots: unused schema");size_t z=count[j]*(defs[j].size()-1);columns[j].reserve(z);for(size_t i=0;i<z;++i){auto at=values.find(char(marker),pos);if(at==SV::npos)fail("xmlslots: missing slot");columns[j].push_back(values.substr(pos,at-pos));pos=at+1;}}
  if(pos!=values.size())fail("xmlslots: trailing bits");DecodeResult d;auto& out=d.data;out.reserve(size_t(n));auto emit=[&](SV v){if(v.size()>n-out.size())fail("xmlslots: output bound");append(out,v);};
  for(auto c:main){auto j=code[c];if(!j){if(out.size()>=n)fail("xmlslots: raw bound");out.push_back(c);continue;}
   auto idx=hit[j]++;for(size_t i=0;i+1<defs[j].size();++i){emit(defs[j][i]);emit(columns[j][i*count[j]+idx]);}emit(defs[j].back());}
  if(out.size()!=n||crc32c(out)!=crc)fail("xmlslots: recovered bytes");return d;
 }
}; static const bool registered=[](){CodecRegistry::instance().add(std::make_unique<Codec>());return true;}();
}

