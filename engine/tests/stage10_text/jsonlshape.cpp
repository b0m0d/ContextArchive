// Optional Stage10 reversible record representation, not a JSON normalizer.
// Syntax is only evidence for repeated byte templates; reconstruction uses originals.
#include "ac/registry.hpp"
#include <algorithm>
#include <map>
#include <string_view>
namespace ac::jsonlshape{
using SV=std::string_view;
using Shape=std::vector<SV>;
constexpr size_t cap=2u<<20,maxrows=32768,maxfields=48,maxcells=400000;
bool ws(char c){return c==' '||c=='\t'||c=='\r';}
void skip(SV s,size_t& i){while(i<s.size()&&ws(s[i]))++i;}
bool quoted(SV s,size_t& i){if(i>=s.size()||s[i++]!='"')return false;
 while(i<s.size()){auto c=s[i++];if(c=='"')return true;if(c=='\\'&&i<s.size())++i;}return false;}
bool parse(SV row,Shape& shape,std::vector<SV>& vals){
 auto s=row;if(!s.empty()&&s.back()=='\n')s.remove_suffix(1);
 size_t i=0,prev=0;skip(s,i);if(i>=s.size()||s[i++]!='{')return false;
 for(;;){skip(s,i);if(vals.size()==maxfields||!quoted(s,i))return false;skip(s,i);
  if(i>=s.size()||s[i++]!=':')return false;skip(s,i);if(i>=s.size())return false;
  size_t a=i,b=i;
  if(s[i]=='"'){if(!quoted(s,i))return false;++a;b=i-1;}
  else{int depth=0;while(i<s.size()){
     char c=s[i];if(c=='"'){if(!quoted(s,i))return false;continue;}
     if(c=='{'||c=='['){if(++depth>64)return false;}else if(c=='}'||c==']'){if(!depth)break;--depth;}
     else if(c==','&&!depth)break;++i;}
   b=i;while(b>a&&ws(s[b-1]))--b;if(depth||a==b)return false;}
  shape.push_back(row.substr(prev,a-prev));vals.push_back(row.substr(a,b-a));prev=b;skip(s,i);
  if(i>=s.size())return false;if(s[i]==','){++i;continue;}
  if(s[i++]!='}')return false;skip(s,i);if(i!=s.size())return false;
  shape.push_back(row.substr(prev));return true;}
}
void append(Bytes& out,SV s){if(!s.empty())out.insert(out.end(),s.begin(),s.end());}
SV view(ByteView x){return x.empty()?SV{}:SV(reinterpret_cast<const char*>(x.data()),x.size());}
// Raw log lexical templates: decimal and explicit 0x tokens are event slots.
// Other text is opaque. Similarity is measured via recurring complete skeletons.
bool logparse(SV row,Shape& shape,std::vector<SV>& vals){
 size_t i=0,prev=0;bool has_alpha=false;
 auto digit=[](char c){return c>='0'&&c<='9';};
 auto hex=[&](char c){return digit(c)||(c>='A'&&c<='F')||(c>='a'&&c<='f');};
 while(i<row.size()){
  unsigned char c=static_cast<unsigned char>(row[i]);if(!c)return false;
  if(!digit(char(c))){has_alpha|=(c>='A'&&c<='Z')||(c>='a'&&c<='z');++i;continue;}
  size_t a=i++;
  if(c=='0'&&i+1<row.size()&&(row[i]=='x'||row[i]=='X')&&hex(row[i+1])){++i;while(i<row.size()&&hex(row[i]))++i;}
  else while(i<row.size()&&digit(row[i]))++i;
  if(vals.size()==maxfields)return false;
  shape.push_back(row.substr(prev,a-prev));vals.push_back(row.substr(a,i-a));prev=i;}
 if(!has_alpha||vals.size()<2)return false;shape.push_back(row.substr(prev));return true;
}
struct Row{SV literal; unsigned id;std::vector<SV> vals;};
class Codec final:public ICodec{
bool log_;
public: explicit Codec(bool log=false):log_(log){} CodecDescriptor describe()const override{CodecDescriptor d;d.id=log_?"logshape.v1":"jsonlshape.v1";d.name=log_?"Exact log-template grouped numeric slots":"Exact row-template grouped columns";d.kind=CodecKind::Transform;d.version=1;return d;}
EncodeResult encode(ByteView in,const CodecParams& p)override{
 if(!p.key().empty()||!in.size()||in.size()>cap)fail("jsonlshape: input extent/parameters");
 auto text=view(in);std::map<Shape,unsigned> keys;std::vector<Shape> defs(1);
 std::vector<size_t> counts(1);std::vector<Row> rows;size_t parsed=0,cells=0;
 for(size_t a=0;a<text.size();){size_t e=text.find('\n',a);if(e==SV::npos)e=text.size();else ++e;
  if(rows.size()==maxrows)fail("jsonlshape: row cap");auto row=text.substr(a,e-a);a=e;
  Shape shape;std::vector<SV> vals;unsigned id=0;
  if(row.size()<=131072&&(log_?logparse(row,shape,vals):parse(row,shape,vals))){auto it=keys.find(shape);
   if(it!=keys.end())id=it->second;else if(defs.size()<=240){id=unsigned(defs.size());keys.emplace(shape,id);defs.push_back(std::move(shape));counts.push_back(0);}
   if(id){++counts[id];cells+=vals.size();if(cells>maxcells)fail("jsonlshape: cell cap");}}
  if(!id)vals.clear();rows.push_back({row,id,std::move(vals)});}
 std::vector<unsigned> code(defs.size());std::vector<unsigned> used;
 for(unsigned i=1;i<defs.size();++i)if(counts[i]>=4){used.push_back(i);code[i]=unsigned(used.size());parsed+=counts[i];}
 if(used.empty()||parsed*2<rows.size())fail("jsonlshape: insufficient recurrent schemas");
 EncodeResult res;auto& out=res.data;put_varint(out,in.size());put_u32(out,crc32c(in));put_varint(out,rows.size());out.push_back(uint8_t(used.size()));
 for(auto id:used){const auto& f=defs[id];out.push_back(uint8_t(f.size()-1));for(auto s:f){put_varint(out,s.size());append(out,s);}}
 std::vector<std::vector<size_t>> groups(used.size()+1);
 for(size_t i=0;i<rows.size();++i){auto c=code[rows[i].id];out.push_back(uint8_t(c));groups[c].push_back(i);}
 for(auto i:groups[0]){put_varint(out,rows[i].literal.size());append(out,rows[i].literal);}
 for(auto id:used)for(size_t col=0;col+1<defs[id].size();++col)for(auto i:groups[code[id]]){append(out,rows[i].vals[col]);out.push_back('\n');}
 if(out.size()>cap*2)fail("jsonlshape: output limit");return res;}
DecodeResult decode(ByteView in,ByteView meta,const CodecParams& p)override{
 if(!p.key().empty()||!meta.empty()||in.size()>cap*2)fail("jsonlshape: input metadata/limit");Reader r(in);
 auto n=r.varint();auto crc=r.u32();auto nr=r.varint();auto ng=r.u8();
 if(!n||n>cap||!nr||nr>maxrows||!ng||ng>240)fail("jsonlshape: header");
 std::vector<Shape> defs(ng+1);for(unsigned g=1;g<=ng;++g){unsigned nf=r.u8();if(!nf||nf>maxfields)fail("jsonlshape: schema fields");
  for(unsigned j=0;j<=nf;++j){auto len=r.varint();if(len>n)fail("jsonlshape: schema extent");defs[g].push_back(view(r.bytes(size_t(len))));}}
 auto ids=r.bytes(size_t(nr));std::vector<std::vector<size_t>> groups(ng+1);size_t nc=0;
 for(size_t i=0;i<nr;++i){auto g=ids[i];if(g>ng)fail("jsonlshape: schema id");groups[g].push_back(i);if(g)nc+=defs[g].size()-1;}
 if(nc>maxcells)fail("jsonlshape: decoded cell cap");std::vector<std::vector<SV>> fields(nr);std::vector<SV> raw(nr);
 for(auto i:groups[0]){auto z=r.varint();if(z>n)fail("jsonlshape: raw row extent");raw[i]=view(r.bytes(size_t(z)));}
 auto values=view(r.bytes(r.remaining()));size_t cur=0;
 for(unsigned g=1;g<=ng;++g){if(groups[g].size()<4)fail("jsonlshape: unused schema");for(size_t j=0;j+1<defs[g].size();++j)for(auto i:groups[g]){
  auto pos=values.find('\n',cur);if(pos==SV::npos)fail("jsonlshape: unterminated cell");fields[i].push_back(values.substr(cur,pos-cur));cur=pos+1;}}
 if(cur!=values.size())fail("jsonlshape: trailing data");DecodeResult d;d.data.reserve(size_t(n));
 auto emit=[&](SV s){if(s.size()>n-d.data.size())fail("jsonlshape: expansion bound");append(d.data,s);};
 for(size_t i=0;i<nr;++i){unsigned g=ids[i];if(!g){emit(raw[i]);continue;}auto& f=fields[i];for(size_t j=0;j<f.size();++j){emit(defs[g][j]);emit(f[j]);}emit(defs[g].back());}
 if(d.data.size()!=n||crc32c(d.data)!=crc)fail("jsonlshape: reconstructed bytes");return d;}
};static const bool registered=[](){CodecRegistry::instance().add(std::make_unique<Codec>());CodecRegistry::instance().add(std::make_unique<Codec>(true));return true;}();
}
