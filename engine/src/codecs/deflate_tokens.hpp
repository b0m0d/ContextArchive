// Bit-exact operator, format DTN1/DTNP + DT0. The distinct v2 registry ID extends only ZIP outer bounds.
// One reversible byte-stream transform. No library re-deflater; original codes are rebuilt.
#pragma once
#include "deflate_tokens_probe.hpp"
#include "ac/registry.hpp"
#include <array>
#include <algorithm>
#include <cstring>
#include <limits>
#include <optional>
#include <utility>
namespace ac::tokenflate {
constexpr size_t max_blocks=8192,max_tokens=2u<<20,max_members=384,total_raw_cap=32u<<20;
inline void check(bool ok,const char* why){if(!ok)fail(std::string("deflatetokens: ")+why);}
inline ByteView sub(ByteView d,size_t i,size_t n){check(i<=d.size()&&n<=d.size()-i,"range");return d.subspan(i,n);}
inline uint32_t le(ByteView d,size_t i,unsigned n){auto p=sub(d,i,n);uint32_t z=0;for(unsigned j=0;j<n;++j)z|=uint32_t(p[j])<<(8*j);return z;}
inline uint32_t be(ByteView d,size_t i,unsigned n){auto p=sub(d,i,n);uint32_t z=0;for(auto c:p)z=(z<<8)|c;return z;}
inline void app(Bytes& dst,ByteView s,size_t cap=norm_cap){check(dst.size()<=cap&&s.size()<=cap-dst.size(),"aggregate cap");dst.insert(dst.end(),s.begin(),s.end());}
inline void blob(Bytes& b,ByteView x,size_t cap=norm_cap){put_varint(b,x.size());app(b,x,cap);}
inline ByteView blob(Reader& r,size_t cap=norm_cap){auto n=r.varint();check(n<=cap,"blob cap");return r.bytes(size_t(n));}
inline size_t num(Reader& r,size_t max){auto v=r.varint();check(v<=max,"integer cap");return size_t(v);}
inline uint32_t crc(ByteView x){
 static const auto table=[] {std::array<uint32_t,256> t{};for(unsigned j=0;j<256;++j){uint32_t a=j;for(unsigned k=0;k<8;++k)a=(a>>1)^((0u-(a&1u))&0xedb88320u);t[j]=a;}return t;}();
 uint32_t a=~0u;for(auto c:x)a=table[(a^c)&255]^(a>>8);return ~a;
}
inline uint32_t adler(ByteView x){uint32_t a=1,b=0;for(size_t k=0;k<x.size();){auto n=std::min<size_t>(5552,x.size()-k);for(auto c:x.subspan(k,n)){a+=c;b+=a;}a%=65521;b%=65521;k+=n;}return (b<<16)|a;}
struct Bits {
 ByteView d;size_t p=0,end;
 explicit Bits(ByteView b):d(b),end(b.size()*8){}
 Bits(ByteView b,size_t n):d(b),end(n){check(n<=b.size()*8,"header bit count");}
 uint32_t peek(unsigned k)const {size_t i=p>>3;uint32_t w=0;
  if(i+3<=d.size())w=uint32_t(d[i])|uint32_t(d[i+1])<<8|uint32_t(d[i+2])<<16;
  else for(unsigned j=0;j<3&&i+j<d.size();++j)w|=uint32_t(d[i+j])<<(8*j);
  return (w>>(p&7))&((1u<<k)-1);
 }
 void skip(size_t k){check(p<=end&&k<=end-p,"truncated bits");p+=k;}
 uint32_t take(unsigned k){auto v=peek(k);skip(k);return v;}
};
struct PutBits {
 Bytes b;uint32_t acc=0;unsigned n=0;size_t p=0;
 void put(uint32_t v,unsigned k){check(k<=16&&v<(1u<<k),"bit range");acc|=v<<n;n+=k;p+=k;
  while(n>=8){check(b.size()<norm_cap,"bit limit");b.push_back(uint8_t(acc));acc>>=8;n-=8;}
 }
 void aligned(ByteView s){check(!n,"alignment");app(b,s);p+=s.size()*8;}
 void finish(){if(n){b.push_back(uint8_t(acc));n=acc=0;}}
};
inline void cp(Bits& r,PutBits& w,size_t n){while(n){auto k=unsigned(std::min<size_t>(16,n));w.put(r.take(k),k);n-=k;}}
struct Huff {
 std::array<uint16_t,288> rev{},symbols{};std::array<uint8_t,288> len{};
 std::array<uint16_t,16> first{},offset{},cnt{};
 std::array<uint16_t,512> lookup{};unsigned hi=0,q=0;
 Huff()=default;
 explicit Huff(ByteView ls){check(ls.size()<=288,"alphabet");for(auto k:ls){check(k<=15,"word");if(k)++cnt[k];hi=std::max(hi,unsigned(k));}
  std::array<unsigned,16> next{},off{};unsigned c=0,index=0;q=std::min(hi,9u);
  for(unsigned k=1;k<=hi;++k){c=(c+cnt[k-1])<<1;check(c+cnt[k]<=1u<<k,"oversubscribed tree");first[k]=uint16_t(c);next[k]=c;offset[k]=uint16_t(index);off[k]=index;index+=cnt[k];}
  for(unsigned s=0;s<ls.size();++s){auto k=ls[s];if(!k)continue;len[s]=k;auto x=next[k]++;unsigned y=0;for(unsigned j=0;j<k;++j)y=y*2+((x>>j)&1);rev[s]=uint16_t(y);symbols[off[k]++]=uint16_t(s);
   if(k<=q)for(unsigned i=y;i<(1u<<q);i+=1u<<k)lookup[i]=uint16_t((s<<4)|k);
  }
 }
 unsigned get(Bits&r)const{
  auto v=lookup[r.peek(q)];if(v){r.skip(v&15);return v>>4;}
  unsigned raw=r.peek(hi),c=0;for(unsigned k=1;k<=hi;++k){c=c*2+((raw>>(k-1))&1);if(c>=first[k]&&c-first[k]<cnt[k]){r.skip(k);return symbols[offset[k]+c-first[k]];}}
  fail("deflatetokens: invalid Huffman symbol");
 }
 void emit(PutBits&w,unsigned s)const{check(s<len.size()&&len[s],"undefined Huffman symbol");w.put(rev[s],len[s]);}
};
struct Trees {Huff lit,dist;};
inline const Trees& fixed(){static const auto t=[] {Bytes a(288);std::fill_n(a.begin(),144,8);std::fill(a.begin()+144,a.begin()+256,9);std::fill(a.begin()+256,a.begin()+280,7);std::fill(a.begin()+280,a.end(),8);return Trees{Huff(a),Huff(Bytes(32,5))};}();return t;}
struct Head {bool last;int stored=-1; const Trees* trees=nullptr;};
inline Head hdr(Bits&r,unsigned start,Trees& t){
 Head h{r.take(1)!=0};auto mode=r.take(2);
 if(!mode){r.take((8-((start+3)&7))&7);auto n=r.take(16),nn=r.take(16);check((n^nn)==65535,"stored LEN");h.stored=int(n);return h;}
 if(mode==1){h.trees=&fixed();return h;}check(mode==2,"reserved block type");
 auto nl=r.take(5)+257,nd=r.take(5)+1,nc=r.take(4)+4;check(nl<=286&&nd<=32,"tree size");
 constexpr uint8_t order[]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};std::array<uint8_t,19>a{};for(unsigned i=0;i<nc;++i)a[order[i]]=uint8_t(r.take(3));
 Huff c(a);Bytes ls;ls.reserve(nl+nd);
 while(ls.size()<nl+nd){auto s=c.get(r);unsigned z,n;if(s<16){z=s;n=1;}else if(s==16){check(!ls.empty(),"repeat");n=3+r.take(2);z=ls.back();}else if(s==17){n=3+r.take(3);z=0;}else {n=11+r.take(7);z=0;}
  check(n<=nl+nd-ls.size(),"length repeat");ls.insert(ls.end(),n,uint8_t(z));}
 check(ls[256]>0,"missing EOB");t={Huff(ByteView(ls).first(nl)),Huff(ByteView(ls).subspan(nl))};h.trees=&t;return h;
}
constexpr uint8_t LE[]={0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
constexpr uint16_t LB[]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
inline unsigned dex(unsigned d){return d<4?0:(d>>1)-1;}
inline unsigned dbase(unsigned d){return d<4?d+1:1+((2+(d&1))<<dex(d));}
struct Norm {Bytes representation;size_t consumed=0,raw_length=0;uint32_t crc=0,adler=0;};
inline Norm normalize(ByteView x,size_t allowed_raw,bool do_adler=false){
 check(!x.empty()&&x.size()<=stream_cap,"member size");size_t rawcap=std::min({expanded_cap,allowed_raw,x.size()*192+65536});
 Bits r(x);Bytes heads,flags,lits,dists,raw;PutBits ext;size_t blocks=0;bool last=false;
 while(!last){
  check(++blocks<=max_blocks,"block count");auto p=r.p;Trees local;auto h=hdr(r,unsigned(p&7),local);last=h.last;
  Bits hr=r;hr.p=p;PutBits hw;cp(hr,hw,r.p-p);hw.finish();put_varint(heads,r.p-p);app(heads,hw.b);
  if(h.stored>=0){auto n=size_t(h.stored);check(!(r.p&7),"stored alignment");auto chunk=sub(x,r.p/8,n);r.skip(8*n);app(raw,chunk,rawcap);app(lits,chunk);continue;}
  for(;;){check(flags.size()<max_tokens+blocks,"tokens");auto s=h.trees->lit.get(r);
   if(s==256){flags.push_back(255);break;}
   if(s<256){check(raw.size()<rawcap,"expansion");flags.push_back(0);lits.push_back(uint8_t(s));raw.push_back(uint8_t(s));continue;}
   auto j=s-257;check(j<29,"reserved length");flags.push_back(uint8_t(1+j));auto v=r.take(LE[j]);ext.put(v,LE[j]);auto n=LB[j]+v;
   auto d=h.trees->dist.get(r);check(d<30,"reserved distance");v=r.take(dex(d));ext.put(v,dex(d));auto k=dbase(d)+v;check(k<=raw.size()&&n<=rawcap-raw.size(),"invalid backward distance/expansion");dists.push_back(uint8_t(d));
   for(unsigned i=0;i<n;++i)raw.push_back(raw[raw.size()-k]);
  }
 }
 auto tail=r.take(unsigned((8-(r.p&7))&7));Norm o;o.consumed=r.p/8;o.raw_length=raw.size();o.crc=crc(raw);if(do_adler)o.adler=adler(raw);
 o.representation={'D','T','0'};put_varint(o.representation,blocks);put_varint(o.representation,raw.size());put_u8(o.representation,uint8_t(tail));ext.finish();
 for(auto b:{&heads,&flags,&lits,&dists,&ext.b})blob(o.representation,*b);return o;
}
inline Bytes denormalize(ByteView x,size_t& allraw){
 Reader src(x);check(sig(src.bytes(3),0,"DT0"),"record magic");auto blocks=num(src,max_blocks);check(blocks>0,"block count");auto expected=num(src,std::min(expanded_cap,total_raw_cap-allraw));allraw+=expected;auto tail=src.u8();
 Reader heads(blob(src)),flags(blob(src)),lits(blob(src)),dists(blob(src));Bits ext(blob(src));src.expect_end();
 check(flags.size()<=max_tokens+blocks,"token count");PutBits w;size_t raw=0;
 for(size_t bi=0;bi<blocks;++bi){
  auto n=num(heads,8192);Bits r(heads.bytes((n+7)/8),n);Trees t;auto h=hdr(r,unsigned(w.p&7),t);check(r.p==n&&h.last==(bi+1==blocks),"header mismatch");r.p=0;cp(r,w,n);
  if(h.stored>=0){auto len=size_t(h.stored);check(len<=expected-raw,"stored cap");raw+=len;w.aligned(lits.bytes(len));continue;}
  for(;;){auto f=flags.u8();if(f==255){h.trees->lit.emit(w,256);break;}
   if(!f){h.trees->lit.emit(w,lits.u8());check(raw<expected,"symbol cap");++raw;}
   else{unsigned j=f-1;check(j<29,"length token");h.trees->lit.emit(w,257+j);auto v=ext.take(LE[j]);w.put(v,LE[j]);auto len=LB[j]+v;
    auto d=dists.u8();check(d<30,"distance token");h.trees->dist.emit(w,d);auto k=dex(d);v=ext.take(k);w.put(v,k);check(dbase(d)+v<=raw&&len<=expected-raw,"invalid distance");raw+=len;}
   check(w.b.size()<=stream_cap,"compressed member cap");
  }
 }
 heads.expect_end();flags.expect_end();lits.expect_end();dists.expect_end();check((ext.p+7)/8==ext.d.size()&&raw==expected,"record counts");w.put(tail,unsigned((8-(w.p&7))&7));w.finish();check(w.b.size()<=stream_cap,"encoded size");return std::move(w.b);
}

struct Span {size_t pos,n,raw;uint32_t checksum;bool use_adler;};
inline constexpr size_t unknown=std::numeric_limits<size_t>::max();
inline std::vector<Span> zipranges(ByteView x,bool extended=false){
 check(x.size()>=22,"ZIP header");size_t e=x.size()-22,lo=x.size()>65557?x.size()-65557:0;
 while(!(sig(x,e,"PK\005\006")&&e+22+le(x,e+20,2)==x.size())){check(e>lo,"complete central directory required");--e;}
 size_t count=le(x,e+10,2),p=le(x,e+16,4),csize=le(x,e+12,4);
 check(le(x,e+4,4)==0&&le(x,e+8,2)==count&&count<=(extended?max_zip_entries_v2:max_members)&&p<=e&&csize==e-p,"central directory limits");std::vector<Span> spans;std::vector<std::pair<size_t,size_t>> all_ranges;
 for(size_t i=0;i<count;++i){
  check(p<=e&&e-p>=46&&sig(x,p,"PK\001\002"),"ZIP central entry");
  auto flag=le(x,p+8,2),method=le(x,p+10,2),checksum=le(x,p+16,4),packed=le(x,p+20,4),raw=le(x,p+24,4),j=le(x,p+42,4);
  const size_t central=p,name_len=le(x,p+28,2);
  p+=46+name_len+le(x,p+30,2)+le(x,p+32,2);check(p<=e,"ZIP entry length");
  const bool eligible=!(flag&1)&&member_applicability(method,packed,raw,true)==Applicability::Applicable;
  if(!eligible&&!extended)continue;
  check(sig(x,j,"PK\003\004")&&le(x,j+8,2)==method,"local method");
  const auto local_name=le(x,j+26,2);auto a=size_t(j)+30+local_name+le(x,j+28,2);
  check(a<=e-csize&&packed<=e-csize-a,"ZIP member range");
  if(extended){
   check(le(x,j+6,2)==flag&&local_name==name_len&&
    std::equal(x.begin()+j+30,x.begin()+j+30+local_name,x.begin()+central+46),"ZIP local/central identity");
   all_ranges.emplace_back(j,a+packed);
  }
  if(eligible)spans.push_back({a,packed,raw,checksum,false});
 }
 check(p==e,"ZIP directory end");
 if(extended){std::sort(all_ranges.begin(),all_ranges.end());size_t prev=0;for(auto [begin,end]:all_ranges){check(begin>=prev,"overlapping local ZIP ranges");prev=end;}}
 std::sort(spans.begin(),spans.end(),[](auto a,auto b){return a.pos<b.pos;});size_t prev=0;for(auto s:spans){check(prev<=s.pos,"overlapping members");prev=s.pos+s.n;}return spans;
}
struct Entry{size_t pos,consumed;Bytes norm;};
// Evidence only. A method-8 member whose inflated bytes barely grow is
// likely already-compressed media or incompressible entropy; keep it literal.
// Require a bounded, structurally verified central directory, not an extension.
inline bool useful_member(const Span& s){return s.raw>=s.n+s.n/3;}
struct Evidence { size_t packed=0,raw=0,count=0; bool validated=false; };
inline Evidence zip_evidence(ByteView x,bool extended=false){
 Evidence e;
 if(frame_applicability(x,true,extended)!=Applicability::Applicable||!sig(x,0,"PK\003\004"))return e;
 for(auto s:zipranges(x,extended)){
  if(e.count>=max_members)break;
  if(!useful_member(s)||s.raw>total_raw_cap-e.raw)continue;
  e.packed+=s.n;e.raw+=s.raw;++e.count;
 }
 e.validated=true;return e;
}
inline Bytes envelope(ByteView x,const std::vector<Entry>& entries,bool extended=false){
 check(!entries.empty()&&entries.size()<=max_members,"no eligible stream");Bytes out={'D','T','N','1'};put_varint(out,x.size());put_u32(out,crc(x));put_varint(out,entries.size());size_t prev=0;
 const auto cap=extended?norm_cap_v2:norm_cap;
 for(const auto& e:entries){check(prev<=e.pos,"overlap");blob(out,sub(x,prev,e.pos-prev),cap);blob(out,e.norm,cap);prev=e.pos+e.consumed;}
 blob(out,x.subspan(prev),cap);check(out.size()<=cap,"norm cap");return out;
}
inline Bytes zlibnorm(ByteView x,size_t& allraw){
 check(x.size()>=8&&(x[0]&15)==8&&(x[0]>>4)<=7&&((unsigned(x[0])*256+x[1])%31)==0&&!(x[1]&32),"zlib header");
 auto n=x.size()-6;auto o=normalize(sub(x,2,n),total_raw_cap-allraw,true);allraw+=o.raw_length;
 check(o.consumed==n&&o.adler==be(x,x.size()-4,4),"zlib checksum/size");
 std::vector<Entry> v;v.push_back({2,n,std::move(o.representation)});return envelope(x,v);
}
inline Bytes encode(ByteView x,bool extended=false){
 check(frame_applicability(x,true,extended)==Applicability::Applicable,"complete supported container required");std::vector<Entry> entries;size_t allraw=0,normsize=0;
 auto entry=[&](size_t p,size_t n,Norm&& o){check(o.representation.size()<=(extended?norm_cap_v2:norm_cap)-normsize,"aggregate size");normsize+=o.representation.size();entries.push_back({p,n,std::move(o.representation)});};
 if(sig(x,0,"PK\003\004")){
  for(auto s:zipranges(x,extended)){
   if(entries.size()>=max_members)break;
   if(extended&&!useful_member(s))continue;
   if(s.raw>total_raw_cap-allraw||s.raw>192*s.n+65536)continue;
   // Charge the advertised inflated size even if a member fails to provide a valid checksum.
   auto allowance=s.raw;allraw+=allowance;
   try{auto o=normalize(sub(x,s.pos,s.n),allowance);check(o.consumed==s.n&&o.raw_length==s.raw&&o.crc==s.checksum,"ZIP stream validity");entry(s.pos,s.n,std::move(o));}
   catch(const Error&){/* store unsupported member bytes literally */ }
  }
 }else if(sig(x,0,"\037\213\010")){
  size_t at=0;
  while(sig(x,at,"\037\213\010")){
   check(entries.size()<max_members&&x.size()-at>=18,"gzip members");auto f=x[at+3];check(!(f&224),"gzip flags");size_t p=at+10;
   if(f&4)p+=2+le(x,p,2);
   for(unsigned m:{8u,16u})if(f&m){check(p<x.size(),"gzip field");auto d=x.subspan(p,std::min<size_t>(65536,x.size()-p));auto it=std::find(d.begin(),d.end(),0);check(it!=d.end(),"gzip field");p+=size_t(it-d.begin())+1;}
   if(f&2){check((crc(sub(x,at,p-at))&65535)==le(x,p,2),"gzip hcrc");p+=2;}
   check(p<x.size(),"gzip header");auto data=x.subspan(p,std::min(stream_cap,x.size()-p));auto o=normalize(data,total_raw_cap-allraw);
   auto n=o.consumed;check(o.raw_length<=192*n+65536&&o.crc==le(x,p+n,4)&&o.raw_length==le(x,p+n+4,4),"gzip checksum/size");
   allraw+=o.raw_length;entry(p,n,std::move(o));at=p+n+8;
  }
 }else if(sig(x,0,"\211PNG\r\n\032\n")){
  size_t p=8,chunk_count=0,total=0;bool seen_end=false,ended_idat=false;std::vector<std::pair<size_t,size_t>> ranges;Bytes joined;
  while(p<=x.size()&&x.size()-p>=12){
   check(++chunk_count<=16384,"PNG chunks");auto n=be(x,p,4);check(n<=x.size()-p-12,"PNG chunk bounds");auto q=p+8;
   check(crc(sub(x,p+4,n+4))==be(x,q+n,4),"PNG checksum");if(sig(x,p+4,"IHDR"))check(p==8&&n==13,"PNG header");
   if(sig(x,p+4,"IDAT")){check(!ended_idat&&ranges.size()<max_members&&n<=stream_cap+6-total,"PNG IDAT cap");total+=n;ranges.emplace_back(q,n);}
   else if(!ranges.empty())ended_idat=true;
   bool end=sig(x,p+4,"IEND");p+=n+12;if(end){check(n==0,"PNG IEND");seen_end=true;break;}
  }
  check(seen_end&&!ranges.empty(),"complete PNG required");
  if(ranges.size()==1){auto [q,n]=ranges[0];auto z=sub(x,q,n);check(z.size()>=8&&(z[0]&15)==8&&(z[0]>>4)<=7&&((unsigned(z[0])*256+z[1])%31)==0&&!(z[1]&32),"IDAT header");
   auto o=normalize(z.subspan(2,n-6),total_raw_cap,true);check(o.consumed==n-6&&o.adler==be(z,n-4,4),"IDAT checksum");entry(q+2,n-6,std::move(o));}
  else{
   joined.reserve(total);for(auto [q,n]:ranges)app(joined,sub(x,q,n));auto inner=zlibnorm(joined,allraw);
   Bytes b={'D','T','N','P'};put_varint(b,x.size());put_u32(b,crc(x));put_varint(b,ranges.size());size_t prev=0;
   for(auto [q,n]:ranges){blob(b,sub(x,prev,q-prev));put_varint(b,n);prev=q+n;}
   blob(b,x.subspan(prev));blob(b,inner);return b;
  }
 }else return zlibnorm(x,allraw);
 return envelope(x,entries,extended);
}
inline Bytes restore(ByteView y,unsigned depth,size_t& allraw,bool extended=false){
 check(y.size()<=(extended?norm_cap_v2:norm_cap)&&depth<=1,"norm size/depth");bool png=sig(y,0,"DTNP");check((png&&!extended)||sig(y,0,"DTN1"),"norm magic");Reader r(y);r.skip(4);auto n=num(r,extended?input_cap_v2:input_cap);auto sum=r.u32();auto count=num(r,max_members);check(count>0,"empty members");Bytes out;out.reserve(n);
 if(png){
  check(!depth&&count>=2,"PNG nesting");std::vector<std::pair<ByteView,size_t>> parts;size_t total=0,sizes=0;
  for(size_t i=0;i<count;++i){auto gap=blob(r,n);auto len=num(r,stream_cap+6-total);total+=len;check(gap.size()+len<=n-sizes,"PNG sizes");sizes+=gap.size()+len;parts.emplace_back(gap,len);}
  auto tail=blob(r,n-sizes);check(tail.size()==n-sizes,"PNG total");auto inside=blob(r);r.expect_end();auto z=restore(inside,depth+1,allraw);check(z.size()==total,"PNG data size");size_t at=0;
  for(auto& [gap,len]:parts){app(out,gap,n);app(out,sub(z,at,len),n);at+=len;}app(out,tail,n);
 }else{
  for(size_t i=0;i<count;++i){app(out,blob(r,n-out.size()),n);auto x=denormalize(blob(r),allraw);app(out,x,n);}
  app(out,blob(r,n-out.size()),n);r.expect_end();
 }
 check(out.size()==n&&crc(out)==sum,"inverse crc/length");return out;
}
inline Bytes decode(ByteView x,bool extended=false){size_t allraw=0;return restore(x,0,allraw,extended);}
class Codec final:public ICodec {
 bool extended_;
public:
 explicit Codec(bool extended=false):extended_(extended){}
 CodecDescriptor describe()const override{CodecDescriptor d;d.id=extended_?"deflatetokens.v2":"deflatetokens.v1";d.name="Bit-exact DEFLATE tokens";d.kind=CodecKind::Transform;d.version=extended_?2:1;d.invertible=true;d.description=extended_?"ZIP member-selective bounded frame (32 MiB; reader needs v2).":"Normalized DEFLATE tokens (legacy bounds).";return d;}
 EncodeResult encode(ByteView input,const CodecParams&)override{return {tokenflate::encode(input,extended_),{}};}
 DecodeResult decode(ByteView input,ByteView meta,const CodecParams&)override{check(meta.empty(),"unexpected metadata");return {tokenflate::decode(input,extended_)};}
};
} // namespace ac::tokenflate

