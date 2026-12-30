// Optional research codec: link THIS translation unit into a separate CLI.
// Not in production CMake or default candidate discovery. Does not add an ACP
// format opcode: htmlinline.v1 is an ordinary registered reversible chain node.
#include "ac/registry.hpp"
#include "../../src/codecs/html_lex_ports.hpp"
#include <array>
#include <algorithm>
#include <map>
namespace ac::htmlinline {
constexpr size_t cap=2u<<20, event_cap=65536, defs_cap=65536;
using Holes=std::array<std::pair<size_t,size_t>,64>;
inline bool whitespace(uint8_t c){return htmlview::ws(c)||c==11;}
inline std::string_view sv(ByteView b){return {reinterpret_cast<const char*>(b.data()),b.size()};}
template<class F>void visit(ByteView r,F cb){
    size_t i=0,events=0;std::string_view raw;
    while(i<r.size()){
        if(!raw.empty()){size_t n=raw.size(),j=i;
            for(;j<r.size();++j)if(r.size()-j>=n+3&&r[j]=='<'&&r[j+1]=='/'&&htmlview::eq(r.subspan(j+2,n),raw)
                &&(whitespace(r[j+n+2])||r[j+n+2]=='/'||r[j+n+2]=='>'))break;
            raw={};i=j;if(i==r.size())break;}
        if(r[i++]!='<')continue;const size_t a=i-1;
        if(r.size()-a>=4&&r[a+1]=='!'&&r[a+2]=='-'&&r[a+3]=='-'){
            size_t j=a+4;while(r.size()-j>=3&&!(r[j]=='-'&&r[j+1]=='-'&&r[j+2]=='>'))++j;
            i=r.size()-j>=3?j+3:r.size();continue;}
        size_t j=i;bool close=j<r.size()&&r[j]=='/';if(close)++j;if(j==r.size()||!htmlview::alpha(r[j]))continue;
        const size_t ns=j;while(j<r.size()&&(htmlview::name(r[j])||r[j]=='.'))++j;auto n=r.subspan(ns,j-ns);
        size_t end=j;uint8_t q=0;
        while(end<r.size()){auto c=r[end];if(q){if(c==q)q=0;}else if(c==34||c==39)q=c;else if(c=='<'||c=='>')break;++end;}
        if(end==r.size()||r[end]!='>'||end-a>=65536){i=end+(end<r.size()&&r[end]=='>');continue;}
        ++end;Holes holes{};size_t h=0;
        while(j+1<end&&h<holes.size()){
            if(r[j++]!='=')continue;while(j+1<end&&whitespace(r[j]))++j;
            const uint8_t v=r[j];size_t b=j;
            if(v==34||v==39){b=++j;while(j+1<end&&r[j]!=v)++j;holes[h++]={b,j};++j;}
            else {while(j+1<end&&!whitespace(r[j]))++j;if(j>b)holes[h++]={b,j};}
        }
        if(++events>event_cap)fail("htmlinline: tag cap");cb(a,end,holes,h,n,close);
        if(!close&&r[end-2]!='/'){if(htmlview::eq(n,"script"))raw="script";else if(htmlview::eq(n,"style"))raw="style";}i=end;
    }
}
template<class F>void pieces(size_t a,size_t b,const Holes& h,size_t n,F cb){
    for(size_t k=0;k<n;++k){cb(a,h[k].first);a=h[k].second;}cb(a,b);
}
class Codec final:public ICodec {
public: CodecDescriptor describe()const override{
    CodecDescriptor d;d.id="htmlinline.v1";d.name="Experimental inline HTML lexical short codes";d.kind=CodecKind::Transform;d.version=1;return d;
}
EncodeResult encode(ByteView in,const CodecParams& params) override{
    if(!params.key().empty()||in.empty()||in.size()>cap)fail("htmlinline: parameters/extent");
    std::array<bool,256> used{};for(auto c:in)used[c]=true;Bytes free;
    for(unsigned c=128;c<256;++c)if(!used[c])free.push_back(uint8_t(c));if(free.empty())fail("htmlinline: no spare codes");
    std::map<std::string_view,uint32_t> counts;size_t nt=0,nh=0;
    auto count=[&](size_t a,size_t b){if(b-a<3||b-a>255)return;auto key=sv(in.subspan(a,b-a));++counts[key];if(counts.size()>defs_cap)fail("htmlinline: vocabulary cap");};
    visit(in,[&](size_t a,size_t b,const Holes& h,size_t k,ByteView tag,bool close){
        ++nt;if(!close&&(htmlview::eq(tag,"html")||htmlview::eq(tag,"p")||htmlview::eq(tag,"a")||htmlview::eq(tag,"body")||htmlview::eq(tag,"div")||htmlview::eq(tag,"span")))++nh;
        count(a,b);if(k)pieces(a,b,h,k,count);
    });
    if(nt<8||!nh)fail("htmlinline: insufficient markup");
    std::vector<std::pair<int64_t,std::string_view>> ranked;
    for(auto [k,f]:counts){int64_t z=int64_t(f)*int64_t(k.size()-1)-int64_t(k.size()+3);if(z>0)ranked.emplace_back(-z,k);}
    if(ranked.empty())fail("htmlinline: no repeated tags or syntax");
    std::sort(ranked.begin(),ranked.end());ranked.resize(std::min({ranked.size(),free.size(),size_t(64)}));
    std::map<std::string_view,uint8_t> codes;EncodeResult result;auto& data=result.data;
    put_varint(data,in.size());put_u32(data,crc32c(in));data.push_back(uint8_t(ranked.size()));
    for(size_t j=0;j<ranked.size();++j){auto k=ranked[j].second;codes.emplace(k,free[j]);data.push_back(free[j]);put_varint(data,k.size());data.insert(data.end(),k.begin(),k.end());}
    size_t prev=0;auto literal=[&](size_t a,size_t b){data.insert(data.end(),in.begin()+a,in.begin()+b);};
    visit(in,[&](size_t a,size_t b,const Holes& h,size_t k,ByteView,bool){
        literal(prev,a);auto it=codes.find(sv(in.subspan(a,b-a)));
        if(it!=codes.end())data.push_back(it->second);
        else{size_t p=a;pieces(a,b,h,k,[&](size_t x,size_t y){literal(p,x);
            auto f=codes.find(sv(in.subspan(x,y-x)));if(f!=codes.end())data.push_back(f->second);else literal(x,y);p=y;});}
        prev=b;
    });literal(prev,in.size());return result;
}
DecodeResult decode(ByteView input,ByteView meta,const CodecParams& params) override{
    if(!params.key().empty()||!meta.empty()||input.size()>cap+32768)fail("htmlinline: invalid extent/metadata");
    Reader r(input);auto n=r.varint();if(!n||n>cap)fail("htmlinline: raw limit");
    auto crc=r.u32();size_t count=r.u8();if(!count||count>64)fail("htmlinline: dict count");
    std::array<ByteView,256> dict{};
    for(size_t j=0;j<count;++j){auto c=r.u8();auto len=r.varint();if(c<128||len<3||len>255||!dict[c].empty())fail("htmlinline: invalid entry");dict[c]=r.bytes(size_t(len));}
    DecodeResult d;auto& out=d.data;out.reserve(size_t(n));for(auto c:r.bytes(r.remaining())){
        auto s=dict[c];if((s.empty()?1:s.size())>n-out.size())fail("htmlinline: expanded size");
        if(s.empty())out.push_back(c);else out.insert(out.end(),s.begin(),s.end());}
    if(out.size()!=n||crc32c(out)!=crc)fail("htmlinline: restored length/CRC");return d;
}
};
#ifndef AC_INLINE_UNIT
static const bool registered=[](){CodecRegistry::instance().add(std::make_unique<Codec>());return true;}();
#endif
} // namespace ac::htmlinline

