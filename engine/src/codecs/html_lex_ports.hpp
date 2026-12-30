#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <map>

// Experimental, versioned byte representation, not a DOM parser. No HTML is
// executed or normalized. Unrecognized syntax stays literal.
namespace ac::htmlview {
constexpr size_t cap=16u<<20, max_dict=16384, max_holes=64, max_events=1u<<20;
inline bool alpha(uint8_t c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z');}
inline bool ws(uint8_t c){return c==32||c==9||c==10||c==12||c==13;}
inline bool name(uint8_t c){return alpha(c)||(c>='0'&&c<='9')||c=='-'||c==':'||c=='_';}
inline bool eq(ByteView b,std::string_view s){
    if(b.size()!=s.size())return false;
    for(size_t i=0;i<b.size();++i){auto c=b[i];if(c>='A'&&c<='Z')c+=32;if(c!=uint8_t(s[i]))return false;}return true;
}
inline void add(Bytes& d,ByteView s){d.insert(d.end(),s.begin(),s.end());}
inline std::vector<Bytes> split(ByteView r,size_t width){
    if(width!=5||r.empty()||r.size()>cap)fail("htmllex1: extent");
    std::vector<Bytes> p(5),dict;std::map<Bytes,unsigned> ids;
    auto lit=[&](ByteView s){for(auto c:s){p[1].push_back(c);if(!c)p[1].push_back(0);}};
    size_t tags=0,closed=0,known=0,i=0;std::string_view raw_mode;
    while(i<r.size()){
        if(!raw_mode.empty()){
            size_t j=i;for(;j<r.size();++j){size_t n=raw_mode.size();
                if(r.size()-j>=n+3&&r[j]=='<'&&r[j+1]=='/'&&eq(r.subspan(j+2,n),raw_mode)
                    &&(ws(r[j+2+n])||r[j+2+n]=='>'||r[j+2+n]=='/'))break;}
            if(j>i){p[1].push_back(0);put_varint(p[1],1);put_varint(p[1],j-i);add(p[4],r.subspan(i,j-i));}
            raw_mode={};i=j;if(i==r.size())break;
        }
        if(r[i]!='<'){size_t j=i+1;while(j<r.size()&&r[j]!='<')++j;lit(r.subspan(i,j-i));i=j;continue;}
        if(r.size()-i>=4&&r[i+1]=='!'&&r[i+2]=='-'&&r[i+3]=='-'){
            size_t j=i+4;while(r.size()-j>=3&&!(r[j]=='-'&&r[j+1]=='-'&&r[j+2]=='>'))++j;
            j=r.size()-j>=3?j+3:r.size();lit(r.subspan(i,j-i));i=j;continue;
        }
        size_t j=i+1;bool close=j<r.size()&&r[j]=='/';if(close)++j;
        if(j==r.size()||!alpha(r[j])){lit(r.subspan(i++,1));continue;}
        const size_t a=j;while(j<r.size()&&name(r[j]))++j;const auto tag=r.subspan(a,j-a);
        size_t end=j;uint8_t q=0;
        while(end<r.size()){auto c=r[end];if(q){if(q==c)q=0;}else if(c==34||c==39)q=c;else if(c=='<'||c=='>')break;++end;}
        if(end==r.size()||r[end]=='<'||end-i>65535){auto k=end+(end<r.size()&&r[end]=='>');lit(r.subspan(i,k-i));i=k;continue;}
        ++end;
        std::array<std::pair<size_t,size_t>,max_holes> holes{};size_t h=0;
        while(!close&&j+1<end&&h<max_holes){
            if(r[j++]!='=')continue;
            while(j+1<end&&ws(r[j]))++j;
            const uint8_t v=r[j];size_t start=j;
            if(v==34||v==39){start=++j;while(j+1<end&&r[j]!=v)++j;holes[h++]={start,j};++j;}
            else{while(j+1<end&&!ws(r[j]))++j;holes[h++]={start,j};}
        }
        Bytes def;put_varint(def,h);size_t prev=i;
        for(size_t t=0;t<=h;++t){size_t stop=t<h?holes[t].first:end;put_varint(def,stop-prev);add(def,r.subspan(prev,stop-prev));
            if(t<h){auto [x,y]=holes[t];put_varint(p[2],y-x);add(p[3],r.subspan(x,y-x));prev=y;}}
        auto [it,inserted]=ids.emplace(def,unsigned(dict.size()));if(inserted){if(dict.size()>=max_dict)fail("htmllex1: dictionary cap");dict.push_back(std::move(def));}
        p[1].push_back(0);put_varint(p[1],it->second+2);
        if(++tags>max_events)fail("htmllex1: event cap");closed+=close;
        if(eq(tag,"html")||eq(tag,"div")||eq(tag,"p")||eq(tag,"body")||eq(tag,"a")||eq(tag,"span"))++known;
        if(!close&&r[end-2]!='/'){if(eq(tag,"script"))raw_mode="script";else if(eq(tag,"style"))raw_mode="style";}
        i=end;
    }
    if(tags<8||closed<2||!known||dict.size()==tags)fail("htmllex1: insufficient repeated HTML");
    put_varint(p[0],r.size());put_varint(p[0],dict.size());for(auto& d:dict)add(p[0],d);
    return p;
}
inline Bytes restore(const std::vector<Bytes>& p){
    if(p.size()!=5)fail("htmllex1: width");
    for(auto& lane:p)if(lane.size()>3*cap)fail("htmllex1: lane cap");
    Reader d(p[0]),t(p[1]),lens(p[2]),attrs(p[3]),code(p[4]);
    auto n=d.varint(),nd=d.varint();if(!n||n>cap||!nd||nd>max_dict||nd>d.remaining()/2)fail("htmllex1: schema");
    std::vector<std::vector<ByteView>> defs;defs.reserve(size_t(nd));size_t fragments=0;
    for(size_t i=0;i<nd;++i){
        auto h=d.varint();if(h>max_holes||h+1>d.remaining()||h+1>max_events-fragments)fail("htmllex1: hole count");
        fragments+=size_t(h+1);auto& f=defs.emplace_back();for(size_t k=0;k<=h;++k){
            auto z=d.varint();if(z>n||z>d.remaining())fail("htmllex1: bad fragment");f.push_back(d.bytes(size_t(z)));}
        if(f.front().empty()||f.front()[0]!='<'||f.back().empty()||f.back().back()!='>')fail("htmllex1: invalid tag schema");
    }
    d.expect_end();Bytes out;out.reserve(size_t(n));size_t events=0;
    auto append=[&](ByteView s){if(s.size()>n-out.size())fail("htmllex1: output overflow");add(out,s);};
    while(t.remaining()){
        uint8_t c=t.u8();if(c){append(ByteView(&c,1));continue;}auto id=t.varint();
        if(!id){append(ByteView(&c,1));continue;}
        if(id==1){auto z=t.varint();if(!z||z>code.remaining())fail("htmllex1: raw body");append(code.bytes(size_t(z)));continue;}
        if(id-2>=defs.size()||++events>max_events)fail("htmllex1: invalid tag id");auto& f=defs[size_t(id-2)];
        append(f[0]);for(size_t k=1;k<f.size();++k){auto z=lens.varint();if(z>attrs.remaining())fail("htmllex1: attribute extent");append(attrs.bytes(size_t(z)));append(f[k]);}
    }
    if(out.size()!=n)fail("htmllex1: size mismatch");lens.expect_end();attrs.expect_end();code.expect_end();return out;
}
} // namespace ac::htmlview
