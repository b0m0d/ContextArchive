#pragma once
#include "ac/registry.hpp"
#include <algorithm>
#include <array>
#include <numeric>
namespace ac::lexports {
constexpr size_t cap=16u<<20,cells=1u<<20;
inline bool node(std::string_view s){return s=="wordlex1"||s=="jsoncolports1"||s=="pageports1";}
inline void add(Bytes& out,ByteView b){out.insert(out.end(),b.begin(),b.end());}
inline uint8_t type(ByteView b){if(b.empty())fail("lexports: empty scalar");return b[0]=='"'?2:(b[0]=='n'||b[0]=='t'||b[0]=='f')?1:0;}
inline std::vector<Bytes> split(std::string_view op,ByteView raw,size_t w){
    if(w!=5||raw.empty()||raw.size()>cap)fail("lexports: input extent");
    std::vector<Bytes> v(5);auto& schema=v[0];put_varint(schema,raw.size());
    if(op=="wordlex1"){
        auto enc=CodecRegistry::instance().require("wrt.v1").encode(raw,{});
        Reader m(enc.metadata);unsigned words=m.u32();if(!words||words>65536)fail("wordlex1: no dictionary");
        put_varint(schema,words);size_t k=0;
        for(unsigned i=0;i<words;++i){auto n=m.varint();if(!n||n>64)fail("wordlex1: invalid word");
            put_varint(schema,n);for(auto c:m.bytes(n)){bool upper=c>='A'&&c<='Z';v[1].push_back(upper?c+32:c);
                if(!(k&7))v[4].push_back(0);if(upper)v[4].back()|=uint8_t(1u<<(k&7));++k;}}
        m.expect_end();Reader e(enc.data);size_t lit=0;
        while(e.remaining()){auto c=e.u8();if(c){v[3].push_back(c);++lit;continue;}
            auto id=e.varint();if(id){if(id>words)fail("wordlex1: bad ID");put_varint(schema,lit);put_varint(v[2],id-1);lit=0;}
            else {v[3].push_back(0);++lit;}}
    }else if(op=="jsoncolports1"){
        if(std::count(raw.begin(),raw.end(),uint8_t(58))>int(cells))fail("jsoncolports1: preflight cell cap");
        auto enc=CodecRegistry::instance().require("jsoncols.v1").encode(raw,{});Reader m(enc.metadata),payload(enc.data);
        unsigned f=m.u32(),rows=m.u32(),nl=m.u8();if(!f||f>256||!rows||rows>cells/f)fail("jsoncolports1: cell cap");
        put_varint(schema,f);put_varint(schema,rows);schema.push_back(uint8_t(nl));
        for(unsigned c=0;c<=f;++c){auto n=m.varint();put_varint(schema,n);add(v[1],m.bytes(n));}
        for(unsigned c=0;c<f;++c){auto col=payload.bytes(m.varint());size_t pos=0;
            for(unsigned r=0;r<rows;++r){auto start=pos;while(pos<col.size()&&col[pos]!='\n')++pos;auto b=col.subspan(start,pos-start);
                const auto t=type(b);put_varint(v[2],(b.size()<<2)|t);add(v[t==2?4:3],b);
                if(r+1<rows){if(pos>=col.size())fail("jsoncolports1: missing scalar");++pos;}
            }if(pos!=col.size())fail("jsoncolports1: extra scalar");
        }m.expect_end();payload.expect_end();
    }else if(op=="pageports1"){
        auto enc=CodecRegistry::instance().require("pagereorder.v1").encode(raw,{});Reader e(enc.data);
        auto a=e.varint();put_varint(schema,a);add(v[1],e.bytes(a));auto b=e.varint();put_varint(schema,b);add(v[1],e.bytes(b));
        auto n=e.varint();if(n<2||n>200000)fail("pageports1: page cap");put_varint(schema,n);
        for(size_t j=0;j<n;++j)put_varint(v[2],e.varint());
        for(size_t j=0;j<n;++j)put_varint(v[3],e.varint());add(v[4],e.bytes(e.remaining()));
    }else fail("lexports: op");return v;
}
inline Bytes restore(std::string_view op,const std::vector<Bytes>& v){
    if(v.size()!=5)fail("lexports: arity");Reader m(v[0]);auto n=m.varint();if(!n||n>cap)fail("lexports: size");
    for(const auto& b:v)if(b.size()>2*cap)fail("lexports: lane cap");
    if(op=="wordlex1"){
        auto words=m.varint();if(!words||words>65536||words>m.remaining())fail("wordlex1: dictionary cap");
        Reader data(v[1]),id(v[2]),lit(v[3]);std::vector<size_t> starts{0};
        for(size_t j=0;j<words;++j){auto len=m.varint();if(!len||len>64||len>data.remaining())fail("wordlex1: word size");data.skip(len);starts.push_back(data.pos());}
        data.expect_end();if(v[4].size()!=(v[1].size()+7)/8)fail("wordlex1: case map size");
        Bytes dictionary=v[1];for(size_t i=0;i<dictionary.size();++i){
            auto& c=dictionary[i];if(!((c>='a'&&c<='z')||c==39))fail("wordlex1: dict char");
            if(v[4][i>>3]&(1u<<(i&7))){if(c==39)fail("wordlex1: case");c-=32;}}
        Bytes out;out.reserve(n);while(id.remaining()){
            auto j=id.varint(),gap=m.varint();if(j>=words||gap>n-out.size())fail("wordlex1: token span");
            add(out,lit.bytes(gap));auto word=ByteView(dictionary).subspan(starts[j],starts[j+1]-starts[j]);
            if(word.size()>n-out.size())fail("wordlex1: expansion");add(out,word);}
        if(lit.remaining()!=n-out.size())fail("wordlex1: suffix size");add(out,lit.bytes(lit.remaining()));m.expect_end();return out;
    }
    if(op=="jsoncolports1"){
        auto f=m.varint(),rows=m.varint();auto nl=m.u8();if(!f||f>256||!rows||rows>cells/f||nl>1)fail("jsoncolports1: dimensions");
        Reader keys(v[1]),codes(v[2]),nv(v[3]),sv(v[4]);std::vector<ByteView> seg(f+1);
        for(auto& s:seg)s=keys.bytes(m.varint());keys.expect_end();m.expect_end();
        const size_t count=f*rows;
        if(count>v[2].size()||v[1].size()>n/rows)fail("jsoncolports1: value count");
        const uint64_t need=v[1].size()*rows+(rows-1+nl)+v[3].size()+v[4].size();
        if(need!=n)fail("jsoncolports1: expansion");
        std::vector<ByteView> values;values.reserve(count);
        for(size_t k=0;k<count;++k){auto x=codes.varint();auto t=x&3;auto v0=(t==2?sv:nv).bytes(x>>2);
            if(type(v0)!=t)fail("jsoncolports1: scalar class");values.push_back(v0);}
        codes.expect_end();nv.expect_end();sv.expect_end();
        Bytes out;out.reserve(n);for(size_t r=0;r<rows;++r){for(size_t c=0;c<f;++c){add(out,seg[c]);add(out,values[c*rows+r]);}add(out,seg[f]);if(r+1<rows||nl)out.push_back('\n');}
        return out;
    }
    if(op=="pageports1"){
        auto a=m.varint(),b=m.varint(),pages=m.varint();m.expect_end();
        if(a>n||b>n-a||v[1].size()!=a+b||v[4].size()!=n-a-b||pages<2||pages>200000||pages>v[2].size()||pages>v[3].size())fail("pageports1: header");
        Reader lens(v[2]),perm(v[3]),payload(v[4]);std::vector<size_t> start(pages+1);
        for(size_t i=0;i<pages;++i){auto len=lens.varint();if(!len||len>v[4].size()-start[i])fail("pageports1: len");start[i+1]=start[i]+len;}lens.expect_end();
        if(start[pages]!=v[4].size())fail("pageports1: total");Bytes out(n);std::copy_n(v[1].begin(),a,out.begin());std::copy_n(v[1].begin()+a,b,out.end()-b);
        std::vector<uint8_t> seen(pages);for(size_t i=0;i<pages;++i){auto j=perm.varint();if(j>=pages||seen[j]++)fail("pageports1: permutation");
            auto s=payload.bytes(start[j+1]-start[j]);std::copy(s.begin(),s.end(),out.begin()+a+start[j]);}
        perm.expect_end();payload.expect_end();return out;
    }fail("lexports: op");
}
}
