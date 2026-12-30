#include "ac/registry.hpp"
#include "ac/pipeline.hpp"
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <new>
#include <string_view>
using namespace ac;

namespace {
bool forbid_large = false;
size_t largest_request = 0;
// Instrument allocation requests (not just committed pages/RSS). A corrupt
// small frame must fail with ac::Error without requesting a large allocation.
void* monitored_alloc(size_t n) {
    if (forbid_large) {
        largest_request=std::max(largest_request,n);
        if(n>(1u<<20))throw std::bad_alloc();
    }
    if (auto* p=std::malloc(n?n:1)) return p;
    throw std::bad_alloc();
}
}
void* operator new(size_t n){return monitored_alloc(n);}
void* operator new[](size_t n){return monitored_alloc(n);}
void operator delete(void* p) noexcept{std::free(p);}
void operator delete[](void* p) noexcept{std::free(p);}
void operator delete(void* p,size_t) noexcept{std::free(p);}
void operator delete[](void* p,size_t) noexcept{std::free(p);}

static Bytes frame(uint32_t n,std::initializer_list<uint8_t> packets){
    Bytes out;put_u32(out,n);out.insert(out.end(),packets);return out;
}
int main(int argc,char** argv){
    register_builtin_codecs();
    auto& rle=CodecRegistry::instance().require("rle.v1");
    unsigned pos=0,neg=0;
    auto expect=[&](const Bytes& raw,const Bytes& expected=Bytes{}){
        auto enc=rle.encode(raw,{});
        if(!enc.metadata.empty()||(!expected.empty()&&enc.data!=expected)||
           rle.decode(enc.data,enc.metadata,{}).data!=raw)fail("RLE positive roundtrip/wire mismatch");
        ++pos;
    };
    auto legacy=[&](Bytes encoded,Bytes raw){
        if(rle.decode(encoded,{},{}).data!=raw)fail("RLE legacy control changed");
        ++pos;
    };
    auto reject=[&](Bytes encoded,Bytes metadata=Bytes{}){
        bool error=false;forbid_large=true;
        try{(void)rle.decode(encoded,metadata,{});}
        catch(const Error&){error=true;}
        catch(...){forbid_large=false;throw;}
        forbid_large=false;
        if(!error)fail("RLE malformed frame accepted");
        ++neg;
    };
    expect({},frame(0,{}));
    expect({42},frame(1,{0,42}));
    expect({42,42},frame(2,{1,42,42}));
    expect({42,42,42},frame(3,{254,42}));
    for(unsigned n:{4u,127u,128u,129u,130u,131u,255u,256u,257u,4096u}){
        expect(Bytes(n,42));
        Bytes literal(n);for(size_t i=0;i<n;++i)literal[i]=uint8_t(i);
        expect(literal);
        Bytes mixed=literal;mixed.insert(mixed.end(),n,55);
        mixed.insert(mixed.end(),literal.begin(),literal.end());expect(mixed);
    }
    legacy(frame(129,{128,7}),Bytes(129,7));
    legacy(frame(2,{255,7}),Bytes(2,7));
    auto all=frame(128,{127});for(unsigned i=0;i<128;++i)all.push_back(uint8_t(i));
    Bytes literal(128);for(size_t i=0;i<literal.size();++i)literal[i]=uint8_t(i);
    legacy(all,literal);
    reject({});reject({1,0,0});
    reject(frame(0,{0,42}));reject(frame(1,{255,42}));
    reject(frame(1,{0}));reject(frame(128,{127,1,2,3}));
    reject(frame(129,{128}));reject(frame(129,{255,7}));
    reject(frame(1,{0,42,0,17}));reject(frame(0,{128,7}));
    reject(frame(1,{0,42}),{0});
    reject(frame(0xffffffffu,{}));reject(frame(0xffffffffu,{128,0}));
    reject(frame((256u<<20)+1,{128,0}));
    // A declaration within the supported cap is not yet trusted either.
    reject(frame(256u<<20,{}));reject(frame(256u<<20,{128,0}));
    reject(frame(128u<<20,{127,1,2,3}));
    auto trailer=frame(2,{1,1,2,0});reject(trailer);
    for(auto terminal:{"cm.v1","zstd.v1(level=19)","lzma2.xz.v1(level=6,extreme=0)"}){
        const auto chain=parse_chain(std::string("rle.v1->")+terminal);
        // The test also works in no-Zstd / no-LZMA builds.
        if(!CodecRegistry::instance().find(chain.back().codec))continue;
        Bytes raw(20000);for(size_t i=0;i<raw.size();++i)raw[i]=uint8_t((i/16)%53);
        validate_chain(chain);auto y=encode_chain(chain,raw);
        if(decode_chain(chain,y.data,y.node_metadata)!=raw)fail("RLE composed graph failed");
        ++pos;
    }
    if(argc==2&&std::string_view(argv[1])=="--stage-limit"){
        // Optional explicit 256 MiB valid boundary; tests tiny malformed
        // frames above without allocating even 1 MiB in the regular CTest.
        constexpr uint32_t cap=256u<<20;
        {
            Bytes encoded;put_u32(encoded,cap);
            uint32_t left=cap;
            while(left>=129){encoded.push_back(128);encoded.push_back(19);left-=129;}
            if(left>=2){encoded.push_back(uint8_t(257-left));encoded.push_back(19);}
            else if(left==1){encoded.push_back(0);encoded.push_back(19);}
            auto y=rle.decode(encoded,{},{}).data;
            if(y.size()!=cap||!std::all_of(y.begin(),y.end(),[](auto c){return c==19;}))fail("RLE cap boundary");
            ++pos;
        }
        {
            Bytes raw(size_t(cap)+1,17);
            bool error=false;forbid_large=true;
            try{(void)rle.encode(raw,{});}catch(const Error&){error=true;}
            catch(...){forbid_large=false;throw;}
            forbid_large=false;
            if(!error)fail("RLE encode accepted over cap");++neg;
        }
    }
    std::cout<<"RLE exact positives="<<pos<<" rejected="<<neg
             <<" largest allocation request during malicious frame handling="<<largest_request<<" bytes\n";
}
