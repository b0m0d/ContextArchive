#include "../../src/codecs/adaptive_numeric_planes.hpp"
#include <iostream>
#include <random>
using namespace ac;
static void req(bool p){if(!p)throw std::runtime_error("numeric planes regression");}
int main(){try{
    std::mt19937 g(12345);numplanes::Codec codec;
    for(unsigned n:{0u,1u,7u,17u,1023u,65581u,262213u}){
        Bytes b(n),a(n),z(n);for(auto& v:b)v=uint8_t(g());
        for(unsigned c=0;c<32;++c)if(numplanes::valid(c)&&(c>>3)<=n){
            numplanes::rearrange(b,a,c,false);numplanes::rearrange(a,z,c,true);req(z==b);}
        auto e=codec.encode(b,{});req(codec.decode(e.data,e.metadata,{}).data==b);
        bool caught=false;auto bad=e.metadata;bad.push_back(0);try{codec.decode(e.data,bad,{});}catch(const ac::Error&){caught=true;}req(caught);
        if(n>=65581)req(numplanes::discover(b)==0);
    }
    for(unsigned m=4;m<=6;++m){
        unsigned w=numplanes::width(m),M=numplanes::mant(m),msk=w==4?0xffffffffu:0xffffu;
        Bytes b;for(unsigned i=0;i<32000;++i){
            uint32_t z=(g()&((1u<<M)-1))|((g()&1u)<<(8*w-1))|(((3u+(g()%3))<<M)&msk);
            if(i<7)z=std::array<uint32_t,7>{0u,1u,0x80000000u,0x7fc12345u,0x7fa23456u,0xff800000u,0xffffffffu}[i]&msk;
            req(numplanes::bits(numplanes::bits(z,m,false),m,true)==z);
            for(unsigned j=0;j<w;++j)b.push_back(uint8_t(z>>(8*j)));
        }
        b.insert(b.begin(),0xab);b.push_back(0xed);auto e=codec.encode(b,{});req(e.metadata.size()==1&&e.metadata[0]!=0);req(codec.decode(e.data,e.metadata,{}).data==b);
        for(unsigned char c:{7,32,255}){bool caught=false;try{codec.decode(b,Bytes{c},{});}catch(const ac::Error&){caught=true;}req(caught);}
    }
    bool caught=false;try{codec.decode(Bytes{0},Bytes{uint8_t(6|(3<<3))},{});}catch(const ac::Error&){caught=true;}req(caught);
    std::cout<<"PASS all modes/phases, odd lengths, empty/multi-tile, random fallback, F16/BF16/F32 raw-bit patterns, malformed descriptors\n";
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
