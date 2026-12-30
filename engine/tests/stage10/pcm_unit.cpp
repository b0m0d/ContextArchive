#include "pcm_residual_ports.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
using namespace ac;
int main(int argc,char **argv){
    auto reject=[](auto f){try{f();}catch(const ac::Error&){return true;}return false;};
    unsigned accepted=0,declined=0;
    for(int i=1;i<argc;++i){std::ifstream in(argv[i],std::ios::binary);if(!in)return 8;Bytes b(std::istreambuf_iterator<char>{in},{});
        try{pcmres::parse(b);}catch(const Error&){++declined;continue;}
        auto p=pcmres::split(b,3);if(pcmres::restore(p)!=b)return 1;
        auto corrupt=p;corrupt[0].back()=3;if(!reject([&]{pcmres::restore(corrupt);}))return 2;
        corrupt=p;corrupt[1].pop_back();if(!reject([&]{pcmres::restore(corrupt);}))return 3;
        auto bad=b;bad[4]^=2;if(!reject([&]{pcmres::split(bad,3);}))return 4;
        ++accepted;
    }
    for(unsigned width=1;width<=4;++width)for(unsigned nc:{1u,2u,8u})for(bool be:{false,true}){
        Bytes b;auto s=[&](const char* p){b.insert(b.end(),p,p+4);};auto u=[&](uint32_t x,unsigned n){for(unsigned k=0;k<n;++k)b.push_back(uint8_t(x>>(8*(be?n-1-k:k))));};
        const uint32_t ns=nc*513,sz=ns*width;
        s(be?"RIFX":"RIFF");u(36+sz+(sz&1)+12,4);s("WAVE");s("fmt ");u(16,4);u(1,2);u(nc,2);u(8000,4);u(8000*width*nc,4);u(width*nc,2);u(8*width,2);
        s("JUNK");u(3,4);b.insert(b.end(),{0xff,0x42,0x00,0xe3});s("data");u(sz,4);
        uint32_t x=1234;for(unsigned j=0;j<ns;++j){x=x*1664525u+1013904223u;u(x,width);}if(sz&1)b.push_back(0xab);
        if(pcmres::restore(pcmres::split(b,3))!=b)return 5;
    }
    std::cout<<"real_roundtrips="<<accepted<<" unsupported="<<declined<<" synthetic_endian_width_channel_roundtrips=24\n";return 0;
}
