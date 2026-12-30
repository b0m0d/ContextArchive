#include "ac/xf_codec.hpp"
#include <iostream>
#include <stdexcept>
using namespace ac::xf;
static void need(bool ok){if(!ok) throw std::runtime_error("xf codec smoke check failed");}
int main(){
    Blob pattern; for(unsigned i=0;i<60000;++i)pattern.push_back(static_cast<unsigned char>((i/8)%211));
    for(int i=0;i<=2;++i){if(!codec_available(i)) continue;
        for(const auto& raw: {Blob{},Blob{0},pattern}){
            Blob coded,plain;need(codec_encode(i,raw,coded));need(codec_decode(i,coded,raw.size(),plain)&&plain==raw);
            Blob sentinel{9};need(!codec_decode(i,coded,raw.size()+1,sentinel)&&sentinel==Blob{9});
            coded.push_back(99);need(!codec_decode(i,coded,raw.size(),sentinel)&&sentinel==Blob{9});
        }
        std::cout<<"codec "<<i<<" roundtrip/exact-size/trailing-data PASS\n";
    }
    Blob b;need(!codec_available(99)&&!codec_decode(99,b,0,b));
}
