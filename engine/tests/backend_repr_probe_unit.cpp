#include "../src/backend_repr_probe.hpp"
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
using namespace ac;
static void check(bool x){if(!x)throw std::runtime_error("backend_repr audit invariant");}
int main(int argc,char**argv) {
    register_builtin_codecs();
    std::mt19937 rng(20261227);
    auto& codec=CodecRegistry::instance().require("xorlag.v1");
    for(size_t n:{0u,1u,2u,3u,31u,255u,256u,257u,1025u,4099u}){
        Bytes x(n);for(auto& b:x)b=uint8_t(rng());
        for(unsigned lag:{1u,2u,7u,31u,255u,256u}){
            CodecParams p{{"lag",std::to_string(lag)}};
            auto e=codec.encode(x,p);auto d=codec.decode(e.data,e.metadata,p);
            check(d.data==x && e.metadata.empty() && e.data.size()==n);
            for(size_t i=0;i<n;++i)check(e.data[i]==(i<lag?x[i]:uint8_t(x[i]^x[i-lag])));
        }
    }
    for(auto v:{"-1","0","257","12junk","3.5","","not-an-int"}){
        bool rejected=false;try{codec.encode(Bytes(513),{{"lag",v}});}catch(const ac::Error&){rejected=true;}check(rejected);
    }
    {bool rejected=false;try{codec.decode(Bytes{4},Bytes{1},{});}catch(const ac::Error&){rejected=true;}check(rejected);}
    check(backend_repr::xor_lags(Bytes(4096,7)).empty());
    std::vector<std::pair<std::string,Bytes>> examples;
    Bytes bitstate(8192);
    for(size_t i=0;i<bitstate.size();++i){
        bitstate[i]=i<13?uint8_t(rng()):uint8_t(bitstate[i-13]^(1u<<(rng()%8)));
    }
    const auto lags=backend_repr::xor_lags(bitstate);
    check(std::find(lags.begin(),lags.end(),13)!=lags.end());
    examples.emplace_back("controlled-bitstate",std::move(bitstate));
    Bytes random(8192);for(auto& b:random)b=uint8_t(rng());
    examples.emplace_back("random",std::move(random));
    for(int i=1;i<argc;++i){
        std::ifstream f(argv[i],std::ios::binary);if(!f)throw std::runtime_error("cannot read example");
        Bytes x(32768);f.read(reinterpret_cast<char*>(x.data()),x.size());x.resize(f.gcount());examples.emplace_back("file"+std::to_string(i),std::move(x));
    }
    auto terminals=std::vector<std::string>{"cm.v1","zstd.v1(level=3)","lzma2.xz.v1(level=6)"};
    std::cout<<"input,n,lag,backend,raw_payload,raw_inverse,raw_graph,changed_payload,changed_inverse,changed_graph,net_saved\n";
    for(const auto& [id,x]:examples){
        auto l=backend_repr::xor_lags(x);
        if(std::find(l.begin(),l.end(),1)==l.end())l.push_back(1); // same fallback evaluated on every file
        for(auto k:l)for(auto term:terminals){
            GraphNode node=parse_chain(term).front();
            if(!CodecRegistry::instance().find(node.codec))continue;
            auto c=backend_repr::compare(x,{{"xorlag.v1",{{"lag",std::to_string(k)}}}},node);
            if(id=="controlled-bitstate"&&term=="zstd.v1(level=3)"&&k==13)check(c.saving()>0);
            std::cout<<id<<','<<x.size()<<','<<k<<','<<term<<','<<c.raw.payload<<','<<c.raw.inverse<<','<<c.raw.graph<<','<<c.transformed.payload<<','<<c.transformed.inverse<<','<<c.transformed.graph<<','<<c.saving()<<'\n';
        }
    }
}
