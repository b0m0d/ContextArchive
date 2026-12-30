#include "../src/dynamic_factorized_full.hpp"
#include "ac/registry.hpp"
#include <iostream>
#include <random>
using namespace ac;
using namespace ac::dynamic;
static uint64_t price(const GraphChain& g,const ChainEncodeResult& y){return y.data.size()+y.total_metadata_bytes+4*y.node_metadata.size()+graph_entry_bytes(g);}
int main(){
    register_builtin_codecs();
    std::mt19937 rnd(3657);
    auto check=[](const Bytes& raw,const FullFactorizedSpec& req){
        auto no_log=[](std::string,size_t,uint64_t,bool){};
        auto ans=encode_factorized_full(raw,req,2*raw.size(),Deadline::max(),no_log);
        if(!ans.graph||ans.attempted_bytes>2*raw.size()||
           ans.attempted_leaves>2*req.leaf_chains.size()||ans.verified_leaves!=ans.attempted_leaves)return false;
        auto full=encode_chain(*ans.graph,raw);
        if(full.data!=ans.encoded.data||full.node_metadata!=ans.encoded.node_metadata||
           decode_chain(*ans.graph,ans.encoded.data,ans.encoded.node_metadata)!=raw)return false;
        uint64_t best=UINT64_MAX;
        unsigned combos=1u<<req.leaf_chains.size();
        for(unsigned mask=0;mask<combos;++mask){
            std::vector<std::string> chosen;
            for(unsigned j=0;j<req.leaf_chains.size();++j)chosen.push_back(req.leaf_chains[j][(mask>>j)&1]);
            auto g=graph_from_text(factorized_text(req.partition,chosen));auto e=encode_chain(g,raw);
            if(decode_chain(g,e.data,e.node_metadata)!=raw)return false;
            best=std::min(best,price(g,e));
        }
        if(best!=ans.cost||best!=price(*ans.graph,ans.encoded))return false;
        auto cut=encode_factorized_full(raw,req,raw.size()/4,Deadline::max(),no_log);
        if(cut.attempted_bytes>raw.size()/4||cut.graph)return false;
        return true;
    };
    Bytes bin;
    for(unsigned i=0;i<3000;++i){bin.push_back(uint8_t(i%257));bin.push_back(uint8_t(rnd()));bin.push_back(uint8_t(i/7));bin.push_back(uint8_t(i/100));}
    bin.push_back(7);bin.push_back(19);bin.push_back(5); // nondivisible length
    FullFactorizedSpec a{"split",{
        {"stride.v1(lag=1)->cm.v1","zstd.v1(level=3)"},{"store.v1","cm.v1"},
        {"delta.v1(width=1)->zstd.v1(level=3)","cm.v1"},{"zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)"}}};
    if(!check(bin,a))return 1;
    std::string table;
    for(unsigned i=0;i<900;++i)table+=std::to_string(i)+",label-"+std::to_string(i%7)+","+std::to_string(rnd()%90000)+"\n";
    Bytes x(table.begin(),table.end());
    FullFactorizedSpec b{"csv",{{"cm.v1","zstd.v1(level=3)"},{"store.v1","lzma2.xz.v1(level=6,extreme=0)"},{"stride.v1(lag=1)->cm.v1","zstd.v1(level=3)"}}};
    if(!check(x,b))return 2;
    std::cout<<"Fixed split/CSV full independent leaf DP equals exhaustive 16+8 real graph encodes, metadata and payload identical to ordinary encoder\n";
}
