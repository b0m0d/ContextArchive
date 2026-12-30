#include "../src/dynamic_sample_cache.hpp"
#include "ac/registry.hpp"
#include <iostream>
using namespace ac;
using namespace ac::dynamic;
static bool equal(const SamplePrice& p,const ChainEncodeResult& e){
    return p.payload==e.data.size()&&p.metadata==e.total_metadata_bytes&&
        p.nodes==e.node_metadata.size()&&p.inverse==serialize_metadata(e.node_metadata).size()&&
        p.bytes()==e.data.size()+e.total_metadata_bytes+4*e.node_metadata.size();
}
int main(){
    register_builtin_codecs();
    Bytes raw;for(size_t i=0;i<12288;++i)raw.push_back(uint8_t(i/3+i%5));
    SampleCostCache cache;
    unsigned cases=0;
    for(auto text:{"cm.v1","zstd.v1(level=3)","zstd.v1(level=19)",
             "lzma2.xz.v1(level=6,extreme=0)","lzma2.xz.v1(level=9,extreme=0)",
             "stride.v1(lag=3)->bwt.v1->rle.v1->cm.v1","stride.v1(lag=4)->cm.v1"}){
        const auto g=parse_chain(text);const auto e=encode_chain(g,raw);
        if(!equal(cache.measure(g,raw),e))return 2;
        auto first_hits=cache.hits();
        if(!equal(cache.measure(g,raw),e)||cache.hits()!=first_hits+1)return 2;
        auto other=raw;other[100]^=7;
        if(!equal(cache.measure(g,other),encode_chain(g,other)))return 3;
        auto old=cache.hits();
        if(!equal(cache.measure(g,other),encode_chain(g,other))||cache.hits()!=old+1)return 4;
        ++cases;
    }
    auto dg=graph_from_text("in:split:s1+s2|s1:cm.v1:t1|s2:zstd.v1(level=3):t2|t1+t2:join:out");
    auto d=encode_chain(dg,raw);
    if(!equal(cache.measure(dg,raw),d)||!equal(cache.measure(dg,raw),d))return 5;
    const size_t before=cache.entries();
    // Invalid chains do not become cached successes.
    for(int i=0;i<2;++i){
        try{cache.measure({GraphNode("not.a.codec")},raw);return 6;}catch(const Error&){}
    }
    if(cache.entries()!=before||cache.hits()<2*cases+1||cache.used()>(4u<<20))return 7;
    auto pre=parse_chain("stride.v1(lag=3)->bwt.v1->rle.v1");
    auto p0=cache.encode_prefix(pre,raw);auto p1=cache.encode_prefix(pre,raw);auto pv=encode_chain(pre,raw);
    if(p0!=p1||p0->data!=pv.data||p0->node_metadata!=pv.node_metadata||p0->total_metadata_bytes!=pv.total_metadata_bytes)return 10;
    SampleCostCache tiny(128);
    auto store=parse_chain("store.v1");
    if(!equal(tiny.measure(store,raw),encode_chain(store,raw))||tiny.entries()!=0)return 8;
    Bytes big(65537,17);
    if(!equal(cache.measure(store,big),encode_chain(store,big))||cache.entries()!=before)return 9;
    std::cout<<"Sample cache actual byte/metadata test: "<<cases+1<<" chains, "<<cache.hits()<<" exact hits; input/parameter, DAG, invalid, cap and oversized cases passed\n";
}
