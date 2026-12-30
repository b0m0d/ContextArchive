#include "../src/dynamic_residual_ops.hpp"
#include "ac/registry.hpp"
#include <algorithm>
#include <iostream>
#include <random>
int main() {
    ac::register_builtin_codecs();
    ac::Bytes bright;
    for(unsigned i=0;i<1600;++i) {
        bright.push_back(uint8_t(65+i%100));
        bright.push_back(uint8_t(112+i%63));
        bright.push_back(uint8_t(174+i%72));
    }
    // An arbitrary bright numeric stream has no ASCII control bytes, yet
    // it has measurable periodicity. Never conflate that with text.
    auto is_lag=[](const ac::dynamic::Proposal& p){return p.op.starts_with("stride.v1(");};
    auto narrow=ac::dynamic::discover(bright,ac::dynamic::Kind::Bytes,false);
    auto wide=ac::dynamic::discover(bright,ac::dynamic::Kind::Bytes,true);
    if(std::any_of(narrow.begin(),narrow.end(),is_lag))return 1;
    auto it=std::find_if(wide.begin(),wide.end(),is_lag);
    if(it==wide.end())return 2;
    auto graph=ac::parse_chain(it->op+"->store.v1");
    auto encoded=ac::encode_chain(graph,bright);
    if(ac::decode_chain(graph,encoded.data,encoded.node_metadata)!=bright)return 3;
    // High-byte uncorrelated control: no gratuitous lag proposal. The
    // archive-cost guard still applies to all generated candidate graphs.
    std::mt19937 rng(193712);
    ac::Bytes noise(4096);
    for(auto& x:noise)x=uint8_t(48+rng()%208);
    auto negative=ac::dynamic::discover(noise,ac::dynamic::Kind::Bytes,true);
    if(std::any_of(negative.begin(),negative.end(),is_lag))return 4;
    auto is_run=[](const ac::dynamic::Proposal& p){return p.op=="rle.v1";};
    if(std::any_of(negative.begin(),negative.end(),is_run))return 5;
    ac::Bytes runs;
    for(unsigned i=0;i<160;++i){
        runs.insert(runs.end(),3+i%37,uint8_t(65+i%100));
        for(unsigned j=0;j<8;++j)runs.push_back(uint8_t(rng()));
    }
    auto view=ac::ByteView(runs).first(std::min<size_t>(4096,runs.size()));
    auto rleg=ac::parse_chain("rle.v1");
    auto rlee=ac::encode_chain(rleg,view);
    if(ac::dynamic::run_packet_bytes(view)!=rlee.data.size())return 6;
    if(ac::decode_chain(rleg,rlee.data,rlee.node_metadata)!=ac::Bytes(view.begin(),view.end()))return 7;
    auto w=ac::dynamic::discover(runs,ac::dynamic::Kind::Bytes,true);
    auto n=ac::dynamic::discover(runs,ac::dynamic::Kind::Bytes,false);
    if(std::any_of(w.begin(),w.end(),is_run)||std::any_of(n.begin(),n.end(),is_run))return 8;
    // Run evidence remains strong for the separate spare-budget pass; it
    // no longer changes any ordinary/A/B beam proposal ordering.
    if(ac::dynamic::run_packet_bytes(view)*100>=view.size()*94)return 9;
    std::cout<<"Wide lag discovery uses actual byte evidence; narrow policy and inverse unchanged\n";
}
