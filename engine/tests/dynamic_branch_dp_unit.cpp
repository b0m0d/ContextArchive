#include "../src/dynamic_branch_dp.hpp"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <random>
using namespace ac::dynamic;
int main(){
    std::mt19937 rng(172349);
    for(unsigned q=0;q<500;++q){
        unsigned branches=2+rng()%4,choices=2+rng()%4;
        size_t fixed=7+rng()%111;
        std::vector<std::vector<BranchCost>> opts(branches);
        for(auto& a:opts)for(unsigned j=0;j<choices;++j)a.push_back({size_t(1+rng()%120),uint64_t(rng()%150),uint64_t(rng()%25)});
        auto chosen=choose_branches(fixed,opts);
        uint64_t truth=UINT64_MAX;
        unsigned n=1;for(unsigned j=0;j<branches;++j)n*=choices;
        auto cost=[&](std::vector<unsigned> select){
            size_t chars=fixed;uint64_t money=0;
            for(unsigned j=0;j<branches;++j){
                const auto v=opts[j][select[j]];chars+=v.text_chars;money+=v.payload+4+v.inverse_serialized;
            }
            return money+4*((chars+2)/3);
        };
        for(unsigned i=0;i<n;++i){
            std::vector<unsigned> ids(branches);unsigned v=i;
            for(unsigned j=0;j<branches;++j){ids[j]=v%choices;v/=choices;}
            truth=std::min(truth,cost(ids));
        }
        if(chosen.bytes!=truth||cost(chosen.choices)!=truth)return 1;
    }
    std::cout<<"500/500 conditional fixed-topology DP domains match exhaustive enumeration\n";
}
