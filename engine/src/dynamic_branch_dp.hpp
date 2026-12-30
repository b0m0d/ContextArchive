#pragma once
#include <array>
#include <cstdint>
#include <limits>
#include <vector>
#include <stdexcept>

namespace ac::dynamic {
struct BranchCost {size_t text_chars;uint64_t payload;uint64_t inverse_serialized;};
struct BranchChoice {uint64_t bytes=0;std::vector<unsigned> choices;};
// Exact conditional minimum for fixed one-level partition, one compact
// ordinary chain per leaf, join and fixed graph-table framing. Each branch
// contributes true payload and its serialized inverse record. Base64 graph
// text charge is not linear, so dynamic programming tracks remainder mod 3.
inline BranchChoice choose_branches(size_t fixed_chars,const std::vector<std::vector<BranchCost>>& options){
    constexpr auto INF=std::numeric_limits<uint64_t>::max()/4;
    std::array<uint64_t,3> cur{INF,INF,INF};
    cur[fixed_chars%3]=4*(fixed_chars/3);
    struct Back{unsigned rem=0,choice=0;};
    std::vector<std::array<Back,3>> prev(options.size());
    for(size_t i=0;i<options.size();++i){
        std::array<uint64_t,3> next{INF,INF,INF};
        for(unsigned rem=0;rem<3;++rem)if(cur[rem]!=INF){
            for(unsigned j=0;j<options[i].size();++j){
                const auto& c=options[i][j];
                const auto chars=rem+c.text_chars;unsigned r=chars%3;
                auto cost=cur[rem]+4*(chars/3)+c.payload+4+c.inverse_serialized;
                if(cost<next[r]){next[r]=cost;prev[i][r]={rem,j};}
            }
        }
        cur=next;
    }
    uint64_t min=INF;unsigned rem=0;
    for(unsigned r=0;r<3;++r)if(cur[r]!=INF&&cur[r]+(r?4:0)<min){
        min=cur[r]+(r?4:0);rem=r;
    }
    if(min==INF)throw std::invalid_argument("no complete branch combination");
    BranchChoice out{min,std::vector<unsigned>(options.size())};
    for(size_t i=options.size();i-->0;){
        auto b=prev[i][rem];out.choices[i]=b.choice;rem=b.rem;
    }
    return out;
}
}
