// Stage10 M02/M04 encoder-only prototype: propose physical history order
// using exact same-size byte equality or Stage9 byte-verified interior anchors.
// No decoding semantics and no default strategy are changed by this module.
#pragma once
#include "ac/common.hpp"
#include "ac/hash.hpp"
#include "verified_history.hpp"
#include <algorithm>
#include <map>
#include <numeric>
namespace ac::directory_relations {
struct Plan{
    std::vector<size_t> order;
    uint32_t exact_pairs=0,partial_pairs=0,groups=0;
    uint64_t inspected_bytes=0,exact_checked_bytes=0;
};
inline Plan propose(const std::vector<ByteView>& data) {
    Plan p;const size_t n=data.size();p.order.resize(n);std::iota(p.order.begin(),p.order.end(),0);
    if(n>128 || n<2)return p;
    std::map<size_t,size_t> counts;
    for(auto d:data){
        if(d.size()>(16u<<20)-p.inspected_bytes){p.inspected_bytes=0;return p;}
        p.inspected_bytes+=d.size();if(!d.empty() && d.size()<=(4u<<20))++counts[d.size()];
    }
    std::vector<Sha256Digest> hs(n);std::vector<verified_history::Marks> marks(n);
    for(size_t i=0;i<n;++i){
        auto x=data[i];if(x.empty() || x.size()>(4u<<20))continue;
        if(counts[x.size()]>1)hs[i]=sha256(x);
        marks[i]=verified_history::sketch(x);
    }
    std::vector<uint32_t> edge(n*n,0),degree(n,0);
    std::vector<size_t> parent(n);std::iota(parent.begin(),parent.end(),0);
    auto root=[&](size_t i){while(parent[i]!=i){parent[i]=parent[parent[i]];i=parent[i];}return i;};
    constexpr uint64_t compare_limit=48u<<20;
    for(size_t i=0;i<n;++i)for(size_t j=0;j<i;++j){
        const auto a=data[i],b=data[j];
        if(a.empty() || b.empty() || a.size()>(4u<<20) || b.size()>(4u<<20))continue;
        uint32_t s=0;
        if(a.size()==b.size() && hs[i]==hs[j] && a.size()<=compare_limit-p.exact_checked_bytes){
            p.exact_checked_bytes+=a.size();
            if(std::equal(a.begin(),a.end(),b.begin())){s=256;++p.exact_pairs;}
        }
        if(!s && !marks[i].empty() && !marks[j].empty()){
            s=verified_history::evidence(a,marks[i],b,marks[j]);if(s)++p.partial_pairs;
        }
        if(!s)continue;
        edge[i*n+j]=edge[j*n+i]=s;degree[i]+=s;degree[j]+=s;
        const size_t x=root(i),y=root(j);if(x!=y)parent[std::max(x,y)]=std::min(x,y);
    }
    std::map<size_t,std::vector<size_t>> components;
    for(size_t i=0;i<n;++i)components[root(i)].push_back(i);
    p.order.clear();
    for(auto& kv:components){
        auto rest=kv.second;if(rest.size()>1)++p.groups;
        size_t prev=n;
        while(!rest.empty()){
            auto best=rest.begin();
            auto score=[&](size_t a){return std::pair<uint32_t,uint32_t>{prev==n?0:edge[prev*n+a],degree[a]};};
            for(auto it=rest.begin()+1;it!=rest.end();++it)if(score(*best)<score(*it))best=it;
            prev=*best;p.order.push_back(prev);rest.erase(best);
        }
    }
    return p;
}
}
