#pragma once
// Backend-aware representation probes. Suggestions are not admissions: the
// candidate must still beat the unchanged stream under real terminal codecs.
// No names, file signatures, dataset constants or end-to-end graph templates.
#include "ac/archive_cost.hpp"
#include "ac/registry.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <vector>

namespace ac::backend_repr {
struct Price {
    std::uint64_t payload=0, inverse=0, graph=0;
    std::uint64_t total() const {return payload+inverse+graph;}
};
inline Price measured(const GraphChain& chain,ByteView x) {
    auto e=encode_chain(chain,x);
    auto d=decode_chain(chain,e.data,e.node_metadata);
    if(d.size()!=x.size()||!std::equal(x.begin(),x.end(),d.begin()))
        fail("backend representation inverse mismatch");
    return {e.data.size(),e.total_metadata_bytes+4ull*e.node_metadata.size(),graph_entry_bytes(chain)};
}
struct Comparison {
    Price raw,transformed;
    std::int64_t saving() const {return std::int64_t(raw.total())-std::int64_t(transformed.total());}
};
// Isolated block comparison (new graph entry per arm); archive-level shared
// graph tables must be accounted by the actual writer. Only the prefix varies.
inline Comparison compare(ByteView x,const GraphChain& prefix,const GraphNode& terminal) {
    GraphChain chain=prefix;
    chain.push_back(terminal);
    return {measured({terminal},x),measured(chain,x)};
}

inline std::vector<unsigned> xor_lags(ByteView x) {
    if(x.size()<256)return {};
    const size_t n=std::min<size_t>(1024,x.size()/2);
    const auto a=x.first(n), b=x.last(n); // disjoint discovery and check
    const unsigned limit=unsigned(std::min<size_t>(256,n/4));
    const auto variance=[](ByteView v) {
        return !std::all_of(v.begin()+1,v.end(),[&](auto c){return c==v.front();});
    };
    if(!variance(a)||!variance(b))return {};
    static const auto terms=[]{
        std::array<double,1025> t{};
        for(size_t i=1;i<t.size();++i)t[i]=i*std::log2(double(i));
        return t;
    }();
    // Same current byte positions in every comparison, excluding warm-up;
    // don't credit several hundred discarded bytes as a 'savings'.
    const size_t m=n-limit;
    auto concentration=[&](ByteView v,unsigned k){
        std::array<unsigned,256> h{};unsigned zero_runs=0;
        bool prev_zero=false;
        for(unsigned i=limit;i<n;++i){
            const auto val=k?static_cast<unsigned>(v[i]^v[i-k]):v[i];
            ++h[val];zero_runs+=(val==0&&prev_zero);prev_zero=val==0;
        }
        double score=0;
        for(auto c:h)score+=terms[c];
        // Long stretches of unchanged bytes also help dictionary backends;
        // this is a proposal ordering heuristic, never a byte estimate.
        return (score+0.75*zero_runs)/double(m);
    };
    const double a0=concentration(a,0);
    std::vector<std::pair<double,unsigned>> ranked;
    ranked.reserve(limit);
    for(unsigned k=1;k<=limit;++k){
        const double gain=concentration(a,k)-a0;
        if(gain>.08)ranked.emplace_back(gain,k);
    }
    const auto better=[](auto l,auto r){return l.first!=r.first?l.first>r.first:l.second<r.second;};
    std::sort(ranked.begin(),ranked.end(),better);
    if(ranked.size()>12)ranked.resize(12);
    const double b0=concentration(b,0);
    for(auto& t:ranked)t.first=std::min(t.first,concentration(b,t.second)-b0);
    std::sort(ranked.begin(),ranked.end(),better);
    std::vector<unsigned> result;
    for(auto [gain,lag]:ranked)if(gain>.08&&result.size()<3)result.push_back(lag);
    return result;
}
} // namespace ac::backend_repr
