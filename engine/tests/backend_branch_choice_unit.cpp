#include "../src/backend_branch_choice.hpp"
#include "ac/archive_cost.hpp"
#include "ac/registry.hpp"
#include <algorithm>
#include <iostream>
#include <random>
#include <functional>

using namespace ac;
using namespace ac::backend_repr;
static void check(bool x){if(!x)throw std::runtime_error("terminal DP/exhaustive mismatch");}
int main(){
    std::mt19937 rng(132947);
    {
        // A locally smaller payload can lose on the actual serialized graph.
        const std::vector<std::vector<TerminalOption>> opts={
            {{"x",6},{"1234567890",2}},{{"y",6},{"1234567890",2}}};
        const auto a=choose_terminals(2,opts);
        check(a.choices==std::vector<unsigned>{0,0}&&a.bytes==20);
        bool rejected=false;
        try{choose_terminals(8192,opts);}catch(const std::invalid_argument&){rejected=true;}
        check(rejected);
    }
    for(unsigned trial=0;trial<600;++trial){
        size_t fixed=rng()%320, leaves=1+rng()%5;
        std::vector<std::vector<TerminalOption>> opts(leaves);
        for(auto& leaf:opts)for(unsigned j=0,n=1+rng()%5;j<n;++j)
            leaf.push_back({std::string(1+rng()%70,'X'),rng()%99});
        auto result=choose_terminals(fixed,opts);
        auto cost=[&](const std::vector<unsigned>& ids){uint64_t c=0,n=fixed;
            for(size_t i=0;i<ids.size();++i){const auto& o=opts[i][ids[i]];n+=o.text.size();c+=o.serialized_price;}
            return c+4*((n+2)/3);};
        std::vector<unsigned> ids(leaves);
        uint64_t best=UINT64_MAX;
        std::function<void(size_t)> visit=[&](size_t i){
            if(i==leaves){best=std::min(best,cost(ids));return;}
            for(unsigned j=0;j<opts[i].size();++j){ids[i]=j;visit(i+1);}
        };visit(0);check(result.bytes==best&&cost(result.choices)==best);
    }
    register_builtin_codecs();
    // Verify against real DAG serialized metadata, graph table, payload and
    // reversal. Different terminal text length, inverse size and price on
    // lanes; compare all assignments within each fixed topology.
    std::vector<std::string> terms={"store.v1","cm.v1","cm.v2"};
    if(CodecRegistry::instance().find("zstd.v1"))terms.push_back("zstd.v1(level=3)");
    if(CodecRegistry::instance().find("lzma2.xz.v1"))terms.push_back("lzma2.xz.v1(level=6,extreme=0)");
    unsigned instances=0,examined=0,greedy_losses=0;uint64_t total_transitions=0;
    for(unsigned shape=0;shape<2;++shape)for(unsigned trial=0;trial<5;++trial){
        Bytes x(513+trial*3);
        for(size_t i=0;i<x.size();++i)x[i]=i%2?uint8_t(rng()):uint8_t(i%(3+trial));
        // Independent leaves after even/odd split. Variant adds a genuine
        // fixed prefix transform on one leaf (fused with its terminal).
        Bytes a,b;for(size_t i=0;i<x.size();++i)(i%2?b:a).push_back(x[i]);
        std::string before="in:split:a+b|a:",middle=":c|b:",after=":d|c+d:join:out";
        if(shape){
            const auto prefix=parse_chain("stride.v1(lag=1)");
            a=encode_chain(prefix,a).data;
            before+="stride.v1(lag=1)->";
        }
        std::vector<std::vector<TerminalOption>> opts(2);
        for(unsigned l=0;l<2;++l)for(const auto& term:terms){
            auto z=encode_chain(parse_chain(term),l?b:a);
            opts[l].push_back({term,z.data.size()+z.total_metadata_bytes+4*z.node_metadata.size()});
        }
        auto result=choose_terminals(before.size()+middle.size()+after.size(),opts);total_transitions+=result.transitions;
        auto actual=[&](unsigned i,unsigned j){
            const auto g=graph_from_text(before+terms[i]+middle+terms[j]+after);
            const auto z=encode_chain(g,x);
            check(decode_chain(g,z.data,z.node_metadata)==x);++examined;
            return z.data.size()+z.total_metadata_bytes+4*z.node_metadata.size()+graph_entry_bytes(g);
        };
        uint64_t best=UINT64_MAX;
        uint64_t constant=UINT64_MAX;
        for(unsigned i=0;i<terms.size();++i)for(unsigned j=0;j<terms.size();++j){
            auto true_cost=actual(i,j);
            const auto n=before.size()+middle.size()+after.size()+terms[i].size()+terms[j].size();
            auto variable=opts[0][i].serialized_price+opts[1][j].serialized_price+4*((n+2)/3);
            check(true_cost>=variable);
            if(constant==UINT64_MAX)constant=true_cost-variable;
            check(true_cost-variable==constant);
            best=std::min(best,true_cost);
        }
        check(result.bytes+constant==best);
        check(actual(result.choices[0],result.choices[1])==best);++instances;
        std::vector<unsigned> greedy;
        for(auto& lane:opts){auto it=std::min_element(lane.begin(),lane.end(),[](auto& a,auto& b){return a.serialized_price<b.serialized_price;});greedy.push_back(unsigned(it-lane.begin()));}
        auto greedy_cost=actual(greedy[0],greedy[1]);
        if(greedy_cost>best){
            ++greedy_losses;std::cout<<"real greedy loss shape="<<shape<<" n="<<x.size()<<" dp="<<best
            <<" greedy="<<greedy_cost<<" dp-path="<<terms[result.choices[0]]<<","<<terms[result.choices[1]]
            <<" greedy-path="<<terms[greedy[0]]<<","<<terms[greedy[1]]<<" transitions="<<result.transitions<<"\n";
        }
    }
    std::cout<<"600 generated domains + "<<instances<<" real fixed DAG domains, "<<examined<<" actual encoded assignments match exhaustive optimum; transitions="<<total_transitions<<" greedy losses="<<greedy_losses<<"\n";
}
