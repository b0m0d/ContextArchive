#pragma once
#include "dynamic_residual_ops.hpp"
#include "dynamic_branch_dp.hpp"
#include "ac/archive_cost.hpp"
#include "ac/planner.hpp"
#include <functional>
#include <set>
#include <optional>

namespace ac::dynamic {
struct FullFactorizedSpec {
    std::string partition;
    std::vector<std::vector<std::string>> leaf_chains;
};
struct FullFactorizedResult {
    std::optional<GraphChain> graph;
    ChainEncodeResult encoded;
    std::string text;
    size_t attempted_bytes=0;
    unsigned attempted_leaves=0,verified_leaves=0;
    uint64_t cost=0;
};
inline std::string factorized_text(std::string_view partition,const std::vector<std::string>& chains){
    std::string s="in:"+std::string(partition)+":";
    for(size_t i=0;i<chains.size();++i)s+=(i?"+s":"s")+std::to_string(i+1);
    for(size_t i=0;i<chains.size();++i)
        s+="|s"+std::to_string(i+1)+":"+chains[i]+":s"+std::to_string(chains.size()+i+1);
    s+="|";
    for(size_t i=0;i<chains.size();++i)s+=(i?"+s":"s")+std::to_string(chains.size()+i+1);
    return s+":join:out";
}
using FactorizedTrace=std::function<void(std::string,size_t,uint64_t,bool)>;
inline FullFactorizedResult encode_factorized_full(ByteView raw,const FullFactorizedSpec& request,
                                                   size_t byte_budget,Deadline deadline,
                                                   const FactorizedTrace& event) {
    FullFactorizedResult reply;
    const unsigned width=unsigned(request.leaf_chains.size());
    if(raw.empty()||raw.size()>(2u<<20)||width<2||width>8||byte_budget>2*raw.size())return reply;
    if(request.partition!="split"&&request.partition!="csv"&&request.partition!="tsv"&&request.partition!="ssv"&&!openstruct::node(request.partition))return reply;
    check_deadline(deadline);
    Materialized lanes;
    try{lanes=ac::dynamic::apply({request.partition,width},raw);}
    catch(const Error&){event("factorized [full partition rejected]",raw.size(),0,false);return reply;}
    if(lanes.ports.size()!=width||lanes.side_bytes!=0)return reply;
    size_t total=0;for(auto& p:lanes.ports){if(p.kind!=Kind::Bytes)return reply;total+=p.bytes.size();}
    if(total!=raw.size())return reply;
    struct Option{std::string text;Bytes payload,meta;};
    std::vector<std::vector<Option>> options(width);
    std::vector<std::vector<BranchCost>> costs(width);
    size_t retained=0;
    for(unsigned i=0;i<width;++i){
        const auto& lane=lanes.ports[i].bytes;
        const auto& expected=request.leaf_chains[i];
        if(expected.empty()||expected.size()>2)return reply;
        std::set<std::string> seen;
        for(auto& t:expected){
            if(!seen.insert(t).second)continue;
            if(lane.size()>byte_budget-reply.attempted_bytes||reply.attempted_leaves>=16)break;
            check_deadline(deadline);
            GraphChain chain;
            try{
                chain=parse_chain(t);validate_chain(chain);
                for(auto& n:chain){
                    // Each branch must be an independent ordinary codec
                    // chain. Exclude nested DAGs and external shared-dictionary
                    // state: cost separability and independent inverse matter.
                    if(n.codec=="dag.v1"||n.params.get("dict","").starts_with("@d"))
                        fail("non-independent factorized leaf");
                }
            }catch(const Error&){continue;}
            ++reply.attempted_leaves;reply.attempted_bytes+=lane.size();
            event(t+" [factorized leaf begin #"+std::to_string(i)+"]",lane.size(),0,false);
            try{
                auto y=encode_chain(chain,lane);
                auto decoded=decode_chain(chain,y.data,y.node_metadata);
                if(decoded!=lane){event(t+" [factorized inverse mismatch]",lane.size(),0,false);continue;}
                auto meta=serialize_metadata(y.node_metadata);
                const size_t real=y.data.size()+meta.size();
                if(real>8*raw.size()+(1u<<20)-retained)continue;
                retained+=real;
                costs[i].push_back({t.size(),y.data.size(),meta.size()});
                options[i].push_back({t,std::move(y.data),std::move(meta)});
                ++reply.verified_leaves;
                event(t+" [factorized verified leaf #"+std::to_string(i)+"]",lane.size(),real,true);
            }catch(const Error&){event(t+" [factorized leaf rejected]",lane.size(),0,false);}
        }
        if(options[i].empty())return reply;
    }
    // The constant wire text has identical ports and ordering irrespective of
    // which chain is chosen; exact base64 residue DP selects the global best
    // combination among the successfully measured independent leaf choices.
    const auto fixed=factorized_text(request.partition,std::vector<std::string>(width)).size();
    auto pick=choose_branches(fixed,costs);
    std::vector<std::string> selected;
    Bytes inverse;
    for(unsigned i=0;i<width;++i){
        auto& q=options[i][pick.choices[i]];
        selected.push_back(q.text);put_bytes32(inverse,q.meta);
        reply.encoded.data.insert(reply.encoded.data.end(),q.payload.begin(),q.payload.end());
    }
    for(unsigned i=0;i<width;++i)put_u64(inverse,options[i][pick.choices[i]].payload.size());
    reply.encoded.total_metadata_bytes=inverse.size();
    reply.encoded.node_metadata.push_back(std::move(inverse));
    reply.text=factorized_text(request.partition,selected);
    try{
        auto graph=graph_from_text(reply.text);uint64_t entry=graph_entry_bytes(graph),b64=4*((reply.text.size()+2)/3);
        reply.cost=reply.encoded.data.size()+reply.encoded.total_metadata_bytes+4+entry;
        const auto predicted=pick.bytes+8*width+4+entry-b64;
        if(reply.cost!=predicted){event("factorized [full price mismatch]",raw.size(),reply.cost,false);return reply;}
        auto decoded=decode_chain(graph,reply.encoded.data,reply.encoded.node_metadata);
        if(decoded.size()!=raw.size()||!std::equal(decoded.begin(),decoded.end(),raw.begin()))
            return reply;
        reply.graph=std::move(graph);
        event(reply.text+" [factorized exact full verified]",reply.attempted_bytes,reply.cost,true);
    }catch(const Error&){}
    return reply;
}
} // namespace ac::dynamic
