#pragma once
#include "dynamic_residual_ops.hpp"
#include "ac/hash.hpp"
#include <algorithm>
#include <memory>
#include <set>
#include <optional>

// Best-first exploration of a *partially expanded reversible tree*. Each
// open leaf holds actual residual bytes; actions are generated on these bytes
// using the caller's typed operator discovery. No duplicate original input is
// required to undo any branch. This module does not encode final contenders.
namespace ac::dynamic::beam {
template<class Plan> struct Leaf {
    std::vector<unsigned> path;
    std::shared_ptr<const Stream> residual;
    std::vector<std::string> parents;
    unsigned depth=0;
    double cost=0;
};
template<class Plan> struct State {
    Plan plan;
    std::vector<Leaf<Plan>> leaves;
    double queue_cost=0;
};
struct Limits {
    unsigned width=4, rounds=10, expand_leaves=2, max_depth=6, max_nodes=42;
    size_t cache_bytes=4u<<20, residual_bytes=512u<<10;
};
inline std::string identity(const Stream& s){
    return std::to_string(int(s.kind))+":"+sha256_hex(sha256(s.bytes));
}
template<class Plan>
void replace(Plan& parent,const std::vector<unsigned>& path,unsigned at,Plan p){
    if(at==path.size()){parent=std::move(p);return;}
    auto& child=parent.branches.at(path[at]);double old=child.estimate;
    replace(child,path,at+1,std::move(p));
    parent.estimate+=child.estimate-old;
}
template<class Plan>
std::string state_key(const State<Plan>& s){
    std::string key=spec(s.plan);
    for(auto& f:s.leaves){
        key+="|(";for(unsigned i:f.path)key+=std::to_string(i)+",";
        key+=")"+identity(*f.residual);
    }
    return key;
}
// Operators already applied on the path to an open leaf.  The leaf itself is
// only the provisional fallback terminal and is not part of that history.
template<class Plan>
std::vector<std::string> ancestry_ops(const Plan& root,const std::vector<unsigned>& path){
    std::vector<std::string> ops;
    const Plan* at=&root;
    for(unsigned step:path){
        if(at->branches.empty()||step>=at->branches.size())break;
        ops.push_back(at->op);
        at=&at->branches[step];
    }
    return ops;
}
template<class Plan>
bool same_plan(const Plan& a,const Plan& b){
    if(a.op!=b.op||a.branches.size()!=b.branches.size())return false;
    for(size_t i=0;i<a.branches.size();++i)
        if(!same_plan(a.branches[i],b.branches[i]))return false;
    return true;
}
template<class Plan,class Discover,class Pack,class Spend,class Materialize,class Priority,class Trace>
std::pair<Plan,std::vector<Plan>> plan(
        const Stream& input,Limits lim,Discover&& discover,Pack&& fallback,
        Spend&& spend,Materialize&& materialize,Priority&& prioritize,Trace&& trace,
        bool keep_root_variety=false) {
    using LeafT=Leaf<Plan>;using StateT=State<Plan>;
    auto base=fallback(input);
    Plan winner=base;
    std::vector<Plan> finalists;
    std::map<std::string,std::vector<Plan>> root_keep;
    std::vector<StateT> frontier{{base,{{{},std::make_shared<const Stream>(input),{},0,base.estimate}},base.estimate}};
    std::set<std::string> seen,final_seen;
    std::map<std::string,std::vector<Proposal>> proposed;
    struct CacheValue{std::vector<std::shared_ptr<const Stream>> ports;size_t side=0;};
    std::map<std::string,CacheValue> cache;
    size_t cached=0;
    auto remember=[&](const Plan& p){
        if(p.branches.empty())return;
        if(keep_root_variety){
            auto& variants=root_keep[p.op];
            if(std::none_of(variants.begin(),variants.end(),[&](const Plan& q){return same_plan(p,q);})){
                variants.push_back(p);
                std::stable_sort(variants.begin(),variants.end(),[](const Plan& a,const Plan& b){return a.estimate<b.estimate;});
                if(variants.size()>1)variants.resize(1);
            }
        }
        if(p.estimate<winner.estimate)winner=p;
        if(!final_seen.insert(spec(p)).second)return;
        finalists.push_back(p);
        std::stable_sort(finalists.begin(),finalists.end(),[](auto& a,auto& b){return a.estimate<b.estimate;});
        if(finalists.size()>24)finalists.resize(24);
    };
    for(unsigned layer=0;layer<lim.rounds&&!frontier.empty();++layer){
        std::vector<StateT> successors;
        bool cut=false;
        for(const StateT& st:frontier){
            std::vector<size_t> order;
            for(size_t j=0;j<st.leaves.size();++j){
                const auto& leaf=st.leaves[j];
                if(leaf.depth<lim.max_depth && leaf.residual->bytes.size()>=80)order.push_back(j);
            }
            // Start with the expensive remaining flows rather than treating
            // the input as one inseparable byte stream. Keep a second leaf
            // exploration slot so the highest cost lane cannot starve others.
            std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){return st.leaves[a].cost>st.leaves[b].cost;});
            if(order.size()>lim.expand_leaves)order.resize(lim.expand_leaves);
            for(size_t leaf_index:order){
                const auto& leaf=st.leaves[leaf_index];const auto& actual=*leaf.residual;
                auto digest=identity(actual);
                auto [pr,created]=proposed.emplace(digest,std::vector<Proposal>{});
                if(created)pr->second=discover(actual);
                auto used=ancestry_ops(st.plan,leaf.path);
                for(auto& p:pr->second){
                    if(p.arity==0||p.arity>24)continue;
                    // Re-applying the exact same unary operator on one path
                    // has no demonstrated structural role and quickly crowds
                    // the beam (e.g. repeated BCJ).  Different parameters and
                    // the same operator on another branch remain legal.
                    if(std::find(used.begin(),used.end(),p.op)!=used.end())continue;
                    auto key=digest+"|"+p.op+"/"+std::to_string(p.arity);
                    auto it=cache.find(key);CacheValue local;
                    if(it==cache.end()){
                        if(!spend(actual.bytes.size())){cut=true;break;}
                        try{
                            auto m=materialize(p,actual.bytes);
                            size_t total=0;
                            for(auto& v:m.ports)total+=v.bytes.size();
                            if(m.ports.size()!=p.arity || total>lim.residual_bytes || total>4*actual.bytes.size()+128)continue;
                            if(std::any_of(m.ports.begin(),m.ports.end(),[](auto& t){return t.bytes.empty();}))continue;
                            for(auto& v:m.ports)local.ports.push_back(std::make_shared<const Stream>(std::move(v)));
                            local.side=m.side_bytes;
                            if(total<=lim.cache_bytes-cached){cached+=total;it=cache.emplace(key,local).first;}
                        }catch(const Error&){trace(p.op+" [beam inapplicable]",actual.bytes.size(),0,false);continue;}
                    }
                    const auto& val=it!=cache.end()?it->second:local;
                    Plan sub{p.op,{},double(val.side+3+p.arity*2+(p.arity>1?8*p.arity:0))};
                    std::vector<LeafT> new_leaves;bool cycle=false;
                    for(size_t k=0;k<val.ports.size();++k){
                        auto& child=val.ports[k];const auto h=identity(*child);
                        if(h==digest||std::find(leaf.parents.begin(),leaf.parents.end(),h)!=leaf.parents.end()){
                            cycle=true;break;
                        }
                        // Typed views have identical bytes but different port
                        // type, so a U32 view is not a cycle.
                        auto best=fallback(*child);
                        auto path=leaf.path;path.push_back(unsigned(k));
                        auto parents=leaf.parents;parents.push_back(digest);
                        sub.estimate+=best.estimate;
                        new_leaves.push_back({std::move(path),child,std::move(parents),leaf.depth+1,best.estimate});
                        sub.branches.push_back(std::move(best));
                    }
                    if(cycle)continue;
                    // Intermediate expansions may pay off on deeper structure;
                    // an optimistic fixed allowance is NOT an admissible bound.
                    if(sub.estimate>leaf.cost*2.8+64 && p.op!="numbers"&&p.op!="delta32")continue;
                    StateT child=st;
                    child.leaves.erase(child.leaves.begin()+leaf_index);
                    child.leaves.insert(child.leaves.end(),new_leaves.begin(),new_leaves.end());
                    replace(child.plan,leaf.path,0,std::move(sub));
                    if(child.plan.nodes()>lim.max_nodes||child.plan.depth()>lim.max_depth)continue;
                    size_t memory=0;for(auto& a:child.leaves)memory+=a.residual->bytes.size();
                    if(memory>lim.residual_bytes)continue;
                    // A plan is executable using its provisional terminal plan
                    // even while the beam keeps the same leaves expandable.
                    remember(child.plan);
                    const bool typed=std::any_of(new_leaves.begin(),new_leaves.end(),[](auto& l){return l.residual->kind!=Kind::Bytes;});
                    child.queue_cost=prioritize(input,child.plan,child.plan.estimate)*(typed?.94:1.);
                    if(!seen.insert(state_key(child)).second)continue;
                    trace(p.op+" [beam actual residual]",actual.bytes.size(),uint64_t(child.plan.estimate),true);
                    successors.push_back(std::move(child));
                }
                if(cut)break;
            }
            if(cut)break;
        }
        if(cut)break;
        std::stable_sort(successors.begin(),successors.end(),[](auto& a,auto& b){return a.queue_cost<b.queue_cost;});
        frontier.clear();
        std::set<std::string> roots;
        // Reserve diversity across first operations where the beam can afford
        // it; then fill unused slots by actual sampled cost.
        std::vector<bool> taken(successors.size());
        for(size_t j=0;j<successors.size()&&frontier.size()<lim.width;++j)
            if(roots.insert(successors[j].plan.op).second){frontier.push_back(std::move(successors[j]));taken[j]=true;}
        for(size_t j=0;j<successors.size()&&frontier.size()<lim.width;++j)
            if(!taken[j])frontier.push_back(std::move(successors[j]));
    }
    if(keep_root_variety){
        // Keep the best state for every first operator, even when global
        // finalists are dominated by descendants of one fast root.  Duplicates
        // by IR are removed by the caller; this only grows a bounded list by
        // the number of distinct root actions.
        for(auto& [_,variants]:root_keep)for(auto& p:variants)finalists.push_back(p);
        std::stable_sort(finalists.begin(),finalists.end(),[](auto& a,auto& b){return a.estimate<b.estimate;});
    }
    return {std::move(winner),std::move(finalists)};
}
} // namespace ac::dynamic::beam
