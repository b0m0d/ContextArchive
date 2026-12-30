#pragma once
#include "dynamic_residual_ops.hpp"
#include "dynamic_sample_cache.hpp"
#include "ac/hash.hpp"
#include "ac/planner.hpp"
#include "ac/unified.hpp"
#include "ac/dynamic_rank_model.hpp"
#include "ac/registry.hpp"
#include "ac/archive_cost.hpp"
#include "codecs/deflate_tokens_probe.hpp"
#include "dynamic_residual_beam.hpp"
#include "dynamic_branch_dp.hpp"
#include "dynamic_full_shape.hpp"
#include "backend_port_limits.hpp"
#include "dynamic_factorized_full.hpp"
#include <optional>
#include <numeric>
#include <set>
#include <chrono>
#include <cstdlib>
#include <cstdio>

namespace ac::dynamic {
// A plan is a tree only while searching; lowering produces the existing
// canonical reversible port DAG with a join for each split (no new reader).
struct Plan {
    std::string op;
    std::vector<Plan> branches;
    double estimate=0;
    unsigned nodes() const { unsigned n=1; for(auto& b:branches)n+=b.nodes(); return n; }
    unsigned depth() const {
        unsigned dep=0;for(auto& b:branches)dep=std::max(dep,b.depth());
        return dep+(!branches.empty()&&op!="u32"&&op!="bytes");
    }
};
// A scheduling key only: commute no ports and retain ordered nodes, parameters and fanout.
inline std::string topology_key(std::string_view ir) {
    std::string out;
    for(size_t i=0;i<ir.size();) {
        const auto start=i;
        if((ir[i]>='a'&&ir[i]<='z') || (ir[i]>='A'&&ir[i]<='Z')){
            while(i<ir.size() && (std::isalnum(static_cast<unsigned char>(ir[i])) || ir[i]=='.' || ir[i]=='_'))++i;
            auto op=ir.substr(start,i-start);
            if(op=="cm.v1" || op=="cm.v2" || op=="cmchunk.v1" || op=="zstd.v1" || op=="lzma2.xz.v1" || op=="store.v1"){
                out+="$backend";
                if(i<ir.size()&&ir[i]=='('){auto end=ir.find(')',i);if(end!=ir.npos)i=end+1;}
            }else out+=op;
        }else out+=ir[i++];
    }
    return out;
}
inline unsigned topology_class(std::string_view ir) {
    unsigned forks=0, transforms=0, internal_joins=0;
    for(size_t i=0;i<ir.size();) {
        auto end=ir.find('|',i);if(end==ir.npos)end=ir.size();
        auto clause=ir.substr(i,end-i);auto sep=clause.rfind(':');
        if(clause.find(":join:")!=clause.npos&&clause.substr(sep+1)!="out")++internal_joins;
        if(sep!=clause.npos && clause.substr(sep+1).find('+')!=ir.npos)++forks;
        for(size_t p=0;(p=clause.find("->",p))!=ir.npos;p+=2)++transforms;
        if(end!=ir.size())++transforms;
        i=end+1;
    }
    if(internal_joins)return internal_joins>1?6:5;
    return forks>1?4:forks?3:transforms>1?2:transforms?1:0;
}
inline std::string backend_signature(std::string_view ir) {
    std::string key;
    for(auto name:{"cm.v1","cmchunk.v1","zstd.v1","lzma2.xz.v1","store.v1"})
        if(ir.find(name)!=ir.npos)key+=std::string(name)+";";
    return key;
}
inline bool ordinary(const Plan& p){return p.op.find('.')!=std::string::npos;}
inline std::optional<std::string> ordinary_chain(const Plan& p){
    if(!ordinary(p)||p.branches.size()>1)return {};
    if(p.branches.empty())return p.op;
    if(auto tail=ordinary_chain(p.branches[0]))return p.op+"->"+*tail;
    return {};
}
inline std::string lower(const Plan& p,std::string input,std::string output,
                         std::vector<std::string>& ir,unsigned& id,bool compact=false) {
    // Fuse only ordinary codec nodes on a single byte port. Preserve typed
    // views, splits, joins, their ordering and every codec's own metadata.
    if(compact && ordinary(p) && p.branches.size()==1){
        std::string text=p.op;
        const Plan* end=&p.branches[0];
        while(ordinary(*end)&&end->branches.size()<=1){
            text+="->"+end->op;
            if(end->branches.empty()){ir.push_back(input+":"+text+":"+output);return output;}
            end=&end->branches[0];
        }
        if(text!=p.op){
            auto mid="s"+std::to_string(++id);
            ir.push_back(input+":"+text+":"+mid);
            return lower(*end,mid,output,ir,id,compact);
        }
    }
    auto tmp=[&]{return "s"+std::to_string(++id);};
    if(p.branches.empty()){
        ir.push_back(input+":"+p.op+":"+output);return output;
    }
    std::vector<std::string> ports;
    for(size_t i=0;i<p.branches.size();++i)ports.push_back(tmp());
    auto sum=[](const std::vector<std::string>& a){
        std::string s;for(auto& v:a){if(!s.empty())s+='+';s+=v;}return s;
    };
    ir.push_back(input+":"+p.op+":"+sum(ports));
    std::vector<std::string> tails;
    for(size_t i=0;i<ports.size();++i)tails.push_back(
        lower(p.branches[i],ports[i],ports.size()==1?output:tmp(),ir,id,compact));
    if(ports.size()>1)ir.push_back(sum(tails)+":join:"+output);
    return output;
}
inline std::string spec(const Plan& plan,bool compact=false){
    std::vector<std::string> ir;unsigned id=0;lower(plan,"in","out",ir,id,compact);
    std::string out;for(auto& s:ir){if(!out.empty())out+='|';out+=s;}return out;
}
class Search {
public:
    static constexpr unsigned max_depth=6,max_nodes=42,max_actions=148,max_full=2;
    static constexpr size_t sample_size=24u<<10,byte_budget=3u<<20;
    Search(const PlannerConfig& cfg,std::size_t n,SampleCostCache& cache):cfg_(cfg),sample_cache_(cache){
        action_cap=cfg.dynamic_quality?384:max_actions;
        byte_cap=cfg.dynamic_quality?(8u<<20):byte_budget;
        full_cap=cfg.dynamic_quality?3:max_full;
        if(cfg.generic_search){
            // Ratio-first v62: multi-scale discovery + high-grade terminal
            // variants need a bounded probe allowance for the wider validation pool.
            action_cap=10000;
            byte_cap=cfg.dynamic_quality?(160u<<20):(128u<<20);
            // Bounded whole-block pool (was eight).  Plain terminals and
            // family representatives need room; seven slots retain the v47
            // winner set while removing the worst late trial.  Incompressible
            // samples stop before any trial; search attempts otherwise stay
            // inside this fixed whole-block budget.
            // v73: the top validation order can still hide a better whole-block
            // candidate beyond trial 32 (stylesWithEffects rank 39, sgi_crash
            // rank 30); 44 bounded trials recover them with no byte losses.
            full_cap=44;
            // Huge blocks still get the generic sample/search/validation
            // lattice, but a full 100 MB candidate encode is expensive; keep
            // only a small number of whole-block trials and a bounded probe
            // budget.  The terminal baseline is seeded before the search.
            if(n>(32u<<20)){
                action_cap=std::min<unsigned>(action_cap,1200u);
                byte_cap=std::min<size_t>(byte_cap,64u<<20);
                full_cap=2;
            }
            // Experiment (v60): let a ratio-first run widen the bounded
            // whole-block pool.  Kept behind an explicit env so the v59
            // default remains comparable.
            if(n<=(32u<<20))
                if(const char* e=std::getenv("AC_EXP_FULL_LIMIT")){
                    const unsigned long v=std::strtoul(e,nullptr,10);
                    // Allow widening beyond the 44 default for ratio-first whole-block
                    // budgets (env experiment only).
                    if(v>=1&&v<=64)full_cap=unsigned(v);
                }
        }
        if(cfg.generic_search)
            if(const char* e=std::getenv("AC_EXP_ACTION_CAP")){
                const unsigned long v=std::strtoul(e,nullptr,10);
                if(v>=1000&&v<=20000)action_cap=unsigned(v);
            }
        action_limit=action_cap;
        trace.block_bytes=n;trace.probe_budget_bytes=byte_cap;
    }
    unsigned full_limit() const {return full_cap;}
    void set_action_cap(unsigned cap){action_cap=action_limit=cap;trace.probe_budget_bytes=byte_cap;trace.probe_calls=0;trace.probe_input_bytes=0;}
    void set_sample_cap(size_t cap){sample_cap_override_=cap;}
    void set_sample_offset(size_t off){sample_offset_override_=off;}
    void set_geometric_only(bool on){geometric_only_=on;}
    bool enhanced() const{return cfg_.dynamic_quality&&!cfg_.dynamic_quality_legacy;}
    unsigned stage(unsigned ordinary) const{
        return std::min(action_cap-4,ordinary*action_cap/max_actions);
    }
    UnifiedTrace trace;
    std::set<std::string> heterogeneous_specs,uncertainty_specs,long_context_specs;
    std::set<std::string> extra_actions;
    // Observed generic sample price per proposed chain.  Used only to attach
    // accounting to the trace; selection still uses measured bytes.
    std::map<std::string,double> generic_sample_cost;
    KnownPortWidths known_port_widths;
    bool geometric_only_=false;
    size_t sample_cap_override_=0;
    size_t sample_offset_override_=0;
    std::optional<FullFactorizedSpec> factorized_full;
    unsigned full_trials=0;
    bool budget_hit=false;
    void event(std::string msg,size_t n=0,uint64_t cost=0,bool accept=false,bool chosen=false){
        if(!cfg_.route_trace)return;
        // A wide typed beam can generate hundreds of exploratory events.
        // Do not let trace truncation hide full trial/decision/guard evidence.
        const bool important=chosen||msg.find("[full ")!=std::string::npos||
            msg.find("[generic full")!=std::string::npos||
            msg.find("[generic inverse")!=std::string::npos||
            msg.find("[generic check")!=std::string::npos||
            msg.find("[generic large-block")!=std::string::npos||
            msg.find("[generic incompressible")!=std::string::npos||
            msg.find("[whole-document")!=std::string::npos||
            msg.find("[joint DP")!=std::string::npos||msg.find("[selected]")!=std::string::npos||
            msg.find("beam finalized")!=std::string::npos||
           msg.find("[validation")!=std::string::npos||msg.find("[heterogeneous")!=std::string::npos||msg.find("[near sample uncertainty]")!=std::string::npos||msg.find("[uncertainty growth")!=std::string::npos||msg.find("[factorized")!=std::string::npos||
           msg.find("[independently measured plain reserve]")!=std::string::npos||msg.find("[long-window")!=std::string::npos;
        if(trace.trials.size()>=(important?1024:400))return;
        trace.trials.push_back({unsigned(trace.trials.size()+1),std::move(msg),n,cost,0,accept,chosen});
    }
    bool spend(size_t bytes){
        check_deadline(cfg_.deadline);
        if(trace.probe_calls>=action_limit||bytes>byte_cap-trace.probe_input_bytes){
            budget_hit=true;return false;
        }
        ++trace.probe_calls;trace.probe_input_bytes+=bytes;return true;
    }
    // Distinct terminal measurements on the residual, never on the root's
    // original sample. Store is exact without an encoder call.
    Plan terminal(ByteView x,bool tune=false) {
        Plan p{"store.v1",{},double(x.size()+8)};
        if(x.size()<48)return p;
        const auto key=sha256_hex(sha256(x));
        auto& cache=tune?strong_cache:fast_cache;
        if(auto it=cache.find(key);it!=cache.end())return it->second;
        bool complete=true;
        std::vector<std::string_view> names{"zstd.v1(level=3)"};
        if(tune){
            names.push_back("lzma2.xz.v1(level=6,extreme=0)");names.push_back("cm.v1");
            if(enhanced()){names.push_back("zstd.v1(level=19)");names.push_back("lzma2.xz.v1(level=9,extreme=0)");}
        }
        for(auto name:names){
            if(name=="zstd.v1(level=3)"){
                if(auto it=fast_cache.find(key);it!=fast_cache.end()){p=it->second;continue;}
            }
            if(!spend(x.size())){complete=false;break;}
            try{
                auto y=sample_cache_.measure(parse_chain(name),x);
                const double sz=y.payload+y.metadata+8.;
                terminal_assays[key][std::string(name)]=sz;
                if(sz<p.estimate)p={std::string(name),{},sz};
                if(name=="zstd.v1(level=3)")fast_cache.emplace(key,p);
            }catch(const Error&){/* missing optional codec: Store remains valid */}
        }
        if(complete)cache.emplace(key,p);
        return p;
    }
    Materialized apply_cached(const Proposal& p,ByteView x){
        if(p.arity!=1||p.op.find('.')==std::string::npos||x.size()>SampleCostCache::MaxSample)
            return ac::dynamic::apply(p,x);
        auto y=sample_cache_.encode_prefix(parse_chain(p.op),x);
        Materialized m;m.ports.push_back({Kind::Bytes,y->data});
        m.side_bytes=y->total_metadata_bytes+4*y->node_metadata.size()+4;
        return m;
    }
    Plan fallback(const Stream& s,bool tune=false,bool force_fast=false){
        // Quality stage uses strong compression on real residuals, not just
        // the fast coder proxy whose mistakes can hide multi-step winners.
        Plan p=terminal(s.bytes,tune||(!force_fast&&enhanced()&&s.bytes.size()>=512));
        if(s.kind==Kind::U32)return {"bytes",{std::move(p)},p.estimate+2};
        // Residual ports must be zigzagged before byte representation.
        if(s.kind==Kind::Residual){
            auto vals=apply({"zigzag"},s.bytes);
            auto b=fallback(vals.ports[0],tune,force_fast);
            return {"zigzag",{b},b.estimate+2};
        }
        return p;
    }
    double priority(const Stream& s,const Plan& p,double measured) const{
        if(!cfg_.dynamic_model)return measured;
        const auto x=dynamic_data_features(s.bytes,s.bytes.size());
        double learned=cfg_.dynamic_model->score(x,spec(p));
        // The model is a queue priority, not proof of feasibility or gain.
        // Bound correction to coexist with the measured sample evidence and
        // preserve a strong guard even for an unseen data family.
        return measured*std::exp(std::clamp(0.30*learned,-0.2,0.2));
    }
    std::vector<Proposal> propose(const Stream& s){
        if(cfg_.generic_search){
            auto found=discover_uniform(s.bytes,s.kind);
            if(geometric_only_){
                auto shapes=[&](const std::string& op){
                    return op=="split"||op=="u32"||op=="numbers"||op=="pack32"||
                        op=="delta32"||op=="zigzag"||op=="csv"||op=="tsv"||op=="ssv"||
                        op.rfind("stride.",0)==0||op.rfind("wordplane.",0)==0||
                        op.rfind("delta.",0)==0;
                };
                std::vector<Proposal> filtered;
                for(auto& p:found)if(shapes(p.op))filtered.push_back(std::move(p));
                found.swap(filtered);
            }
            std::set<std::string> have;
            for(auto& p:found)have.insert(p.op);
            for(const auto& op:extra_actions)
                if(!have.contains(op))found.push_back({op,1});
            return found;
        }
        auto candidates=discover(s.bytes,s.kind,enhanced());
        if(!cfg_.dynamic_model||s.kind!=Kind::Bytes||s.bytes.size()<128)return candidates;
        const auto x=dynamic_data_features(s.bytes,s.bytes.size());
        struct Learned{Proposal action;double score;};
        std::vector<Learned> extra;
        // Primitive legal actions, not fixed pipeline templates. Their
        // continuations are discovered on their real outputs at every depth.
        for(auto op:{"delta.v1(width=1)","delta.v1(width=2)","delta.v1(width=4)",
                     "bitshuffle.v1(block=8)","bitshuffle.v1(block=16)","bitshuffle.v1(block=32)",
                     "stride.v1(lag=1)","stride.v1(lag=4)","stride.v1(lag=8)",
                     "wordplane.v1(width=2,step=1)","wordplane.v1(width=4,step=1)",
                     "wordplane.v1(width=2,step=2)","wordplane.v1(width=4,step=2)",
                     "wordplane.v1(width=2,step=3)","wordplane.v1(width=4,step=3)",
                     "wordplane.v1(width=2,step=4)","wordplane.v1(width=4,step=4)","bwt.v1","mtf.v1"}){
            if(std::any_of(candidates.begin(),candidates.end(),[&](auto& p){return p.op==op;}))continue;
            double gain=0;
            for(auto term:{"zstd.v1(level=3)","cm.v1","lzma2.xz.v1(level=6,extreme=0)"}){
                double old=cfg_.dynamic_model->score(x,term);
                double proposed=cfg_.dynamic_model->score(x,std::string(op)+"->"+term);
                gain=std::min(gain,proposed-old);
            }
            if(gain<-.008)extra.push_back({{op,1},gain});
        }
        std::sort(extra.begin(),extra.end(),[](auto& a,auto& b){return a.score<b.score;});
        // Keep two learned actions, bounded regardless of model coefficients.
        for(size_t j=0;j<std::min<size_t>(2,extra.size());++j){
            candidates.push_back(extra[j].action);
            event(extra[j].action.op+" [model priority]",s.bytes.size(),uint64_t(-1000000*extra[j].score),true);
        }
        return candidates;
    }
    Plan search(const Stream& s,unsigned left,unsigned quota,const std::string& path){
        const auto digest=std::to_string(int(s.kind))+":"+sha256_hex(sha256(s.bytes));
        const auto key=digest+":"+std::to_string(left);
        if(auto it=memo.find(key);it!=memo.end()){
            event(path+" [reuse residual]",s.bytes.size());return it->second;
        }
        Plan best=fallback(s);
        if(!left||!quota||s.bytes.size()<80||ancestors.contains(digest))return best;
        ancestors.insert(digest);
        struct Next {Proposal p;Materialized m;double rough=0;};
        std::vector<Next> next;
        for(auto& p:propose(s)){
            if(!spend(s.bytes.size()))break;
            try{
                auto m=apply_cached(p,s.bytes);
                if(std::any_of(m.ports.begin(),m.ports.end(),[](auto& t){return t.bytes.empty();}))continue;
                double score=m.side_bytes+4+p.arity*3;
                Plan preview{p.op,{},score};
                for(auto& t:m.ports){auto q=fallback(t);score+=q.estimate;preview.branches.push_back(std::move(q));}
                preview.estimate=score;
                // Structural expansion is allowed to be temporarily worse:
                // e.g. decimal extraction only wins after the U32 residual is
                // packed/differenced. This is a bound on search, not an
                // admissible mathematical lower bound.
                if(score>best.estimate*2.8+64 && p.op!="numbers" && p.op!="delta32"){
                    event(path+"/"+p.op+" [coarse reject]",s.bytes.size(),uint64_t(score));continue;
                }
                auto rough=score;
                if(p.op=="numbers"||p.op=="delta32"||p.op=="u32")rough*=.84;
                const auto adjusted=priority(s,preview,rough);
                if(cfg_.dynamic_model)event(path+"/"+p.op+" [model log-relative="+
                    std::to_string(cfg_.dynamic_model->score(dynamic_data_features(s.bytes,s.bytes.size()),spec(preview)))+"]",
                    s.bytes.size(),uint64_t(rough));
                rough=adjusted;
                if(cfg_.generic_search && std::getenv("AC_GENERIC_DEBUG"))
                    std::fprintf(stderr,"GEN %s/%s %.0f\n",path.c_str(),p.op.c_str(),rough);
                next.push_back({p,std::move(m),rough});
            }catch(const Error&){event(path+"/"+p.op+" [not applicable]",s.bytes.size());}
        }
        std::stable_sort(next.begin(),next.end(),[](auto& a,auto& b){return a.rough<b.rough;});
        unsigned visited=0;
        for(auto& n:next){
            if(visited>=std::min<unsigned>(quota,left==max_depth?4:2)) break;
            ++visited;
            const auto sub=path+"/"+n.p.op; auto score=double(n.m.side_bytes+3+n.p.arity*2);
            if(n.p.arity>1)score+=8*n.p.arity;
            std::vector<Plan> children;
            for(unsigned j=0;j<n.m.ports.size();++j){
                auto& child=n.m.ports[j];
                // Siblings each receive exploration credit before deepening.
                auto b=search(child,left-1,(quota-1)/std::max<unsigned>(1,n.p.arity),
                              sub+"#"+std::to_string(j));
                score+=b.estimate;children.push_back(std::move(b));
            }
            Plan trial{n.p.op,std::move(children),score};
            if(path=="input" && trial.nodes()<=max_nodes)root_alts.push_back(trial);
            bool take=score+.5<best.estimate&&trial.nodes()<=max_nodes;
            event(sub+(take?" [residual gain]":" [no gain]"),s.bytes.size(),uint64_t(score),take);
            if(take)best=std::move(trial);
        }
        ancestors.erase(digest);memo.emplace(key,best);return best;
    }
    // Choose mature codecs independently on the *selected* leaf streams.
    // If the tuning budget is exhausted the already measured plan survives.
    Plan tune(const Plan& p,const Stream& s){
        if(p.branches.empty()){
            auto b=terminal(s.bytes,true);
            return b.estimate<p.estimate?b:p;
        }
        if(!spend(s.bytes.size()))return p;
        auto m=apply({p.op,unsigned(p.branches.size())},s.bytes);
        Plan y=p;
        y.estimate=double(m.side_bytes+3+p.branches.size()*2+(p.branches.size()>1?8*p.branches.size():0));
        for(unsigned i=0;i<m.ports.size();++i){
            y.branches[i]=tune(p.branches[i],m.ports[i]);
            y.estimate+=y.branches[i].estimate;
        }
        return y;
    }
    // Split leaves are independent streams.  After the beam has selected a
    // tree, re-check each terminal leaf against the same statistical split
    // proposal it would get as a root; only keep a nested split when its
    // sample estimate beats the single terminal.  This is generic leaf
    // polishing (no operator names are special-cased).
    Plan polish_leaves(const Plan& p,const Stream& s,bool& changed){
        if(p.branches.empty()){
            if(s.kind!=Kind::Bytes||s.bytes.size()<128)return p;
            Plan best=p;bool improved=false;
            try{
                auto props=discover_uniform(s.bytes,s.kind);
                for(auto& prop:props){
                    if(prop.op!="split"||prop.arity<2)continue;
                    auto m=ac::dynamic::apply(prop,s.bytes);
                    if(m.ports.size()!=prop.arity)continue;
                    Plan q{prop.op,{},double(m.side_bytes+3+2*prop.arity)};
                    bool ok=true;
                    for(auto& port:m.ports){
                        if(port.bytes.empty()){ok=false;break;}
                        auto b=fallback(port,true);
                        q.estimate+=b.estimate;q.branches.push_back(std::move(b));
                    }
                    if(ok&&q.estimate+4<best.estimate){best=std::move(q);improved=true;}
                }
            }catch(const Error&){}
            if(improved){changed=true;return best;}
            return p;
        }
        try{
            auto m=ac::dynamic::apply({p.op,unsigned(p.branches.size())},s.bytes);
            if(m.ports.size()!=p.branches.size())return p;
            Plan y=p;
            for(size_t i=0;i<m.ports.size();++i)
                y.branches[i]=polish_leaves(p.branches[i],m.ports[i],changed);
            return y;
        }catch(const Error&){return p;}
    }
    Plan run_search(const Stream& s,unsigned left,unsigned quota,const std::string& path){
        if(!cfg_.dynamic_beam&&!cfg_.generic_search)return search(s,left,quota,path);
        beam::Limits limits=cfg_.generic_search
            ? beam::Limits{5u,7u,2u,left,max_nodes,8u<<20,512u<<10}
            : beam::Limits{cfg_.dynamic_quality?8u:4u,cfg_.dynamic_quality?14u:10u,
                cfg_.dynamic_quality?3u:2u,left,max_nodes,cfg_.dynamic_quality?(8u<<20):(4u<<20),512u<<10};
        auto [best,alts]=beam::plan<Plan>(
            s,limits,[&](const Stream& a){return propose(a);},
            [&](const Stream& a){return fallback(a);},
            [&](size_t n){return spend(n);},
            [&](const Proposal& p,ByteView b){return apply_cached(p,b);},
            [&](const Stream& a,const Plan& p,double bytes){return priority(a,p,bytes);},
            [&](std::string msg,size_t n,uint64_t c,bool ok){event(path+"/"+msg,n,c,ok);},
            cfg_.generic_search);
        if(path=="input")for(auto& p:alts)root_alts.push_back(std::move(p));
        event(path+" [beam finalized]",s.bytes.size(),uint64_t(best.estimate),true);
        return best;
    }
    std::optional<Plan> joint_sample(const Stream& s,const Plan& root){
        // Exact DP is confined to one discovered partition and ordinary
        // one-statement byte chains per leaf. Do not extend its claim to
        // arbitrary trees, typed views, nested fanout, or shared dictionaries.
        if(!(root.op=="split"||root.op=="csv"||root.op=="tsv"||root.op=="ssv"||openstruct::node(root.op))||
            root.branches.size()<2||root.branches.size()>8)return {};
        if(!spend(s.bytes.size()))return {};
        auto m=apply_cached({root.op,unsigned(root.branches.size())},s.bytes);
        const unsigned arity=unsigned(m.ports.size());
        if(arity!=root.branches.size())return {};
        std::vector<std::vector<Plan>> plans(arity);
        std::vector<std::vector<BranchCost>> costs(arity);
        for(unsigned j=0;j<arity;++j){
            auto& port=m.ports[j];if(port.kind!=Kind::Bytes)return {};
            // Distribute remaining work across all siblings. Each receives
            // a small set of independent legal terminal/path trials.
            const unsigned saved=action_limit;
            const unsigned avail=saved-trace.probe_calls;
            const unsigned quota=avail/(arity-j);
            if(quota<3)return {};
            const unsigned end=trace.probe_calls+quota;
            std::vector<Plan> local{root.branches[j]};
            action_limit=trace.probe_calls+quota/3;
            beam::Limits limits{2,4,1,max_depth-1,max_nodes,1u<<20,128u<<10};
            auto [best,alts]=beam::plan<Plan>(
                port,limits,[&](const Stream& a){return propose(a);},
                [&](const Stream& a){return fallback(a,false,true);},
                [&](size_t n){return spend(n);},
                [&](const Proposal& p,ByteView b){return apply_cached(p,b);},
                [&](const Stream& a,const Plan& p,double bytes){return priority(a,p,bytes);},
                [&](std::string,size_t,uint64_t,bool){});
            action_limit=end;
            if(auto text=ordinary_chain(best))local.push_back(best);
            for(auto term:{"cm.v1","zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)","store.v1"})
                local.push_back({term,{},0});
            // Preserve two alternate real transform paths if the allocated
            // budget permits. Even a weak intermediate path can beat a first
            // leaf choice once strong mature terminals are compared.
            unsigned alt_count=0;
            auto terminals=[&](const Plan& x){
                local.push_back(x);
                if(x.branches.empty())return;
                for(auto name:{"cm.v1","lzma2.xz.v1(level=6,extreme=0)"}){
                    Plan q=x;Plan* tail=&q;
                    while(!tail->branches.empty())tail=&tail->branches[0];
                    if(tail->op!=name){tail->op=name;local.push_back(std::move(q));}
                }
            };
            if(ordinary_chain(best))terminals(best);
            for(auto& x:alts)if(ordinary_chain(x)&&alt_count++<3)terminals(x);
            std::set<std::string> used;
            for(auto& p:local){
                auto text=ordinary_chain(p);
                if(!text||!rle_preprocessor_only(*text)||p.depth()>max_depth-1||!used.insert(*text).second)continue;
                if(!spend(port.bytes.size()))break;
                try{
                    auto y=sample_cache_.measure(parse_chain(*text),port.bytes);
                    size_t inverse=y.inverse;
                    p.estimate=double(y.payload+4+inverse);
                    costs[j].push_back({text->size(),y.payload,inverse});
                    plans[j].push_back(std::move(p));
                }catch(const Error&){}
            }
            action_limit=saved;
            if(plans[j].empty())return {};
        }
        Plan blank{root.op,{},0};
        for(unsigned j=0;j<arity;++j)blank.branches.push_back({"store.v1",{},0});
        const size_t fixed=spec(blank,true).size()-arity*std::string_view("store.v1").size();
        auto choice=choose_branches(fixed,costs);
        std::optional<FullFactorizedSpec> full_proposal;
        if(cfg_.dynamic_factorized_full){
            FullFactorizedSpec full{root.op,{}};
            full.leaf_chains.resize(arity);
            for(unsigned j=0;j<arity;++j){
                std::vector<unsigned> indices(costs[j].size());
                std::iota(indices.begin(),indices.end(),0u);
                auto local_cost=[&](unsigned k){const auto& q=costs[j][k];return q.payload+q.inverse_serialized+4+(4*q.text_chars+2)/3;};
                std::stable_sort(indices.begin(),indices.end(),[&](unsigned a,unsigned b){return local_cost(a)<local_cost(b);});
                const auto primary=choice.choices[j];
                full.leaf_chains[j].push_back(*ordinary_chain(plans[j][primary]));
                // Keep a topology-diverse runner-up close enough to the
                // sampled winner. A distinct full residual may reverse their
                // order; two independent true encodings settle that.
                std::optional<unsigned> second;
                for(auto k:indices){
                    if(k==primary)continue;
                    if(plans[j][k].op!=plans[j][primary].op&&
                       double(local_cost(k))<=double(local_cost(primary))*1.20+32){second=k;break;}
                }
                if(!second)for(auto k:indices)if(k!=primary){second=k;break;}
                if(second)full.leaf_chains[j].push_back(*ordinary_chain(plans[j][*second]));
            }
            full_proposal=std::move(full);
        }
        Plan selected{root.op,{},double(8*arity+4)};
        for(unsigned j=0;j<arity;++j){
            const auto& c=costs[j][choice.choices[j]];
            selected.estimate+=double(c.payload+4+c.inverse_serialized);
            selected.branches.push_back(std::move(plans[j][choice.choices[j]]));
        }
        if(selected.nodes()>max_nodes||selected.depth()>max_depth)return {};
        // Verify the additive DP against the real executor and actual graph
        // registration before using the result even on the sample.
        if(!spend(s.bytes.size()))return {};
        try{
            auto text=spec(selected,true);auto graph=graph_from_text(text);
            auto y=sample_cache_.measure(graph,s.bytes);
            size_t charge=graph_entry_bytes(graph),b64=4*((text.size()+2)/3);
            const auto actual=y.bytes()+charge;
            const auto predicted=choice.bytes+8*arity+4+charge-b64;
            if(actual!=predicted){
                event(text+" [joint DP price mismatch]",s.bytes.size(),actual);return {};
            }
            event(text+" [joint DP exact sample]",s.bytes.size(),actual,true);
            if(full_proposal)factorized_full=std::move(*full_proposal);
            return selected;
        }catch(const Error&){return {};}
    }
    std::optional<std::string> heterogeneous(ByteView block){
        if(!enhanced()||block.size()<32u*1024||trace.probe_calls+40>=action_cap)return {};
        // The primary 24KiB prefix may miss a local structure. Use five
        // disjoint 4KiB windows with aligned physical offsets; only retain
        // one independently priced heterogeneous hypothesis.
        static constexpr size_t len=4096;
        std::array<ByteView,5> windows;std::array<size_t,5> offsets{};
        for(unsigned j=0;j<5;++j){
            offsets[j]=((block.size()-len)*j/4)&~size_t(7);
            windows[j]=block.subspan(offsets[j],len);
            trace.profile_bytes+=len;
        }
        struct Hypothesis{Proposal op;unsigned win=0;};
        std::map<std::string,Hypothesis> local;
        for(unsigned j=0;j<5;++j){
            auto found=discover(windows[j],Kind::Bytes,true);
            for(auto& p:found)if(p.arity==1&&p.op.find('.')!=std::string::npos &&
                (p.op.starts_with("stride.")||p.op.starts_with("wordplane.")||
                 p.op.starts_with("delta.")||p.op.starts_with("bitshuffle.")||p.op=="bwt.v1"||p.op=="mtf.v1")){
                local.try_emplace(p.op,Hypothesis{p,j});
                // Prefer the last (not first) matching evidence as a
                // disjoint materialization source; all windows later price it.
                local.at(p.op).win=j;
            }
        }
        if(local.empty())return {};
        unsigned saved=action_limit;action_limit=std::min<unsigned>(action_cap-4,trace.probe_calls+80);
        std::array<Plan,5> baseline;
        for(unsigned j=0;j<5;++j)baseline[j]=terminal(windows[j],true);
        // Rank candidates by actual transform+strong-terminal cost on their
        // evidence window. No type-specific fixed graph is introduced.
        struct Trial{std::string op,term;double gain;unsigned evidence;};
        std::vector<Trial> viable;
        unsigned generated=0;
        for(auto& [name,h]:local){
            if(generated++>=8)break;
            if(!spend(len))break;
            try{
                auto m=apply_cached(h.op,windows[h.win]);
                if(m.ports.size()!=1)continue;
                Plan leaf=terminal(m.ports[0].bytes,true);
                if(!rle_preprocessor_only(name+"->"+leaf.op))continue;
                double cost=m.side_bytes+leaf.estimate+4.;
                auto gain=baseline[h.win].estimate-cost;
                if(gain>=32. && gain>=.04*baseline[h.win].estimate)
                    viable.push_back({name,leaf.op,gain,h.win});
            }catch(const Error&){}
        }
        std::stable_sort(viable.begin(),viable.end(),[](auto& a,auto& b){return a.gain>b.gain;});
        double best=0;std::optional<std::string> winner;
        for(size_t k=0;k<std::min<size_t>(2,viable.size());++k){
            const auto& v=viable[k];const std::string text=v.op+"->"+v.term;
            double total_gain=0;unsigned checked=0;bool failed=false;
            for(unsigned j=0;j<5;++j){
                if(!spend(len)){failed=true;break;}
                try{
                    auto y=sample_cache_.measure(parse_chain(text),windows[j]);
                    const double cost=y.bytes()+4.;
                    total_gain+=baseline[j].estimate-cost;++checked;
                    event(text+" [heterogeneous window offset="+std::to_string(offsets[j])+"]",len,uint64_t(cost),cost<baseline[j].estimate);
                }catch(const Error&){failed=true;break;}
            }
            if(!failed&&checked==5&&total_gain>std::max(32.,best)){
                best=total_gain;
                Plan root{v.op,{{v.term,{},0.}},0.};
                auto ir=spec(root,true);
                if(full_shape_applicable(ir,block.size()))winner=std::move(ir);
            }
        }
        action_limit=saved;
        if(winner)event(*winner+" [heterogeneous five-window net gain]",5*len,uint64_t(best),true);
        return winner;
    }
    std::optional<std::string> long_context(ByteView block){
        // This is a spare-slot exploration only. Long-context transforms can
        // be misranked by 4/24KiB prefixes; do not displace existing complete
        // attempts or add a new full budget.
        constexpr size_t L=64u<<10;
        if(!enhanced()||block.size()<3*L||trace.probe_calls+36>=action_cap||
           byte_cap-trace.probe_input_bytes<2u*1024u*1024u)return {};
        std::array<size_t,3> pos{0,((block.size()-L)/2)&~size_t(7),(block.size()-L)&~size_t(7)};
        std::array<ByteView,3> windows;
        struct Signal{Proposal op;unsigned evidence=0;unsigned occurrences=0;};
        std::map<std::string,Signal> detected;
        for(unsigned j=0;j<3;++j){
            windows[j]=block.subspan(pos[j],L);trace.profile_bytes+=L;
            auto found=discover(windows[j],Kind::Bytes,true);
            // Anchor repeats over the actual larger window catch exposures
            // that a short prefix can miss. Verify exact four-byte words,
            // not hash collisions. Random uniform blocks seldom qualify.
            std::vector<uint32_t> values(65536);
            std::vector<bool> present(65536,false);
            auto w=windows[j];unsigned repeat=0;
            for(size_t i=0;i+4<=w.size();++i){
                uint32_t v=uint32_t(w[i])|uint32_t(w[i+1])<<8|uint32_t(w[i+2])<<16|uint32_t(w[i+3])<<24;
                auto ix=(v*2654435761u)>>16;
                if(present[ix]&&values[ix]==v)++repeat;
                values[ix]=v;present[ix]=true;
            }
            if(repeat*500u>=w.size())found.push_back({"bwt.v1"});
            std::set<std::string> seen;
            for(auto& p:found){
                if(p.arity!=1||!(p.op=="bwt.v1"||p.op=="mtf.v1"||
                   p.op.starts_with("stride.")||p.op.starts_with("wordplane.")||
                   p.op.starts_with("bitshuffle.")||p.op.starts_with("delta."))||
                   !seen.insert(p.op).second)continue;
                auto [it,new_op]=detected.try_emplace(p.op,Signal{p,j,0});
                ++it->second.occurrences;
                if(new_op||j==1)it->second.evidence=j;
            }
        }
        if(detected.empty())return {};
        std::vector<Signal> signals;
        for(auto& [_,s]:detected)signals.push_back(s);
        std::stable_sort(signals.begin(),signals.end(),[](auto& a,auto& b){return a.occurrences>b.occurrences;});
        // Reserve one measured primitive with long-context evidence if it
        // exists, and one other statistically frequent primitive.
        std::vector<Signal> pool;
        auto suffix=std::find_if(signals.begin(),signals.end(),[](auto& s){return s.op.op=="bwt.v1";});
        if(suffix!=signals.end())pool.push_back(*suffix);
        for(auto& x:signals)if(pool.size()<2&&(pool.empty()||x.op.op!=pool.front().op.op))pool.push_back(x);
        const auto saved=action_limit;action_limit=std::min<unsigned>(action_cap-3,trace.probe_calls+54);
        std::array<Plan,3> baseline;
        for(unsigned j=0;j<3;++j){
            baseline[j]=terminal(windows[j],true);
            if(!strong_cache.contains(sha256_hex(sha256(windows[j])))){action_limit=saved;return {};}
        }
        double best_gain=0.;std::optional<std::string> selected;
        for(const auto& signal:pool){
            unsigned j=signal.evidence;
            if(!spend(L))break;
            try{
                auto m=apply_cached(signal.op,windows[j]);
                if(m.ports.size()!=1)continue;
                auto leaf=terminal(m.ports[0].bytes,true);
                const std::string chain=signal.op.op+"->"+leaf.op;
                if(!rle_preprocessor_only(chain))continue;
                double cost_sum=0.,base_sum=0.,large_ratio=0.;unsigned positive=0;bool ok=true;
                for(unsigned k=0;k<3;++k){
                    if(!spend(L)){ok=false;break;}
                    auto y=sample_cache_.measure(parse_chain(chain),windows[k]);
                    double cost=y.bytes()+4.;
                    cost_sum+=cost;base_sum+=baseline[k].estimate;
                    if(cost+32<baseline[k].estimate)++positive;
                    if(k==j)large_ratio=cost/std::max(1.,baseline[k].estimate);
                    event(chain+" [long-window offset="+std::to_string(pos[k])+"]",L,uint64_t(cost),cost<baseline[k].estimate);
                }
                if(!ok||!positive)continue;
                bool growing=false;
                auto small=windows[j].first(16u<<10);
                if(spend(small.size())){
                    auto y=sample_cache_.measure(parse_chain(chain),small);
                    auto b=terminal(small,true);
                    double ratio=double(y.bytes()+4.)/std::max(1.,b.estimate);
                    growing=large_ratio+.015<ratio;
                    event(chain+" [long-window growth "+std::to_string(ratio)+" -> "+std::to_string(large_ratio)+"]",
                          L,uint64_t(cost_sum),growing);
                }
                double gain=base_sum-cost_sum;
                if(gain<64.&&!(growing&&cost_sum<=1.01*base_sum))continue;
                double priority=gain+(growing?32.:0.);
                if(priority>best_gain){
                    best_gain=priority;
                    auto ir=spec(Plan{signal.op.op,{{leaf.op,{},0}},0},true);
                    if(full_shape_applicable(ir,block.size()))selected=std::move(ir);
                }
            }catch(const Error&){}
        }
        action_limit=saved;
        if(selected)event(*selected+" [long-window independent proposal]",3*L,uint64_t(std::max(0.,best_gain)),true);
        return selected;
    }
    // Generic mature search: a single uniform operator lattice, no
    // format/structure gate and no table of prescribed chains.  The only
    // selection criteria are actual reversible action success on the current
    // residual and measured encoded bytes.
    std::vector<std::string> generic_proposals(ByteView block,const GraphChain& incumbent,
                                               const std::set<std::string>& measured){
        const auto profile_t0=std::chrono::steady_clock::now();
        // Proposal/beam sample budget.  v49 used 24 KiB; v50 halves it to
        // 12 KiB after a paired public-set check showed lower wall time with a
        // net quality improvement.  The disjoint 64 KiB validation window and
        // the 7 whole-block trials remain the authoritative gates, so only
        // candidate discovery is shortened.  Small blocks (<64 KiB) keep the
        // 24 KiB sample: their absolute search cost is tiny, and the smaller
        // sample was observed to miss recordcols/stride candidates on 26-41 KiB
        // inputs (fortran/cases).  This is a size budget, not a format rule.
        const size_t generic_sample = block.size()<(64u<<10)?24576u:12288u;
        size_t sample_cap=cfg_.generic_search?generic_sample:sample_size;
        if(const char* e=std::getenv("AC_GENERIC_SAMPLE_CAP")){
            const unsigned long v=std::strtoul(e,nullptr,10);
            if(v>=4096&&v<=24576)sample_cap=v;
        }
        if(sample_cap_override_)sample_cap=sample_cap_override_;
        size_t sample_offset=0;
        if(sample_offset_override_){
            sample_offset=std::min(sample_offset_override_,block.size());
        }
        size_t n=std::min(sample_cap,block.size()-sample_offset);
        if(sample_offset>0||n!=block.size()){
            bool textlike=std::none_of(block.begin()+sample_offset,block.begin()+sample_offset+n,
                [](auto c){return c<9||(c>13&&c<32);});
            auto e=n;
            if(textlike)while(e>n*3/4&&block[sample_offset+e-1]!='\n')--e;
            if(textlike&&e>n*3/4)n=e;else n-=n%8;
        }
        trace.profile_bytes=n;
        Stream s{Kind::Bytes,Bytes(block.begin()+sample_offset,block.begin()+sample_offset+n)};
        for(auto& p:discover_lag_windows(block))extra_actions.insert(p.op);
        auto raw=terminal(s.bytes,true);
        double target=raw.estimate;
        if(incumbent.size()>1&&spend(n)){
            try{
                auto v=sample_cache_.measure(incumbent,s.bytes);
                target=std::min(target,double(v.bytes()));
            }catch(const Error&){}
        }
        event("root [generic strong sample baseline "+raw.op+"]",n,uint64_t(target));
        // Incompressible sample: all strong terminals are larger than Store
        // and no distributed lag evidence exists.  Running a 1000-action
        // beam would only churn candidates for a Store result; stop at the
        // sample evidence instead.  This is the same generic gate for any
        // high-entropy or already-compressed block, not a file-type check.
        if(raw.estimate>=double(n)*0.985&&extra_actions.empty()){
            event("root [generic incompressible-sample early stop]",n,uint64_t(raw.estimate),true);
            return {};
        }
        // Reserve a bounded tail of the same budget for terminal tuning.
        const unsigned previous_limit=action_limit;
        unsigned root_budget=cfg_.generic_search
            ?(cfg_.dynamic_quality?1400u:1000u):unsigned(action_cap-600);
        if(const char* e=std::getenv("AC_GENERIC_ROOT_BUDGET")){
            const unsigned long v=std::strtoul(e,nullptr,10);
            if(v>=200&&v<=1400)root_budget=unsigned(v);
        }
        action_limit=std::min<unsigned>(root_budget,previous_limit);
        auto best=run_search(s,max_depth,48,"input");
        action_limit=previous_limit;
        const auto profile_t1=std::chrono::steady_clock::now();
        if(!best.branches.empty())root_alts.push_back(best);
        struct Pick{std::string text;double cost=0;std::string root;bool alt=false;};
        std::vector<Pick> picks;
        // Some reversible operators need a complete document (their strict
        // parser rejects a truncated prefix).  Probe those on the whole block
        // and let one generic sub-search inspect their actual residual.  This
        // is capability metadata of an operator, not a format detector: no
        // file type, name or tag is inspected, and every result still goes
        // through full-block bytes and inverse validation below.
        if(block.size()>=(4u<<10)&&block.size()<=(16u<<20)){
            auto trim=[&](Bytes& bytes){
                size_t count=std::min(sample_cap,bytes.size());
                if(count<bytes.size()){
                    bool textlike=std::none_of(bytes.begin(),bytes.begin()+count,[](auto c){return c<9||(c>13&&c<32);});
                    if(textlike){
                        auto e=count;while(e>count*3/4&&bytes[e-1]!='\n')--e;
                        if(e>count*3/4)count=e;
                    }else count-=count%8;
                }
                bytes.resize(count);
            };
            // Whole documents, not broken XML/record fragments: parse first,
            // then independently estimate each materialized port including its
            // dictionary, length, order and value bytes. No output is accepted
            // before an actual complete encode and inverse check.
            if(!sample_cap_override_){
                std::set<std::pair<std::string,unsigned>> opened;
                openstruct::Session open_session(block);
                // A small bounded extra topology search shares the SAME
                // proposal action budget. It consumes actual parser ports
                // (not a synthetic file-template), with no new wire format.
                const unsigned pool_begin=trace.probe_calls;
                unsigned pooled_count=0;
                auto offer_pooled=[&](const Proposal& a,const Materialized& m){
                    using Group=std::vector<unsigned>;
                    const auto k=unsigned(m.ports.size());
                    if(k<3||k>8||pooled_count>=12||trace.probe_calls-pool_begin>=72||
                       trace.probe_calls+72>=action_cap)return;
                    std::array<std::array<double,256>,8> hist{};
                    std::array<size_t,8> lengths{};
                    for(unsigned i=0;i<k;++i){
                        const auto& port=m.ports[i];
                        if(port.kind!=Kind::Bytes)return;
                        lengths[i]=port.bytes.size();
                        const size_t sample=std::min<size_t>(2048,lengths[i]);
                        for(size_t j=0;j<sample;++j)hist[i][port.bytes[j]]+=1./sample;
                    }
                    // Hierarchical clustering over prefix byte distributions
                    // with tiny-port bias: merge candidates are data-derived,
                    // not a fixed split of schema or known field numbers.
                    auto distance=[&](const Group& x,const Group& y){
                        std::array<double,256> a{},b{};size_t nx=0,ny=0;
                        for(auto i:x){nx+=lengths[i];for(unsigned c=0;c<256;++c)a[c]+=hist[i][c]*lengths[i];}
                        for(auto i:y){ny+=lengths[i];for(unsigned c=0;c<256;++c)b[c]+=hist[i][c]*lengths[i];}
                        double d=0;
                        for(unsigned c=0;c<256;++c)d+=std::abs(a[c]/std::max<size_t>(1,nx)-b[c]/std::max<size_t>(1,ny));
                        return d*double(std::min(nx,ny)+128)/double(std::max(nx,ny)+128);
                    };
                    std::vector<Group> groups;
                    Group all;
                    for(unsigned i=0;i<k;++i){groups.push_back({i});all.push_back(i);}
                    while(groups.size()>2){
                        double best=std::numeric_limits<double>::infinity();
                        size_t l=0,r=1;
                        for(size_t i=0;i<groups.size();++i)for(size_t j=i+1;j<groups.size();++j){
                            const double d=distance(groups[i],groups[j]);
                            if(d<best){best=d;l=i;r=j;}
                        }
                        groups[l].insert(groups[l].end(),groups[r].begin(),groups[r].end());
                        std::sort(groups[l].begin(),groups[l].end());
                        groups.erase(groups.begin()+r);
                    }
                    auto emit=[&](const std::vector<Group>& partition){
                        if(pooled_count>=12||trace.probe_calls-pool_begin>=72||trace.probe_calls+24>=action_cap)return;
                        std::string ir="in:"+a.op+":";
                        for(unsigned i=0;i<k;++i)ir+=(i?"+s":"s")+std::to_string(i);
                        double estimate=m.side_bytes;
                        for(unsigned g=0;g<partition.size();++g){
                            const auto& group=partition[g];std::string input;
                            size_t length=0;for(unsigned i:group){
                                input+=(input.empty()?"s":"+s")+std::to_string(i);
                                length+=lengths[i];
                            }
                            Bytes sample;
                            // Allocate a deterministic fair share of the
                            // 4KiB pooled probe to each actual lane, up to
                            // a minimum presence. Remains an estimate;
                            // final archive price always uses the native DAG.
                            for(unsigned i:group){
                                const auto& bytes=m.ports[i].bytes;
                                const auto share=std::min<size_t>(bytes.size(),
                                     std::max<size_t>(64,4096*bytes.size()/std::max<size_t>(1,length)));
                                sample.insert(sample.end(),bytes.begin(),bytes.begin()+share);
                            }
                            if(group.size()>1){
                                auto mid="j"+std::to_string(g);
                                ir+="|"+input+":join:"+mid;
                                input=std::move(mid);estimate+=8*group.size();
                            }
                            auto leaf=terminal(sample,true);
                            estimate+=leaf.estimate*(sample.empty()?1.0:double(length)/sample.size());
                            ir+="|"+input+":"+leaf.op+":"+(partition.size()==1?"out":"t"+std::to_string(g));
                        }
                        if(partition.size()>1){
                            ir+="|";
                            for(unsigned g=0;g<partition.size();++g)ir+=(g?"+t":"t")+std::to_string(g);
                            ir+=":join:out";estimate+=8*partition.size();
                        }
                        auto graph=graph_from_text(ir);
                        estimate+=graph_entry_bytes(graph);
                        picks.push_back({ir,estimate*double(n)/block.size(),a.op+"/pooled"});
                        ++pooled_count;
                        event(ir+" [whole-document pooled ports]",block.size(),uint64_t(estimate),true);
                    };
                    emit({all});
                    emit(groups);
                };

                for(const auto& a:discover_uniform(s.bytes,Kind::Bytes)){
                    if(!openstruct::node(a.op)||!opened.emplace(a.op,a.arity).second)continue;
                    if(!spend(block.size()))break;
                    try{
                        // Reuse the same complete-document parser product;
                        // retain the original conservative spend() charge so
                        // stage6 candidate budget/admission stays identical.
                        Materialized m;
                        auto ports=open_session.ports(a.op,a.arity);
                        for(auto& port:ports)m.ports.push_back({Kind::Bytes,std::move(port)});
                        auto& widths=known_port_widths[{a.op,a.arity}];widths.clear();
                        for(auto& port:m.ports)widths.push_back(port.bytes.size());
                        Plan tree{a.op,{},0};double estimate=0;
                        for(auto& port:m.ports){
                            const size_t length=port.bytes.size(),w=std::min<size_t>(length,4096);
                            auto leaf=terminal(ByteView(port.bytes).first(w),true);
                            estimate+=leaf.estimate*(w?double(length)/w:1.0);
                            tree.branches.push_back(std::move(leaf));
                        }
                        auto ir=spec(tree,true);
                        auto g=graph_from_text(ir);
                        estimate+=graph_entry_bytes(g)+m.side_bytes;
                        tree.estimate=estimate*double(n)/block.size();
                        picks.push_back({std::move(ir),tree.estimate,a.op});
                        event(a.op+" [whole-document open ports]",block.size(),uint64_t(estimate),true);
                        offer_pooled(a,m);
                    }catch(const Error&){}
                }
                if(!opened.empty())event("parser scans="+std::to_string(open_session.scans())+
                    " cache_hits="+std::to_string(open_session.hits())+
                    " retained_peak="+std::to_string(open_session.peak_bytes())+
                    " [whole-document parse cache]",block.size(),open_session.peak_bytes(),true);
            }
            for(const char* op:{"jsonarray.v1","jsonarray.v2","jsoncols.v1",
                                "jsonorder.v1","jsonorder.v2","jsonorder.v3",
                                "recordcols.v1","xmill.v1","pagereorder.v1","wrt.v1"}){
                if(trace.probe_calls+32>=action_cap)break;
                try{
                    // If the operator already succeeds on the prefix sample,
                    // the ordinary search has seen it; only operators whose
                    // complete-input contract rejects a truncated prefix are
                    // retried on the whole block.  This is operator metadata,
                    // not a file-type or tag dispatch.
                    bool sample_ok=false;
                    try{
                        auto probe=apply_cached({op,1},s.bytes);
                        sample_ok=!probe.ports.empty()&&!probe.ports[0].bytes.empty();
                    }catch(const Error&){}
                    if(sample_ok)continue;
                    auto m=apply({op},block);
                    if(m.ports.size()!=1||m.ports[0].bytes.empty())continue;
                    Bytes residual=std::move(m.ports[0].bytes);
                    const size_t residual_size=residual.size();
                    trim(residual);
                    Stream sub{Kind::Bytes,std::move(residual)};
                    trace.profile_bytes+=block.size();
                    const unsigned saved=action_limit;
                    action_limit=std::min<unsigned>(action_cap-32,trace.probe_calls+450);
                    auto part=run_search(sub,max_depth-1,32,std::string("whole/")+op);
                    action_limit=saved;
                    auto tuned=tune(part,sub);
                    Plan wrapped{op,{tuned},0};
                    wrapped.estimate=tuned.estimate+
                        double(m.side_bytes)*double(sub.bytes.size())/std::max<size_t>(1,residual_size)+8;
                    auto text=spec(wrapped,true);
                    if(rle_preprocessor_only(text)&&full_shape_applicable(text,block.size()))
                        picks.push_back({std::move(text),wrapped.estimate,
                            std::string(op).substr(0,std::string(op).find('.'))});
                    event(std::string(op)+" [whole-document operator applied]",block.size(),uint64_t(wrapped.estimate),true);
                }catch(const Error&){}
            }
        }
        const auto profile_t2=std::chrono::steady_clock::now();
        std::stable_sort(root_alts.begin(),root_alts.end(),[](const Plan& a,const Plan& b){
            return a.estimate<b.estimate;
        });
        if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
            for(size_t i=0;i<root_alts.size();++i)
                std::fprintf(stderr,"ALTS %zu %.0f %s\n",i,root_alts[i].estimate,spec(root_alts[i],true).c_str());
        unsigned count=0;
        auto family=[](const std::string& text){
            auto a=text.find(':');
            if(a==std::string::npos)return text;
            auto b=text.find_first_of(".(",a+1);
            return text.substr(a+1,b==std::string::npos?std::string::npos:b-a-1);
        };

        std::set<std::string> tuned_families;
        for(auto& p:root_alts){
            const bool new_family=tuned_families.insert(topology_key(spec(p,true))).second;
            if(count>=16&&!new_family)continue;
            if(count>=48)break;
            if(p.branches.empty())continue;
            auto tuned=tune(p,s);
            auto text=spec(tuned,true);
            if(!rle_preprocessor_only(text)||!full_shape_applicable(text,block.size()))continue;
            if(tuned.estimate+1<p.estimate)
                event(p.op+" [generic leaves reranked]",n,uint64_t(tuned.estimate),true);
            if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
                std::fprintf(stderr,"PICK %.0f %s\n",tuned.estimate,text.c_str());
            picks.push_back({text,tuned.estimate,family(text)});
            ++count;
        }
        // Also price every single reversible action on the root residual with
        // strong terminals.  This is the generic one-step baseline of the
        // operator lattice: an operator whose one-step gain is masked by a
        // poor multi-step proxy still receives one bounded whole-block trial.
        // It is uniform across all applicable operators, not a format route.
        auto geometric_action=[](const std::string& op){
            return op=="split"||op=="u32"||op=="numbers"||op=="pack32"||
                op=="delta32"||op=="zigzag"||op=="csv"||op=="tsv"||op=="ssv"||
                op.rfind("stride.",0)==0||op.rfind("wordplane.",0)==0||
                op.rfind("delta.",0)==0||op.rfind("bitshuffle.",0)==0;
        };
        struct GeoRoot{double cost=0;Proposal action;};
        std::vector<GeoRoot> geo_roots;
        for(const auto& p:propose(s)){
            try{
                auto m=p.arity==1?apply_cached(p,s.bytes):ac::dynamic::apply(p,s.bytes);
                if(m.ports.empty()||m.ports.size()!=p.arity)continue;
                Plan q{p.op,{},double(m.side_bytes+3+2*p.arity)};
                bool ok=true;
                for(auto& port:m.ports){
                    if(port.bytes.empty()){ok=false;break;}
                    auto b=fallback(port,true);
                    q.estimate+=b.estimate;
                    q.branches.push_back(std::move(b));
                }
                if(!ok)continue;
                auto text=spec(q,true);
                if(!rle_preprocessor_only(text)||!full_shape_applicable(text,block.size()))continue;
                picks.push_back({text,q.estimate,family(text)});
                if(p.arity==1&&q.branches.size()==1&&q.branches[0].branches.empty()&&
                   geometric_action(p.op)&&q.estimate<raw.estimate){
                    auto it=std::find_if(geo_roots.begin(),geo_roots.end(),[&](const GeoRoot& g){return g.action.op==p.op;});
                    if(it==geo_roots.end())geo_roots.push_back({q.estimate,p});
                    else if(q.estimate<it->cost)it->cost=q.estimate;
                }
                if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
                    std::fprintf(stderr,"ONE %.0f %s\n",q.estimate,text.c_str());
                // Terminal choice on a prefix can reverse on the full block
                // (stride13: prefix proxy favours CM, full data favours LZMA2).
                // Offer both generic strong terminals for every one-step
                // unary candidate; validation on the disjoint window, not a
                // format rule, picks between them.
                if(p.arity==1&&q.branches.size()==1&&q.branches[0].branches.empty()){
                    const auto chosen=q.branches[0].op;
                    for(const char* alt:{"cm.v1","lzma2.xz.v1(level=6,extreme=0)",
                                          "zstd.v1(level=3)"}){
                        if(chosen==alt)continue;
                        double cost=0;
                        try{cost=sample_cache_.measure(parse_chain(alt),m.ports[0].bytes).bytes();}
                        catch(const Error&){continue;}
                        Plan variant=q;
                        variant.estimate=q.estimate-q.branches[0].estimate+cost+4;
                        variant.branches[0]=Plan{alt,{},cost};
                        auto variant_text=spec(variant,true);
                        if(!rle_preprocessor_only(variant_text)||!full_shape_applicable(variant_text,block.size()))continue;
                        picks.push_back({std::move(variant_text),variant.estimate,family(text),true});
                    }
                }
            }catch(const Error&){}
        }
        const auto profile_t3=std::chrono::steady_clock::now();
        // A shallow generic beam is weak at discovering a long arithmetic
        // chain: an intermediate residual can look worse under the fallback
        // proxy and be pruned before the later split/conditional primitives
        // pay off.  Give the few geometry operators whose one-step sample is
        // already promising their own small geometry-only beam.  This is a
        // uniform second-chance budget over numeric residual actions, not a
        // format route or a named pipeline.
        std::stable_sort(geo_roots.begin(),geo_roots.end(),[](const GeoRoot& a,const GeoRoot& b){return a.cost<b.cost;});
        if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
            for(const auto& g:geo_roots)std::fprintf(stderr,"GEO %.0f %s\n",g.cost,g.action.op.c_str());
        unsigned refined=0;
        for(const auto& g:geo_roots){
            if(refined>=3||trace.probe_calls+220>=action_cap)break;
            const unsigned saved=action_limit;
            set_geometric_only(true);
            bool ok=false;
            try{
                auto m=apply_cached(g.action,s.bytes);
                if(m.ports.size()!=1||m.ports[0].bytes.empty())throw Error("geometry root invalid");
                Stream child{Kind::Bytes,m.ports[0].bytes};
                action_limit=std::min<unsigned>(action_cap-32,trace.probe_calls+220);
                auto part=run_search(child,max_depth-1,16,std::string("refine/")+g.action.op);
                set_geometric_only(false);
                action_limit=saved;
                auto tuned=tune(part,child);
                Plan wrapped{g.action.op,{tuned},tuned.estimate+double(m.side_bytes)+3};
                auto text=spec(wrapped,true);
                if(rle_preprocessor_only(text)&&full_shape_applicable(text,block.size())){
                    picks.push_back({text,wrapped.estimate,family(text)});
                    if(std::getenv("AC_GENERIC_DEBUG"))
                        std::fprintf(stderr,"REFINE %.0f %s\n",wrapped.estimate,text.c_str());
                    ++refined;
                    ok=true;
                }
                if(&g==&geo_roots.front()&&ok){
                    bool changed=false;
                    auto polished=polish_leaves(tuned,child,changed);
                    if(changed){
                        polished=tune(polished,child);
                        Plan pw{g.action.op,{std::move(polished)},0};
                        pw.estimate=pw.branches[0].estimate+double(m.side_bytes)+3;
                        auto pt=spec(pw,true);
                        if(rle_preprocessor_only(pt)&&full_shape_applicable(pt,block.size())){
                            picks.push_back({pt,pw.estimate,family(pt)});
                            if(std::getenv("AC_GENERIC_DEBUG"))
                                std::fprintf(stderr,"POLISH %.0f %s\n",pw.estimate,pt.c_str());
                        }
                    }
                }
            }catch(const Error&){set_geometric_only(false);}
            set_geometric_only(false);
            action_limit=saved;
            (void)ok;
        }
        const auto profile_t4=std::chrono::steady_clock::now();
        // A generic mature terminal is always a legal one-node graph.  Keep
        // the measured sample prices of the fixed generic terminal portfolio.
        auto plain_cost=[&](const char* name){
            try{return double(sample_cache_.measure(parse_chain(name),s.bytes).bytes()+4.);}
            catch(const Error&){return double(raw.estimate);}
        };
        picks.push_back({"cm.v1",plain_cost("cm.v1"),"cm"});
        picks.push_back({"lzma2.xz.v1(level=6,extreme=0)",plain_cost("lzma2.xz.v1(level=6,extreme=0)"),"lzma2"});
        picks.push_back({"zstd.v1(level=3)",plain_cost("zstd.v1(level=3)"),"zstd"});
        // v63: also offer the strongest liblzma preset (level 9 extreme) as
        // its own generic terminal candidate.  It is not format-specific.
        picks.push_back({"lzma2.xz.v1(level=9,extreme=1)",plain_cost("lzma2.xz.v1(level=9,extreme=1)"),"lzma2"});
        const char* alt=std::getenv("AC_EXP_TERM_ALT");
        if(!alt||std::string(alt)!="0"){
            // v69: every complete generic backend participates as a plain
            // terminal hypothesis (fast CM, LZ77H, LZ77+rANS).  cm.v1 is
            // work-capped above 8 MiB while cm.v2 is not; cm.v2 wins the
            // 9.8 MiB flights-200k block by 131 KiB.  `AC_EXP_TERM_ALT=0`
            // restores the v66 terminal set.
            picks.push_back({"lzrans.v2",plain_cost("lzrans.v2"),"lzrans"});
            picks.push_back({"lzrans.v1",plain_cost("lzrans.v1"),"lzrans"});
            picks.push_back({"lz77h.v1",plain_cost("lz77h.v1"),"lz77h"});
            picks.push_back({"cm.v2",plain_cost("cm.v2"),"cm"});
        }
        std::stable_sort(picks.begin(),picks.end(),[](const Pick& a,const Pick& b){
            return a.cost<b.cost;
        });
        // Deterministic terminal coverage experiment (v60).  A prefix-ranked
        // plan fixes the terminal on every leaf; a different terminal can win
        // on the full block (wrt->recordcols->lzma2, or one leaf of a split
        // tree).  Emit one-leaf terminal substitutions for the strongest
        // sample-ranked plans and price them on the same prefix sample.  This
        // is a candidate-generation expansion, not a format route.
        const char* term_variants_env=std::getenv("AC_EXP_TERM_VARIANTS");
        if(!term_variants_env||std::string(term_variants_env)!="0"){
            unsigned keep=48u,max_var=160u,max_terms=8u;
            if(const char* e=std::getenv("AC_EXP_TERM_TOP")){
                const unsigned long v=std::strtoul(e,nullptr,10);if(v>=1&&v<=48)keep=unsigned(v);
            }
            if(const char* e=std::getenv("AC_EXP_TERM_MAXVAR")){
                const unsigned long v=std::strtoul(e,nullptr,10);if(v>=1&&v<=256)max_var=unsigned(v);
            }
            std::vector<const char*> terms{{"cm.v1","lzma2.xz.v1(level=6,extreme=0)","zstd.v1(level=3)"}};
            const char* extra_env=std::getenv("AC_EXP_TERM_EXTRA");
            if(!extra_env||std::string(extra_env)!="0"){
                terms.push_back("zstd.v1(level=19)");
                terms.push_back("lzma2.xz.v1(level=9,extreme=0)");
                terms.push_back("lzma2.xz.v1(level=9,extreme=1)");
            }
            std::vector<std::string> seeds;
            std::set<std::string> generated;
            for(const auto& x:picks)generated.insert(x.text);
            for(const auto& x:picks){
                if(seeds.size()>=keep)break;
                if(std::find(seeds.begin(),seeds.end(),x.text)==seeds.end())seeds.push_back(x.text);
            }
            unsigned made=0;
            for(const auto& seed:seeds){
                if(made>=max_var)break;
                for(const char* oldt:terms){
                    if(made>=max_var)break;
                    const std::string os(oldt);size_t pos=0;unsigned seen_terms=0;
                    while((pos=seed.find(os,pos))!=std::string::npos){
                        if(seen_terms>=max_terms)break;
                        for(const char* newt:terms){
                            if(made>=max_var)break;
                            if(os==newt)continue;
                            std::string variant=seed.substr(0,pos)+newt+seed.substr(pos+os.size());
                            if(variant==seed||!generated.insert(variant).second)continue;
                            try{
                                auto g=graph_from_text(variant);
                                if(!rle_preprocessor_only(variant)||!full_shape_applicable(variant,block.size()))continue;
                                if(!spend(n)){made=max_var;break;}
                                auto y=sample_cache_.measure(g,s.bytes);
                                double cost=double(y.bytes())+double(graph_entry_bytes(g));
                                auto variant_family=family(variant);
                                picks.push_back({std::move(variant),cost,std::move(variant_family),true});
                                ++made;
                            }catch(const Error&){}
                        }
                        pos+=os.size();++seen_terms;
                    }
                }
            }
            if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
                std::fprintf(stderr,"TERMVAR generated=%u picks=%zu\n",made,picks.size());
            std::stable_sort(picks.begin(),picks.end(),[](const Pick& a,const Pick& b){
                return a.cost<b.cost;
            });
        }
        generic_sample_cost.clear();
        for(const auto& x:picks)generic_sample_cost.try_emplace(x.text,x.cost);
        if(cfg_.generic_search&&std::getenv("AC_GENERIC_DEBUG"))
            for(size_t i=0;i<picks.size();++i)
                std::fprintf(stderr,"PICKI %zu %.0f %s %d %s\n",i,picks[i].cost,picks[i].root.c_str(),
                    (int)picks[i].alt,picks[i].text.substr(0,140).c_str());
        std::vector<std::string> out;
        auto push=[&](const std::string& text){
            if(text.empty()||!rle_preprocessor_only(text)||!full_shape_applicable(text,block.size()))return;
            if(std::find(out.begin(),out.end(),text)==out.end())out.push_back(text);
        };
        size_t pool_limit=cfg_.generic_search?256:size_t(full_cap+4);
        if(cfg_.generic_search)
            if(const char* e=std::getenv("AC_EXP_POOL")){
                const unsigned long v=std::strtoul(e,nullptr,10);
                if(v>=48&&v<=256)pool_limit=size_t(v);
            }
        // The best generic search result first.  The plain mature terminals
        // follow immediately so a prefix-rank reversal still gets a real
        // whole-block trial.  Then prefer one finalist from each distinct
        // first-operator family: a global sample loss must not erase every
        // structurally different hypothesis from the bounded full-trial set.
        if(!picks.empty())push(picks.front().text);
        push("cm.v1");
        push("lzma2.xz.v1(level=6,extreme=0)");
        // Compete by full ordered topology, not only by the first operator.
        std::set<std::string> shapes;
        for(const auto& x:picks){
            if(out.size()>=pool_limit)break;
            if(shapes.insert(topology_key(x.text)).second)push(x.text);
        }
        std::map<std::string,unsigned> family_count;
        if(!picks.empty()&&!out.empty())family_count[picks.front().root]=1;
        for(auto& x:picks){
            if(out.size()>=pool_limit)break;
            if(family_count[x.root]>=1)continue;
            const size_t before=out.size();push(x.text);
            if(out.size()>before)family_count[x.root]=1;
        }
        // Keep up to four terminal/topology variants per first-operator
        // family.  A single prefix-favoured terminal must not evict the
        // alternative that wins on the full block (e.g. BWT LZMA vs CM).
        for(auto& x:picks){
            if(out.size()>=pool_limit)break;
            if(family_count[x.root]>=4)continue;
            const size_t before=out.size();push(x.text);
            if(out.size()>before)++family_count[x.root];
        }
        for(size_t i=1;i<picks.size()&&out.size()<pool_limit;++i)push(picks[i].text);
        for(auto& x:picks)if(out.size()<pool_limit)push(x.text);
        const auto profile_t5=std::chrono::steady_clock::now();
        if(cfg_.generic_search && std::getenv("AC_GENERIC_TIMING")){
            auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
            std::fprintf(stderr,"PROPOSAL_TIMING prep=%.0f whole=%.0f one=%.0f geo=%.0f tune=%.0f\n",
                ms(profile_t0,profile_t1),ms(profile_t1,profile_t2),ms(profile_t2,profile_t3),
                ms(profile_t3,profile_t4),ms(profile_t4,profile_t5));
        }
        return out;
    }
    std::vector<std::string> proposals(ByteView block,const GraphChain& incumbent,
                                        const std::set<std::string>& measured){
        if(cfg_.generic_search)return generic_proposals(block,incumbent,measured);
        size_t n=std::min(sample_size,block.size());
        // Keep a prefix of complete physical lines where possible. Validation
        // uses a disjoint later window, then the full input is authoritative.
        if(n!=block.size()){
            bool textlike=std::none_of(block.begin(),block.begin()+n,[](auto c){return c<9||(c>13&&c<32);});
            auto e=n;if(textlike)while(e>n*3/4&&block[e-1]!='\n')--e;
            if(textlike&&e>n*3/4)n=e;else n-=n%8;
        }
        trace.profile_bytes=n;
        Stream s{Kind::Bytes,Bytes(block.begin(),block.begin()+n)};
        struct Alt{Plan p;double bytes;};
        std::vector<Alt> ranked;
        auto emit=[&](Plan p,double estimate){
            auto ir=spec(p,enhanced());
            if(!rle_preprocessor_only(ir))return;
            for(auto& x:ranked)if(spec(x.p,enhanced())==ir)return;
            auto charge=double(ir.size()*4/3+32)*n/block.size();
            ranked.push_back({std::move(p),estimate+charge});
        };
        const auto op=container::detect(block);
        const bool token_candidate=cfg_.dynamic_deflate &&
            CodecRegistry::instance().find("deflatetokens.v1") && tokenflate::detect(block);
        if(op.empty()&&!token_candidate&&!enhanced()&&propose(s).empty()){
            event("input [no structural evidence]",std::min<size_t>(4096,n));return {};
        }
        // Complete DEFLATE unit normalization cannot parse an arbitrary
        // prefix. Execute one bounded forward transform, then rediscover
        // legal operations on its actual residual. The component has its
        // own expansion caps and no speculative archive extraction.
        std::optional<std::string> structural_trial;
        if(token_candidate){
            action_limit=stage(70);
            try{
                check_deadline(cfg_.deadline);
                auto m=ac::dynamic::apply({"deflatetokens.v1"},block);
                if(m.ports.size()!=1||m.ports[0].bytes.empty()||m.ports[0].bytes.size()>tokenflate::norm_cap)
                    fail("invalid DEFLATE normalization");
                auto& normalized=m.ports[0].bytes;
                const size_t size=normalized.size();trace.profile_bytes+=block.size();
                // Distributed residual bytes, not the original compressed
                // input: a token container can have multiple nonuniform
                // sections, so a prefix alone is especially misleading.
                Bytes representative;
                if(size<=sample_size)representative=normalized;
                else for(unsigned k=0;k<3;++k){
                    const size_t len=sample_size/3;
                    const size_t at=(size-len)*k/2;
                    representative.insert(representative.end(),normalized.begin()+at,normalized.begin()+at+len);
                }
                Stream residue{Kind::Bytes,std::move(representative)};
                const double factor=double(size)/residue.bytes.size()*n/block.size();
                auto raw=terminal(residue.bytes,true);
                auto nested=run_search(residue,max_depth-1,36,"token-residual");
                auto tuned=tune(nested,residue);
                auto actual_estimate=[&](const Plan& p){return p.estimate*factor+double(m.side_bytes)*n/block.size()+8.;};
                auto direct_est=actual_estimate(raw);
                Plan direct{"deflatetokens.v1",{std::move(raw)},direct_est};
                auto nested_est=actual_estimate(tuned);
                Plan multi{"deflatetokens.v1",{std::move(tuned)},nested_est};
                const bool legal_multi=multi.nodes()<=max_nodes && multi.depth()<=max_depth &&
                    !multi.branches.front().branches.empty() && rle_preprocessor_only(spec(multi,true));
                structural_trial=spec(legal_multi&&nested_est+1<direct_est?multi:direct,enhanced());
                emit(direct,direct_est);
                if(legal_multi)emit(multi,nested_est);
                event("deflatetokens.v1 [complete normalization; residual reanalysis]",size,
                      uint64_t(std::min(nested_est,direct_est)),true);
            }catch(const Error&){event("deflatetokens.v1 [complete parse rejected]",block.size());}
            check_deadline(cfg_.deadline);
        }
        // A prefix of a ZIP or PNG is normally not a valid container at all.
        // Parse the real directory/trailer once within a separate hard 4 MiB
        // evidence budget. This only separates byte spans; no member inflation.
        // Each resulting port gets its own proportional sample and reanalysis.
        if(!op.empty() && block.size()>n && block.size()<=(4u<<20)){
            action_limit=stage(55);
            try{
                trace.profile_bytes+=block.size();
                auto m=ac::dynamic::apply({op,2},block);
                Plan built{op,{},0};
                for(unsigned j=0;j<2;++j){
                    auto len=m.ports[j].bytes.size();if(!len)fail("empty container lane");
                    auto take=std::min(len,std::max(size_t(2048),n*len/block.size()));
                    m.ports[j].bytes.resize(take);
                    auto part=run_search(m.ports[j],max_depth-1,18,"container#"+std::to_string(j));
                    auto opt=tune(part,m.ports[j]);
                    built.estimate+=opt.estimate*double(len)/take*n/block.size();
                    built.branches.push_back(std::move(opt));
                }
                event("input/"+op+" [complete bounded index]",block.size(),uint64_t(built.estimate),true);
                const double estimated=built.estimate;emit(std::move(built),estimated);
            }catch(const Error&){event("input/"+op+" [incomplete index]",block.size());}
        }
        // Keep search and terminal refinement within one globally shared cap.
        action_limit=enhanced()?std::max<unsigned>(trace.probe_calls,160):stage(96);
        auto best=run_search(s,max_depth,48,"input");
        if(!best.branches.empty())root_alts.push_back(best);
        std::stable_sort(root_alts.begin(),root_alts.end(),[&](auto& a,auto& b){
            return priority(s,a,a.estimate)<priority(s,b,b.estimate);
        });
        if(cfg_.dynamic_model&&!best.branches.empty())root_alts.insert(root_alts.begin(),best);
        if(ranked.empty()&&root_alts.empty()&&!enhanced())return {};
        if(enhanced())action_limit=std::max<unsigned>(trace.probe_calls,320);
        const auto raw=terminal(s.bytes,true);
        double target=raw.estimate;
        // Compare estimated costs against the actual incumbent's sample, not
        // just a fast generic coder; some incumbents already transform bytes.
        if(incumbent.size()>1&&spend(n)){
            try{auto v=sample_cache_.measure(incumbent,s.bytes);
                target=std::min(target,double(v.bytes()));
            }catch(const Error&){}
        }
        event("root [strong sample baseline "+raw.op+"]",n,uint64_t(target));
        if(enhanced())emit(raw,raw.estimate);
        if(enhanced() && trace.probe_calls+16<action_limit){
            auto split_candidate=std::find_if(root_alts.begin(),root_alts.end(),[](auto& p){
                return (p.op=="split"||p.op=="csv"||p.op=="tsv"||p.op=="ssv"||openstruct::node(p.op))&&p.branches.size()>1&&p.branches.size()<=8;
            });
            if(split_candidate!=root_alts.end())try{
                if(auto joint=joint_sample(s,*split_candidate))emit(*joint,joint->estimate);
            }catch(const Error&){}
        }
        std::set<std::string> seen_roots,seen_plans;
        unsigned count=0;
        for(auto& p:root_alts){
            const unsigned shortlist=cfg_.dynamic_quality?5u:3u;
            if(count>=shortlist || p.branches.empty())continue;
            if(cfg_.dynamic_beam){
                if(!seen_plans.insert(spec(p)).second)continue;
                // Keep a distinct root slot for exploration, while allowing
                // different deeper paths sharing the same first action.
                if(count==1&&seen_roots.contains(p.op)&&
                   std::any_of(root_alts.begin(),root_alts.end(),[&](auto& q){return q.op!=p.op&&q.estimate<=p.estimate*1.04;}))continue;
                seen_roots.insert(p.op);
            }else if(!seen_roots.insert(p.op).second)continue;
            // Keep a bounded number of distinct topologies that survived the
            // cheap coder. Raw and each finalist then get actual mature probes.
            if(p.estimate>fallback(s).estimate*1.45+64)continue;
            action_limit=std::min<unsigned>(action_cap-4,trace.probe_calls+
                std::max<unsigned>(9,(action_cap-4-trace.probe_calls)/(shortlist-count)));
            ++count;
            auto tuned=tune(p,s);
            emit(tuned,tuned.estimate);
            if(tuned.estimate+1<p.estimate)event(p.op+" [strong leaves reranked]",n,uint64_t(tuned.estimate),true);
        }
        // Retain a cheap distinct terminalization only if there is no other
        // candidate topology. A graph can lose a probe yet beat its incumbent
        // on full frames; allow near ties into the final safeguarded round.
        if(ranked.size()==1 && !best.branches.empty())emit(best,best.estimate);
        std::stable_sort(ranked.begin(),ranked.end(),[](auto& a,auto& b){return a.bytes<b.bytes;});
        // Preserve the sample winner as first trial; the learned score may
        // rerank the remaining alternatives, never evict the best measured one.
        if(cfg_.dynamic_model && ranked.size()>2){
            std::stable_sort(ranked.begin()+1,ranked.end(),[&](auto& a,auto& b){
                return priority(s,a.p,a.bytes)<priority(s,b.p,b.bytes);
            });
        }
        // Only widen to heterogeneous windows when the prefix shortlist has
        // weak structural evidence. This protects already promising multi-flow
        // search from spending its final budget on irrelevant local probes.
        std::optional<std::string> hetero_trial;
        if(enhanced() && !token_candidate &&
           std::none_of(ranked.begin(),ranked.end(),[&](auto& a){
               return !a.p.branches.empty() && a.bytes<target*.98 &&
                      full_shape_applicable(spec(a.p,true),block.size());
           }))hetero_trial=heterogeneous(block);
        action_limit=action_cap;
        std::vector<std::string> out;
        const unsigned list_limit=full_cap+4; // invalid/duplicate candidates do not consume a physical encoding slot
        auto push_full=[&](std::string ir){
            if(!rle_preprocessor_only(ir)){event(ir+" [full RLE terminal reject]",block.size());return;}
            if(!full_shape_applicable(ir,block.size())){
                event(ir+" [full shape reject]",block.size());return;
            }
            if(std::find(out.begin(),out.end(),ir)==out.end())out.push_back(std::move(ir));
        };
        // One exploration slot for verified complete normalization; unlike
        // a mid-stream window its applicability evidence covers the input.
        if(structural_trial)push_full(*structural_trial);
        if(hetero_trial){
            heterogeneous_specs.insert(*hetero_trial);
            push_full(*hetero_trial);
        }
        std::optional<std::string> uncertain;
        for(auto& a:ranked){
            if(out.size()>=list_limit)break;
            // A complete member map has stronger evidence than a prefix rate
            // for a mixed container; its raw prefix may be mostly headers.
            const bool parsed_container=container::node(a.p.op)||a.p.op=="deflatetokens.v1";
            if(structural_trial&&spec(a.p,enhanced())==*structural_trial)continue;
            if(a.p.depth()>max_depth || a.p.nodes()>max_nodes){
                event(a.p.op+" [IR shape cap]",n,uint64_t(a.bytes));continue;
            }
            if(!parsed_container && a.bytes>target*1.015+8){
                // A bounded uncertainty slot addresses prefix-to-full
                // reversals. A small loss under one probe is not a proof of
                // whole-block inferiority, especially on growing structures.
                if(enhanced()&&!structural_trial&&!hetero_trial&&!uncertain&&
                   !a.p.branches.empty()&&a.bytes<=target*1.15+64){
                    auto text=spec(a.p,true);
                    if(full_shape_applicable(text,block.size())){
                        uncertain=text;
                        event(text+" [near sample uncertainty]",n,uint64_t(a.bytes),true);
                    }
                }
                event(a.p.op+" [strong sample reject]",n,uint64_t(a.bytes));continue;
            }
            event(a.p.op+" [strong sample admit]",n,uint64_t(a.bytes),true);
            push_full(spec(a.p,enhanced()));
        }
        if(uncertain && std::find(out.begin(),out.end(),*uncertain)==out.end()){
            // Keep first two measured-priority candidates. The third
            // full-attempt slot (or an earlier empty slot) is exploration.
            size_t position=std::min<size_t>(2,out.size());
            // Two-scale estimate records whether the candidate improves as
            // the actual sample grows. This is only a priority adjustment,
            // not a guarantee of monotonic compression ratio.
            if(n>=8192&&spend(n/2)){
                try{
                    auto graph=graph_from_text(*uncertain);
                    auto small=sample_cache_.measure(graph,ByteView(s.bytes).first(n/2));
                    const auto baseline=terminal(ByteView(s.bytes).first(n/2),true);
                    const double small_ratio=double(small.bytes())/
                        std::max(1.,baseline.estimate);
                    if(spend(n)){
                        auto large=sample_cache_.measure(graph,s.bytes);
                        const double large_ratio=double(large.bytes())/
                            std::max(1.,target);
                        if(large_ratio+.015<small_ratio)position=std::min<size_t>(1,out.size());
                        event(*uncertain+" [uncertainty growth "+std::to_string(small_ratio)+" -> "+std::to_string(large_ratio)+"]",n,
                              uint64_t(large.payload),large_ratio<small_ratio);
                    }
                }catch(const Error&){event(*uncertain+" [uncertainty growth unavailable]",n);}
            }
            auto at=out.begin()+position;
            out.insert(at,*uncertain);uncertainty_specs.insert(*uncertain);
        }
        // A sampled winner may be an already-tested codec. Reserve one
        // plausible yet unmeasured mature terminal (e.g. another compression
        // level) using its actual own sample cost, not the winner's score.
        // This is particularly important when transformed sample graphs
        // fail their full shape contract.
        const auto digest=sha256_hex(sha256(s.bytes));
        if(auto it=terminal_assays.find(digest);it!=terminal_assays.end()){
            std::optional<std::pair<std::string,double>> alt;
            auto unmeasured=[&](const std::string& name){
                auto key=chain_key(parse_chain(name));
                return !measured.contains(key)&&key!=chain_key(incumbent);
            };
            if(enhanced()){
                // Development evidence compared independently verified
                // full-level pairs across 36 source families. The shared
                // high-grade Zstd19 arm recovered the entire observed grade
                // gain; absolute prefix ranking often favored a redundant
                // LZMA9. This is a single fixed *terminal experiment slot*,
                // not a format rule or an automatic accepted graph.
                const std::array<std::pair<std::string,std::string>,2> grades{{
                    {"zstd.v1(level=19)","zstd.v1(level=3)"},
                    {"lzma2.xz.v1(level=9,extreme=0)","lzma2.xz.v1(level=6,extreme=0)"}
                }};
                double best_marginal=1e300;
                for(auto& [high,low]:grades){
                    auto a=it->second.find(high),b=it->second.find(low);
                    if(a==it->second.end()||b==it->second.end()||!unmeasured(high)||
                       a->second>target*1.5+64||a->second>b->second*1.10+64)continue;
                    if(!cfg_.dynamic_grade_marginal){alt=std::pair<std::string,double>{high,a->second};break;}
                    double gain=(a->second-b->second)/std::max(1.,b->second);
                    if(gain<best_marginal){best_marginal=gain;alt=std::pair<std::string,double>{high,a->second};}
                }
            }
            if(!alt)for(auto& [name,cost]:it->second){
                if(!unmeasured(name)||cost>target*1.25+64)continue;
                if(!alt||cost<alt->second)alt=std::pair<std::string,double>{name,cost};
            }
            if(alt){
                auto text=spec(Plan{alt->first,{},alt->second},enhanced());
                // Ordinary/A preserves earlier rankings unless all prior
                // candidates were invalid or already measured. Enhanced
                // quality always keeps this finite direct-backend hedge.
                if(enhanced()||out.empty()){
                    auto old=std::find(out.begin(),out.end(),text);
                    if(old!=out.end())out.erase(old);
                    auto pos=out.begin()+std::min<size_t>(1,out.size());
                    out.insert(pos,text);
                    event(text+" [independently measured plain reserve]"+
                        (enhanced()?(cfg_.dynamic_grade_marginal?" same-codec-marginal":" shared-grade"):""),
                        n,uint64_t(alt->second),true);
                }
            }
        }
        if(enhanced()&&!structural_trial&&!hetero_trial){
            // Count only candidates that could consume a new real encode;
            // compressed root plans already measured do not fill its slots.
            std::set<std::string> legal_keys;
            for(auto& text:out)try{
                GraphChain g;
                if(text.starts_with("in:")&&text.ends_with(":out")&&text.find('|')==text.npos)
                    g=parse_chain(text.substr(3,text.size()-7));
                else g=graph_from_text(text);
                auto key=chain_key(g);
                if(key!=chain_key(incumbent)&&!measured.contains(key))legal_keys.insert(std::move(key));
            }catch(const Error&){}
            if(legal_keys.size()<full_cap){
                if(auto extra=long_context(block)){
                    if(std::find(out.begin(),out.end(),*extra)==out.end()){
                        out.push_back(*extra);long_context_specs.insert(*extra);
                    }
                }
            }
        }
        return out;
    }
private:
    const PlannerConfig& cfg_;
    SampleCostCache& sample_cache_;
    std::map<std::string,Plan> memo,fast_cache,strong_cache;
    std::map<std::string,std::map<std::string,double>> terminal_assays;
    std::vector<Plan> root_alts;
    std::set<std::string> ancestors;
    unsigned action_limit=max_actions,action_cap=max_actions,full_cap=max_full;
    size_t byte_cap=byte_budget;
};
} // namespace ac::dynamic
