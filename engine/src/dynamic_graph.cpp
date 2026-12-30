#include "dynamic_graph.hpp"
#include "generic_benefit_model.hpp"
#include "generic_stop_model.hpp"
#include "dynamic_residual_search.hpp"
#include "ac/archive_cost.hpp"
#include <chrono>
namespace ac {
namespace {
uint64_t payload_size(const ChainEncodeResult& e){return e.data.size()+e.total_metadata_bytes+4*e.node_metadata.size();}
// Ordinary unary codecs need no DAG envelope. Preserve the exact same
// per-node metadata as any chain stored by v39, then deduplicate actual trials.
GraphChain materialize(std::string_view ir){
    GraphChain linear;
    for(size_t i=0;i<ir.size();){
        auto end=ir.find('|',i);if(end==ir.npos)end=ir.size();
        auto s=ir.substr(i,end-i);auto a=s.find(':'),b=s.rfind(':');
        if(a==s.npos||a==b||s.find('+')!=s.npos)return graph_from_text(ir);
        auto op=s.substr(a+1,b-a-1);if(op.find('.')==op.npos)return graph_from_text(ir);
        auto c=parse_chain(op);linear.insert(linear.end(),c.begin(),c.end());i=end+1;
    }
    validate_chain(linear);return linear;
}
}
// Generate graph structure from transformed residuals, not from a table of
// complete chains. The v39 winner remains intact on decline, parse failure,
// sample overfit or an exhausted budget. This is encoder-only.
// Times are summed encoder work, not exclusive process wall time.
struct StageBudgetTimer {
    std::atomic<uint64_t>* dst;
    std::chrono::steady_clock::time_point begin;
    explicit StageBudgetTimer(std::atomic<uint64_t>* p):dst(p),begin(p?std::chrono::steady_clock::now():std::chrono::steady_clock::time_point{}){}
    ~StageBudgetTimer(){if(dst)*dst+=static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-begin).count());}
};
struct DynamicUsage {
    unsigned calls=0, full=0;size_t bytes=0;
    DynamicUsage& operator+=(const DynamicUsage& x){calls+=x.calls;full+=x.full;bytes+=x.bytes;return *this;}
};
static DynamicUsage challenge_once(ByteView block,BlockCompressResult& result,const PlannerConfig& config,std::set<std::string>& measured,dynamic::SampleCostCache& cache){
    if(!config.dynamic_graph)return {};
    dynamic::Search search(config,block.size(),cache);
    auto& t=search.trace; t.decision="dynamic_graph:no_gain";
    auto finish=[&]{
        if(config.dynamic_quality){
            const std::string tag=config.dynamic_quality_portfolio?
                (config.dynamic_quality_legacy?"quality_a_":"quality_b_"):"quality_";
            t.decision="dynamic_graph:"+tag+t.decision.substr(std::string("dynamic_graph:").size());
        }
        if(config.route_trace)config.route_trace(t);
    };
    if(block.size()<512 || block.size()>typed::limit){
        t.decision="dynamic_graph:size_guard";finish();return {};
    }
    // Charge new graphs cold while allowing the incumbent to be pre-registered
    // for free anywhere in the archive. All per-chunk node metadata counts.
    uint64_t incumbent=result.payload.size()+4*result.metadata.size();
    for(auto& m:result.metadata)incumbent+=m.size();
    uint64_t best=incumbent;t.baseline_sample_bytes=incumbent;
    std::optional<GraphChain> winner;
    ChainEncodeResult winning;
    std::string winning_spec;
    auto proposed=search.proposals(block,result.chain,measured);
    if(search.enhanced()&&config.dynamic_factorized_full&&search.factorized_full&&block.size()<=(2u<<20)){
        // Full leaf trials are not free: two choices per independent port
        // consume at most 2N input bytes, charged as equivalent whole-block
        // trials within this stage's existing three-encode cap.
        auto built=dynamic::encode_factorized_full(block,*search.factorized_full,2*block.size(),
            config.deadline,[&](std::string msg,size_t n,uint64_t c,bool accepted){
                search.event(std::move(msg),n,c,accepted);
            });
        unsigned units=unsigned((built.attempted_bytes+block.size()-1)/block.size());
        search.full_trials+=units;
        search.event("factorized [factorized full equivalent="+std::to_string(units)+
            ", leaf_calls="+std::to_string(built.attempted_leaves)+
            ", verified="+std::to_string(built.verified_leaves)+"]",
            built.attempted_bytes,built.cost,built.graph.has_value());
        if(built.graph){
            measured.insert(chain_key(*built.graph));
            if(config.stats){++config.stats->mature_trials;++config.stats->other_full_trials;}
            if(built.cost<best){
                best=built.cost;winner=std::move(built.graph);winning=std::move(built.encoded);
                winning_spec=std::move(built.text);
                search.event(winning_spec+" [factorized full candidate]",block.size(),best,true);
            }else search.event(built.text+" [factorized full byte guard]",block.size(),built.cost);
        }
    }
    ByteView check;
    if(block.size()>=2*dynamic::Search::sample_size){
        size_t start=(block.size()/2)&~size_t(7);
        size_t len=std::min(dynamic::Search::sample_size,block.size()-start);
        check=block.subspan(start,len);
        // Remove partial rows from a text validation window; leave binary
        // windows aligned and unchanged.
        const auto head=std::find(check.begin(),check.begin()+len/8,'\n');
        const auto tail=std::find(check.rbegin(),check.rbegin()+len/8,'\n');
        if(head!=check.begin()+len/8 && tail!=check.rbegin()+len/8 &&
           std::count(check.begin(),check.end(),'\n')>20 &&
           std::none_of(check.begin(),check.end(),[](auto b){return b==0;})){
            check=check.subspan(size_t(head-check.begin())+1,
                    size_t(tail.base()-head-1));
        }
    }
    // Bound slow mature refinements separately from the sample budget:
    // at most two full graphs, and no full CM graph on blocks over 8 MiB.
    // Native backends are synchronous; deadlines are checked between calls.
    uint64_t check_baseline=0;
    if(!proposed.empty()&&!check.empty()&&search.spend(check.size())){
        auto ref=cache.measure({GraphNode("zstd.v1",CodecParams{{"level","3"}})},check);
        check_baseline=ref.bytes();t.baseline_validation_bytes=check_baseline;
    }
    for(auto& ir:proposed){
        if(search.full_trials>=search.full_limit())break;
        check_deadline(config.deadline);
        if(block.size()>(16u<<20) && ir.find("bwt.v1")!=std::string::npos){
            search.event(ir+" [full BWT work cap]",block.size());continue;
        }
        if(block.size()>(8u<<20) && ir.find("cm.v1")!=std::string::npos){
            search.event(ir+" [full CM work cap]",block.size());continue;
        }
        try{
            if(!dynamic::rle_preprocessor_only(ir)){
                search.event(ir+" [full RLE terminal reject]",block.size());continue;
            }
            if(!dynamic::full_shape_applicable(ir,block.size())){
                search.event(ir+" [full shape reject]",block.size());continue;
            }
            auto graph=materialize(ir);
            if(chain_key(graph)==chain_key(result.chain)||measured.contains(chain_key(graph))){
                search.event(ir+" [already fully measured]",block.size());continue;
            }
            if(search.heterogeneous_specs.contains(ir)){
                // This candidate has already been independently priced on
                // five spatially disjoint windows. A single middle-window
                // check must not override verified mixed-content evidence.
                search.event(ir+" [validation five disjoint windows]",block.size(),0,true);
            }else if(search.long_context_specs.contains(ir)){
                search.event(ir+" [validation three disjoint long windows]",block.size(),0,true);
            }else if(check_baseline&&search.spend(check.size())){
                try{
                    auto y=cache.measure(graph,check);
                    const auto val=y.bytes();
                    // A deliberately reserved near-sample candidate has an
                    // independent whole-block guard. Relax only that slot's
                    // validation gate; major expansion is still rejected.
                    const auto allowance=search.uncertainty_specs.contains(ir)?
                        check_baseline/2:check_baseline/4;
                    if(val>check_baseline+allowance+64){
                        search.event(ir+" [validation reject]",check.size(),val);continue;
                    }
                }catch(const Error&){
                    // Complete-document transforms cannot process an interior
                    // window. Validation is unavailable, NOT a successful pass.
                    search.event(ir+" [validation not applicable]",check.size());
                }
            }
            ++search.full_trials;
            search.event(ir+" [full trial begin]",block.size());
            if(config.stats){++config.stats->mature_trials;++config.stats->other_full_trials;}
            auto y=encode_chain(graph,block);
            measured.insert(chain_key(graph));
            const uint64_t cost=payload_size(y)+graph_entry_bytes(graph);
            if(cost>=best){search.event(ir+" [full byte guard]",block.size(),cost);continue;}
            // Safe deployment gate: use the ordinary decoder and prove equality
            // before replacing a real incumbent. Nothing is written on failure.
            auto roundtrip=decode_chain(graph,y.data,y.node_metadata);
            if(roundtrip.size()!=block.size()||
               !std::equal(roundtrip.begin(),roundtrip.end(),block.begin())){
                search.event(ir+" [inverse mismatch]",block.size(),cost);continue;
            }
            best=cost;winner=std::move(graph);winning=std::move(y);winning_spec=winner->front().codec=="dag.v1"?ir:chain_to_text(*winner);
            search.event(ir+" [full candidate]",block.size(),cost,true);
        }catch(const Error&){search.event(ir+" [full not applicable]",block.size());}
    }
    check_deadline(config.deadline);
    if(winner){
        result.chain=std::move(*winner);result.metadata=std::move(winning.node_metadata);
        result.payload=std::move(winning.data);t.decision="dynamic_graph:chosen";
        search.event(winning_spec+" [selected]",block.size(),best,true,true);
        if(config.stats)++config.stats->mature_wins;
    }else if(search.budget_hit)t.decision="dynamic_graph:budget_no_gain";
    else if(proposed.empty())t.decision="dynamic_graph:no_residual_gain";
    finish();
    return {t.probe_calls,search.full_trials,t.probe_input_bytes};
}

// A final RLE challenger must not reorder the existing F candidate search.
// Borrow only unused *combined* quality budget, choose the terminal on
// actual RLE residuals across independent contiguous windows, and permit a
// single new complete encode with full inverse and cold graph-cost guard.
static void challenge_run_post(ByteView block,BlockCompressResult& result,const PlannerConfig& config,
                               std::set<std::string>& measured,DynamicUsage remaining,DynamicUsage& combined_used,dynamic::SampleCostCache& cache){
    if(!remaining.full||remaining.calls<21||block.size()<1536||block.size()>typed::limit)return;
    size_t len=std::min<size_t>(24u<<10,block.size()/3)&~size_t(7);
    if(len<512)return;
    std::array<size_t,3> offsets{0,((block.size()-len)/2)&~size_t(7),(block.size()-len)&~size_t(7)};
    std::array<ByteView,3> windows;
    std::array<size_t,3> run_bytes{};
    unsigned evidence=0;size_t required=0;
    for(unsigned j=0;j<3;++j){
        windows[j]=block.subspan(offsets[j],len);
        run_bytes[j]=dynamic::run_packet_bytes(windows[j]);
        evidence+=run_bytes[j]+32<len && run_bytes[j]*100<len*94;
        // One incumbent encode, one RLE encode and five actual encodes
        // of the exact RLE residual. There is no estimated uncharged work.
        required+=2*len+5*run_bytes[j];
    }
    if(evidence<2)return;
    const unsigned cap_calls=std::min(remaining.calls,24u);
    const size_t cap_bytes=std::min<size_t>(remaining.bytes,1u<<20);
    if(required>cap_bytes)return;
    UnifiedTrace t; t.block_bytes=block.size();t.profile_bytes=3*len;
    t.probe_budget_bytes=cap_bytes;t.decision="dynamic_graph:quality_run_no_gain";
    unsigned attempted_full=0;
    struct Account {
        DynamicUsage& used;UnifiedTrace& trace;unsigned& full;
        ~Account(){used += {trace.probe_calls,full,trace.probe_input_bytes};}
    } account{combined_used,t,attempted_full};
    uint64_t incumbent=result.payload.size()+4*result.metadata.size();
    for(auto& m:result.metadata)incumbent+=m.size();
    t.baseline_sample_bytes=incumbent;
    auto event=[&](std::string message,size_t n=0,uint64_t bytes=0,bool admitted=false,bool chosen=false){
        if(config.route_trace)t.trials.push_back({unsigned(t.trials.size()+1),std::move(message),n,bytes,0,admitted,chosen});
    };
    auto finish=[&]{if(config.route_trace)config.route_trace(t);};
    auto spend=[&](size_t n){
        check_deadline(config.deadline);
        if(t.probe_calls>=cap_calls||n>cap_bytes-t.probe_input_bytes)return false;
        ++t.probe_calls;t.probe_input_bytes+=n;return true;
    };
    event("RLE [unused combined quality budget: 1 full, "+std::to_string(cap_calls)+" calls]",block.size(),cap_bytes,true);
    const std::array<std::string_view,5> names{
        "cm.v1","zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)",
        "zstd.v1(level=19)","lzma2.xz.v1(level=9,extreme=0)"};
    std::array<uint64_t,5> costs{};
    std::array<unsigned,5> positive{};
    uint64_t baseline=0;
    try{
        for(unsigned j=0;j<3;++j){
            if(!spend(len)){finish();return;}
            auto raw=cache.measure(result.chain,windows[j]);
            auto b=raw.bytes();baseline+=b;
            if(!spend(len)){finish();return;}
            auto pre=encode_chain(parse_chain("rle.v1"),windows[j]);
            if(pre.data.size()!=run_bytes[j]){event("RLE [packet evidence mismatch]",len);finish();return;}
            const auto side=pre.total_metadata_bytes+4*pre.node_metadata.size();
            for(unsigned k=0;k<names.size();++k){
                if(!spend(pre.data.size())){finish();return;}
                auto leaf=cache.measure(parse_chain(names[k]),pre.data);
                uint64_t cost=leaf.bytes()+side;
                costs[k]+=cost;positive[k]+=cost+8<b;
                event("rle.v1->"+std::string(names[k])+" [run-window offset="+std::to_string(offsets[j])+"]",
                      len,cost,cost<b);
            }
        }
    }catch(const Error&){event("RLE [run-window unavailable]",len);finish();return;}
    t.baseline_validation_bytes=baseline;
    std::optional<unsigned> selected;
    for(unsigned k=0;k<names.size();++k){
        if(positive[k]<2||costs[k]+32>=baseline)continue;
        auto graph=parse_chain("rle.v1->"+std::string(names[k]));
        if(measured.contains(chain_key(graph)))continue;
        if(!selected||costs[k]<costs[*selected])selected=k;
    }
    if(!selected){event("RLE [run-window guard]",3*len,baseline);finish();return;}
    auto text="rle.v1->"+std::string(names[*selected]);
    try{
        check_deadline(config.deadline);
        auto graph=parse_chain(text);validate_chain(graph);
        if(!dynamic::rle_preprocessor_only(text)){finish();return;}
        ++attempted_full;
        event(text+" [full trial begin]",block.size());
        if(config.stats){++config.stats->mature_trials;++config.stats->other_full_trials;}
        auto y=encode_chain(graph,block);
        measured.insert(chain_key(graph));
        uint64_t cost=payload_size(y)+graph_entry_bytes(graph);
        if(cost>=incumbent){event(text+" [full byte guard]",block.size(),cost);finish();return;}
        auto inverse=decode_chain(graph,y.data,y.node_metadata);
        if(inverse.size()!=block.size()||!std::equal(inverse.begin(),inverse.end(),block.begin())){
            event(text+" [inverse mismatch]",block.size(),cost);finish();return;
        }
        result.chain=std::move(graph);result.payload=std::move(y.data);result.metadata=std::move(y.node_metadata);
        t.decision="dynamic_graph:quality_run_chosen";
        event(text+" [selected]",block.size(),cost,true,true);
        if(config.stats)++config.stats->mature_wins;
    }catch(const Error&){event(text+" [full not applicable]",block.size());}
    check_deadline(config.deadline);finish();
}

// Final bounded residual refinement. Existing quality search and the run
// post-pass finish first, so a poor guess cannot replace their real winners.
// Start with the actual incumbent reversible prefix (if linear) and original
// bytes; discover each new action on its *materialized* residual. Neither
// an extension nor any complete pretransform sequence is prescribed here.
static void challenge_residual_post(ByteView block,BlockCompressResult& result,const PlannerConfig& config,
                                    std::set<std::string>& measured,DynamicUsage remaining,dynamic::SampleCostCache& cache){
    if(!remaining.full||remaining.calls<32||block.size()<2048||block.size()>(8u<<20))return;
    auto mature=[](std::string_view id){return id=="cm.v1"||id=="zstd.v1"||id=="lzma2.xz.v1"||id=="store.v1";};
    if(result.chain.empty()||!mature(result.chain.back().codec))return; // no flattening of a DAG
    const size_t len=std::min<size_t>(64u<<10,block.size()/3)&~size_t(7);
    if(len<512)return;
    const std::array<size_t,3> offsets{0,((block.size()-len)/2)&~size_t(7),(block.size()-len)&~size_t(7)};
    std::array<ByteView,3> windows;
    for(unsigned i=0;i<3;++i)windows[i]=block.subspan(offsets[i],len);
    const unsigned cap_calls=std::min(remaining.calls,96u);
    const size_t cap_bytes=std::min<size_t>(remaining.bytes,6u<<20);
    if(cap_bytes<12*len)return;
    UnifiedTrace t;t.block_bytes=block.size();t.profile_bytes=3*len;t.probe_budget_bytes=cap_bytes;
    t.decision="dynamic_graph:quality_refine_no_gain";
    uint64_t incumbent=result.payload.size()+4*result.metadata.size();
    for(auto& m:result.metadata)incumbent+=m.size();
    t.baseline_sample_bytes=incumbent;
    auto event=[&](std::string message,size_t n=0,uint64_t bytes=0,bool admitted=false,bool chosen=false){
        if(config.route_trace)t.trials.push_back({unsigned(t.trials.size()+1),std::move(message),n,bytes,0,admitted,chosen});
    };
    auto finish=[&]{if(config.route_trace)config.route_trace(t);};
    auto spend=[&](size_t n){
        check_deadline(config.deadline);
        if(t.probe_calls>=cap_calls||n>cap_bytes-t.probe_input_bytes)return false;
        ++t.probe_calls;t.probe_input_bytes+=n;return true;
    };
    // Reserve 3 incumbent + up to 3x3 finalist-window measurements.
    auto explore_room=[&](size_t n,unsigned calls){
        return t.probe_calls+calls+12<=cap_calls && n+12*len<=cap_bytes-t.probe_input_bytes;
    };
    auto actions=[&](ByteView x){
        t.profile_bytes+=x.size();
        auto discovered=dynamic::discover(x,dynamic::Kind::Bytes,true);
        std::vector<std::string> ops;
        auto add=[&](std::string name){
            if(ops.size()<3&&std::find(ops.begin(),ops.end(),name)==ops.end())ops.push_back(std::move(name));
        };
        // Verify exact repeated four-byte anchors over the real residual,
        // just as in the long-window detector. A hash collision is not
        // equality; the table is bounded independently of source size.
        bool suffix_evidence=false;
        if(x.size()>=512){
            std::vector<uint32_t> val(65536);
            std::vector<bool> has(65536,false);
            size_t repeat=0;
            for(size_t i=0;i+4<=x.size();++i){
                uint32_t v=uint32_t(x[i])|(uint32_t(x[i+1])<<8)|(uint32_t(x[i+2])<<16)|(uint32_t(x[i+3])<<24);
                auto j=(v*2654435761u)>>16;
                if(has[j]&&val[j]==v)++repeat;
                has[j]=true;val[j]=v;
            }
            suffix_evidence=repeat*500>=x.size();
            auto r=dynamic::run_packet_bytes(x);
            if(r+32<x.size()&&r*100<x.size()*94)add("rle.v1");
        }
        if(suffix_evidence)add("bwt.v1");
        for(auto& p:discovered){
            if(p.arity!=1)continue;
            if(p.op=="bwt.v1"||p.op=="mtf.v1"||p.op.starts_with("stride.")||
               p.op.starts_with("wordplane.")||p.op.starts_with("delta.")||p.op.starts_with("bitshuffle."))add(p.op);
        }
        return ops;
    };
    struct State{GraphChain pre;Bytes data;uint64_t metadata=0,best=UINT64_MAX;unsigned seed=0;std::vector<std::string> ancestors;};
    struct Candidate{GraphChain graph;std::string prefix,family;uint64_t cost=0;int level=0;};
    std::vector<Candidate> candidates;
    std::set<std::string> candidate_keys,seen_prefix;
    const std::array<std::string_view,5> terminal_names{"cm.v1","zstd.v1(level=19)","lzma2.xz.v1(level=9,extreme=0)","zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)"};
    const auto incumbent_key=chain_key(result.chain);
    auto assay=[&](State& s){
        if(!explore_room(s.data.size()*5,5))return false;
        for(auto name:terminal_names){
            if(!spend(s.data.size()))return false;
            try{
                auto term=parse_chain(name);auto y=cache.measure(term,s.data);
                uint64_t cost=y.bytes()+s.metadata;
                s.best=std::min(s.best,cost);
                GraphChain g=s.pre;g.insert(g.end(),term.begin(),term.end());
                auto key=chain_key(g);
                if(!s.pre.empty()&&!measured.contains(key)&&key!=incumbent_key&&candidate_keys.insert(key).second)
                    candidates.push_back({std::move(g),chain_key(s.pre),term.back().codec,cost,int(term.back().params.get_int("level",0))});
            }catch(const Error&){}
        }
        return s.best!=UINT64_MAX;
    };
    auto center=windows[1];
    std::vector<State> frontier;
    const auto root_digest=sha256_hex(sha256(center));
    // The incumbent prefix is an evidence-bearing state, not a static
    // format recipe. Retain it even if its cheapest terminal changes.
    GraphChain prefix=result.chain;prefix.pop_back();
    if(!prefix.empty()&&prefix.size()<5&&explore_room(len,1)){
        try{
            if(spend(len)){
                auto y=encode_chain(prefix,center);
                if(!y.data.empty()&&y.data.size()<=4*len+128){
                    auto h=sha256_hex(sha256(y.data));
                    if(h!=root_digest){
                        State s{prefix,std::move(y.data),y.total_metadata_bytes+4*y.node_metadata.size(),UINT64_MAX,1,{root_digest,h}};
                        if(assay(s)){seen_prefix.insert(chain_key(s.pre));frontier.push_back(std::move(s));}
                    }
                }
            }
        }catch(const Error&){}
    }
    frontier.push_back({{},Bytes(center.begin(),center.end()),0,UINT64_MAX,0,{root_digest}});
    for(unsigned round=0;round<2&&!frontier.empty();++round){
        std::vector<State> successors;
        for(auto& s:frontier){
            if(s.pre.size()>=5||s.data.size()<128)continue;
            for(auto& op:actions(s.data)){
                if(!explore_room(s.data.size()*6,6))break;
                if(!spend(s.data.size()))break;
                try{
                    auto step=parse_chain(op);if(step.size()!=1)continue;
                    auto y=encode_chain(step,s.data);
                    if(y.data.empty()||y.data.size()>4*len+128)continue;
                    auto h=sha256_hex(sha256(y.data));
                    if(std::find(s.ancestors.begin(),s.ancestors.end(),h)!=s.ancestors.end())continue;
                    State next{s.pre,std::move(y.data),s.metadata+y.total_metadata_bytes+4*y.node_metadata.size(),UINT64_MAX,s.seed,s.ancestors};
                    next.pre.push_back(step.front());next.ancestors.push_back(h);
                    if(!seen_prefix.insert(chain_key(next.pre)).second)continue;
                    if(!assay(next))continue;
                    event(chain_to_text(next.pre)+" [refine actual residual]",next.data.size(),next.best,true);
                    successors.push_back(std::move(next));
                }catch(const Error&){}
            }
        }
        std::stable_sort(successors.begin(),successors.end(),[](auto& a,auto& b){return a.best<b.best;});
        frontier.clear();std::set<unsigned> seeds;std::vector<bool> taken(successors.size());
        for(size_t j=0;j<successors.size()&&frontier.size()<2;++j)
            if(seeds.insert(successors[j].seed).second){taken[j]=true;frontier.push_back(std::move(successors[j]));}
        for(size_t j=0;j<successors.size()&&frontier.size()<2;++j)
            if(!taken[j])frontier.push_back(std::move(successors[j]));
    }
    if(candidates.empty()){if(t.probe_calls)finish();return;}
    std::stable_sort(candidates.begin(),candidates.end(),[](auto& a,auto& b){
        if(a.cost!=b.cost)return a.cost<b.cost;
        return a.level>b.level; // equal sample bytes: quality-priority grade
    });
    std::vector<size_t> shortlist{0};
    auto append=[&](auto pred){
        for(size_t j=1;j<candidates.size()&&shortlist.size()<3;++j)
            if(std::find(shortlist.begin(),shortlist.end(),j)==shortlist.end()&&pred(candidates[j])){shortlist.push_back(j);return;}
    };
    append([&](auto& c){return c.family!=candidates[0].family&&double(c.cost)<=1.15*candidates[0].cost+64;});
    append([&](auto& c){return c.prefix!=candidates[0].prefix;});
    append([](auto&){return true;});
    std::array<uint64_t,3> bases{};uint64_t baseline=0;
    try{
        for(unsigned j=0;j<3;++j){if(!spend(len)){finish();return;}auto y=cache.measure(result.chain,windows[j]);bases[j]=y.bytes();baseline+=bases[j];}
    }catch(const Error&){event("refine [incumbent window unavailable]",len);finish();return;}
    t.baseline_validation_bytes=baseline;
    std::optional<size_t> winner;uint64_t best=baseline;
    for(size_t k:shortlist){
        uint64_t cost=0;unsigned positive=0,done=0;
        try{
            for(unsigned j=0;j<3;++j){
                if(!spend(len))break;
                auto y=cache.measure(candidates[k].graph,windows[j]);auto n=y.bytes();
                cost+=n;positive+=n+8<bases[j];++done;
                event(chain_to_text(candidates[k].graph)+" [refine-window offset="+std::to_string(offsets[j])+"]",len,n,n<bases[j]);
            }
        }catch(const Error&){}
        if(done==3&&positive>=2&&cost+32<best){best=cost;winner=k;}
    }
    if(!winner){finish();return;}
    auto graph=std::move(candidates[*winner].graph);auto text=chain_to_text(graph);
    try{
        check_deadline(config.deadline);validate_chain(graph);
        // Every new path is a single linear reversible chain followed by
        // a real mature compressed terminal; never a native RLE terminal.
        if(graph.empty()||!mature(graph.back().codec)||graph.back().codec=="store.v1"){finish();return;}
        event(text+" [full trial begin]",block.size());
        if(config.stats){++config.stats->mature_trials;++config.stats->other_full_trials;}
        auto y=encode_chain(graph,block);measured.insert(chain_key(graph));
        uint64_t cost=payload_size(y)+graph_entry_bytes(graph);
        if(cost>=incumbent){event(text+" [full byte guard]",block.size(),cost);finish();return;}
        auto inverse=decode_chain(graph,y.data,y.node_metadata);
        if(inverse.size()!=block.size()||!std::equal(inverse.begin(),inverse.end(),block.begin())){
            event(text+" [inverse mismatch]",block.size(),cost);finish();return;
        }
        result.chain=std::move(graph);result.payload=std::move(y.data);result.metadata=std::move(y.node_metadata);
        t.decision="dynamic_graph:quality_refine_chosen";
        event(text+" [selected]",block.size(),cost,true,true);
        if(config.stats)++config.stats->mature_wins;
    }catch(const Error&){event(text+" [full not applicable]",block.size());}
    check_deadline(config.deadline);finish();
}


void generic_terminal_baseline(ByteView block,BlockCompressResult& result,const PlannerConfig& config,LargeBaselineDifference* difference,std::set<std::string>* measured){
    result.features.size=block.size();
    result.chain={GraphNode("store.v1")};
    result.payload.assign(block.begin(),block.end());
    result.metadata.resize(1);
    if(difference)difference->floor_trials.clear();
    auto audit=[&](std::string graph,std::string status,uint64_t bytes=0){
        if(difference)difference->floor_trials.push_back({std::move(graph),std::move(status),bytes});
    };
    if(measured)measured->insert(chain_key(result.chain));
    if(block.empty())return;
    // Fixed generic terminal portfolio only.  This is the no-transform
    // baseline for the generic search; no file type or structural predicate
    // decides which terminal is offered.
    CodecParams lzma_params{{"level","6"},{"extreme","0"}};
    if(dynamic::large_lzma_dict(block.size()))lzma_params=CodecParams{{"level","6"},{"extreme","0"},{"dict","33554432"}};
    const bool cm_allowed=dynamic::floor_cm_allowed(block.size());
    std::vector<GraphNode> terminals{GraphNode("zstd.v1",CodecParams{{"level","3"}}),
        GraphNode("lzma2.xz.v1",std::move(lzma_params))};
    if(cm_allowed)terminals.push_back(GraphNode("cm.v1"));
    // v74: for >32 MiB blocks cm.v1 is intentionally work-capped, and cm.v2
    // stops at 64 MiB.  cmchunk.v1 (32 MiB internal chunks, up to 128 MiB) is
    // the registered complete CM backend for this range.  It was missing from
    // the large-block terminal baseline: 100 MB enwik8 fell to lzma6/dict32
    // 25,214,141 B while plain cmchunk gives 23,427,329 B (-1,786,812).
    if(dynamic::floor_chunk_cm_allowed(block.size()))terminals.push_back(GraphNode("cmchunk.v1"));
    else audit("cmchunk.v1","not_applicable_block_range");
    if(!cm_allowed)audit("cm.v1","resource_policy_skip");
    if(config.stats){++config.stats->floor_reused_store;config.stats->floor_policy_skips+=(!cm_allowed)+(!dynamic::floor_chunk_cm_allowed(block.size()));}
    uint64_t best=block.size()+4+graph_entry_bytes(result.chain);
    audit("store.v1","measured",best);
    GraphChain best_chain=result.chain;
    Bytes best_payload;
    std::vector<Bytes> best_metadata;
    bool improved=false;
    for(const auto& node:terminals){
        check_deadline(config.deadline);
        const GraphChain chain{node};
        if(config.stats)++config.stats->floor_encode_attempts;
        StageBudgetTimer timer(config.stats?&config.stats->floor_encode_us:nullptr);
        try{
            auto encoded=encode_chain(chain,block);
            if(measured)measured->insert(chain_key(chain));
            if(config.stats){++config.stats->mature_trials;++config.stats->floor_encode_success;}
            const auto cost=payload_size(encoded)+graph_entry_bytes(chain);
            audit(chain_to_text(chain),"measured",cost);
            if(cost<best){
                best=cost;
                improved=true;
                best_chain=chain;
                best_payload=std::move(encoded.data);
                best_metadata=std::move(encoded.node_metadata);
                if(config.stats)++config.stats->mature_wins;
            }
        }catch(const Error&){if(config.stats)++config.stats->floor_encode_failed;audit(chain_to_text(chain),"encode_not_applicable_or_failed");}
    }
    const std::uint64_t terminal_best=best;
    bool page_improved=false;
    // Terminal-only control: no corpus-tuned page graph.
    if(difference){
        difference->terminal_cost=terminal_best;
        difference->page_cost=page_improved?best:terminal_best;
        difference->page_improved=page_improved;
    }
    if(improved){
        result.chain=std::move(best_chain);
        result.payload=std::move(best_payload);
        result.metadata=std::move(best_metadata);
    }
}

// Quality is an explicit second-stage budget. Preserve the normal R3
// measured incumbent, then offer a wider dynamic beam as a separate
// challenger. The reader never sees planner flags or model content.
void challenge_dynamic_graph(ByteView block,BlockCompressResult& result,const PlannerConfig& config,const std::set<std::string>& measured,GenericSearchPrior* generic_prior,BlockCompressor::SolidMembers members){
    if(!config.dynamic_graph)return;
    // Ordinary mature/auto compression is template-free. Historical explicit
    // research policies remain available for controlled comparisons.
    if(config.auto_archive_budget || (config.generic_search && !config.dynamic_quality && !config.dynamic_beam && !config.dynamic_model && !config.dynamic_deflate)){
        free_auto_archive_block(block,result,config,members);return;
    }
    auto tested=measured;
    // One thread-owned cache per real block. Old per-stage memo and logical
    // spend remain unchanged; physical successful sample prices are shared.
    dynamic::SampleCostCache cache;
    if(config.generic_search){
        // Generic candidate lattice: validate the bounded candidate pool on a
        // disjoint completion/line-aligned window before spending whole-block
        // encodes, so a prefix-only ranking cannot hide a candidate that wins
        // on the actual document.
        dynamic::Search search(config,block.size(),cache);
        auto& t=search.trace;t.decision="dynamic_graph:generic_no_gain";
        auto finish=[&]{if(config.stats){config.stats->search_probe_calls+=t.probe_calls;config.stats->search_probe_input_bytes+=t.probe_input_bytes;}if(config.route_trace)config.route_trace(t);};
        // The terminal floor is measured on actual bytes, before sampling or early stop.
        // Its exact keys bypass all graph-search budgets; the compressed winner is reused.
        LargeBaselineDifference diff;
        generic_terminal_baseline(block,result,config,&diff,&tested);
        tested.insert(chain_key(result.chain));
        search.event("[whole-block backend floor]",block.size(),diff.terminal_cost,true);
        for(const auto& trial:diff.floor_trials)
            search.event(trial.graph+" [whole-block backend floor "+trial.status+"]",block.size(),trial.bytes,trial.status=="measured");
        if(block.size()<512||block.size()>typed::limit){
            // Beyond the generic search's tested whole-block window, fall
            // back to the same terminal-only portfolio instead of Store.
            t.decision="dynamic_graph:large_block_baseline";
            finish();return;
        }
        if(block.size()>(16u<<20)){
            // Seed the large-block incumbent with the generic terminal
            // portfolio (Zstd3 / LZMA2 [32 MiB dict] / CM only <=32 MiB),
            // then let the bounded generic search try to beat it.  v78:
            // lower the threshold to >16 MiB so the page baseline (below)
            // also covers the historical 16-32 MiB page interval; 20 MB
            // enwik8 slice: 5,367,868 -> 4,866,678 B with page chain.
            // Already measured independently of structure discovery above.
            search.event("[generic large-block terminal baseline]",block.size(),0,true);
            // v79: if the page structural candidate beats every pure terminal
            // by >=1%, the remaining generic whole-block search has shown no
            // gain on the tested 16 MB+ page files.  Preserve the measured
            // terminal baseline and page winner, then stop.  Otherwise fall
            // through to the full generic search.
            if(diff.page_improved && diff.terminal_cost >
               diff.page_cost + std::max<std::uint64_t>(64,diff.page_cost/100)){
                t.decision="dynamic_graph:large_page_baseline_dominant";
                finish();return;
            }
        }
        uint64_t incumbent=result.payload.size()+4*result.metadata.size()+graph_entry_bytes(result.chain);
        for(auto& m:result.metadata)incumbent+=m.size();
        uint64_t best=incumbent;t.baseline_sample_bytes=incumbent;
        GenericSearchPrior* prior = config.generic_cross_block ? generic_prior : nullptr;
        // Prior storage belongs to one writer/layout. Also distinguish coarse
        // distributions at three separated positions: equal length alone is
        // not evidence for transferring a shortlist to unrelated data.
        const auto prior_context=[&](){
            uint32_t v=0;
            const size_t w=std::min<size_t>(512,block.size());
            for(auto off:{size_t(0),(block.size()-w)/2,block.size()-w}){
                unsigned zero=0,ascii=0,lines=0,small_delta=0;
                for(size_t i=0;i<w;++i){auto c=block[off+i];zero+=(c==0);
                    ascii+=(c>=32&&c<127);lines+=(c==10);
                    if(i)small_delta+=std::abs(int(c)-int(block[off+i-1]))<=2;
                }
                v=(v<<6)|unsigned(zero>w/16)|(unsigned(ascii>3*w/4)<<1)|
                  (unsigned(lines>=2)<<2)|(unsigned(small_delta>w/3)<<3)|
                  (unsigned(ascii<w/8)<<4)|(unsigned(zero>w/2)<<5);
            }
            return v;
        }();
        auto make_check=[&]()->ByteView{
            if(block.size()<(96u<<10))return {};
            const size_t len=std::min<size_t>(64u<<10,block.size()/2);
            const size_t start=((block.size()-len)/2)&~size_t(7);
            ByteView c=block.subspan(start,len);
            const auto head=std::find(c.begin(),c.begin()+len/8,'\n');
            const auto tail=std::find(c.rbegin(),c.rbegin()+len/8,'\n');
            if(head!=c.begin()+len/8&&tail!=c.rbegin()+len/8&&
               std::count(c.begin(),c.end(),'\n')>20&&
               std::none_of(c.begin(),c.end(),[](auto b){return b==0;})){
                const size_t a=size_t(head-c.begin())+1;
                const size_t b=size_t(tail.base()-c.begin())-1;
                if(b>a+len/2)c=c.subspan(a,b-a);
            }
            return c;
        };
        // Cross-block reuse, phase 1: if the last whole-block winner repeated
        // on the same block size, test it (and the plain anchors) on the
        // disjoint validation window.  Only a clear validation win admits the
        // compact fast path; otherwise the full generic search runs unchanged.
        // A plain-terminal winner needs a three-block streak because there is
        // no transform margin to compare against.
        const auto plain_terminal=[](const std::string& ir){
            return ir=="cm.v1"||ir=="lzma2.xz.v1(level=6,extreme=0)"||
                ir=="zstd.v1(level=3)";
        };
        bool prior_fast=false;
        std::vector<std::string> prior_specs;
        ByteView prior_check;
        if(prior&&block.size()<=(32u<<20)){
            std::string prior_ir;unsigned prior_hits=0;
            if(prior->front(block.size(),2,prior_ir,prior_hits,prior_context)){
                prior_check=make_check();
                if(!prior_check.empty()&&dynamic::rle_preprocessor_only(prior_ir)&&
                   dynamic::full_shape_applicable(prior_ir,block.size())){
                    try{
                        auto pg=materialize(prior_ir);
                        if(chain_key(pg)!=chain_key(result.chain)&&
                           !tested.contains(chain_key(pg))&&
                           search.spend(prior_check.size())){
                            uint64_t plain_best=UINT64_MAX;
                            for(auto name:{"zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)","cm.v1"}){
                                try{
                                    auto g=parse_chain(name);
                                    auto y=cache.measure(g,prior_check);
                                    plain_best=std::min(plain_best,y.bytes()+graph_entry_bytes(g));
                                }catch(const Error&){}
                            }
                            if(plain_best!=UINT64_MAX&&search.spend(prior_check.size())){
                                auto y=cache.measure(pg,prior_check);
                                const uint64_t pval=y.bytes()+graph_entry_bytes(pg);
                                const bool plain_prior=plain_terminal(prior_ir);
                                const bool confident=plain_prior
                                    ?(prior_hits>=3&&pval<=plain_best)
                                    :(pval+std::max<uint64_t>(64,pval/100)<plain_best);
                                if(confident){
                                    prior_fast=true;
                                    prior_specs={prior_ir};
                                    t.baseline_validation_bytes=plain_best;
                                    search.event("[generic prior fast validation]",prior_check.size(),pval,true);
                                }
                            }
                        }
                    }catch(const Error&){}
                }
            }
        }
        const auto prof0=std::chrono::steady_clock::now();
        std::vector<std::string> proposed;
        bool prior_fast_used=false;
        ByteView check;
        if(prior_fast){
            prior_fast_used=true;
            check=prior_check;
            proposed=prior_specs;
            // Reuse the last completed search's strongest validation
            // candidates too, not just its winner.  A block may alternate
            // between two transforms (e.g. xmill vs pagereorder); carrying the
            // runner-up keeps the fast path from locking onto only one.
            for(const auto& ir:prior->alternates(block.size(),prior_context)){
                if(proposed.size()>=12)break;
                if(!ir.empty()&&std::find(proposed.begin(),proposed.end(),ir)==proposed.end())
                    proposed.push_back(ir);
            }
            for(const char* plain:{"cm.v1","lzma2.xz.v1(level=6,extreme=0)","zstd.v1(level=3)"})
                if(std::find(proposed.begin(),proposed.end(),plain)==proposed.end())
                    proposed.emplace_back(plain);
            t.profile_bytes=prior_check.size();
            search.event("[generic prior fast path]",block.size(),0,true);
        }else{
            proposed=search.proposals(block,result.chain,tested);
            // v62: union a second, larger discovery sample into the same
            // candidate pool.  The default is a 48 KiB second pass for blocks
            // up to 32 MiB; the short-sample candidates are never discarded.
            // `AC_EXP_SAMPLE2=0` disables it; a nonzero value overrides the
            // size (and `AC_EXP_SAMPLE2_AT=mid|tail` selects another window).
            const char* s2env=std::getenv("AC_EXP_SAMPLE2");
            const unsigned long s2=s2env?std::strtoul(s2env,nullptr,10):49152ul;
            const bool sample2_allowed=s2env?true:(block.size()<=(32u<<20));
            const size_t base_sample=(block.size()<(64u<<10)?24576u:12288u);
            size_t sample_offset=0;
            const size_t s2len=std::min<size_t>(size_t(s2),block.size());
            if(const char* at=std::getenv("AC_EXP_SAMPLE2_AT")){
                const std::string which(at);
                if(which=="mid")sample_offset=((block.size()-s2len)/2)&~size_t(7);
                else if(which=="tail")sample_offset=(block.size()-s2len)&~size_t(7);
                else if(which=="prefix")sample_offset=0;
            }else if(block.size()>(512u<<10)){
                // v66: for blocks above 512 KiB a suffix window sees structure
                // the prefix misses (e.g. sgi_crash's tail DAG).  Small blocks
                // keep the prefix window; the first search always keeps its
                // short prefix sample in every case.
                sample_offset=(block.size()-s2len)&~size_t(7);
            }
            if(sample2_allowed&&s2>=4096&&s2<=65536&&(size_t(s2)!=base_sample||sample_offset>0)){
                dynamic::Search search2(config,block.size(),cache);
                search2.set_sample_cap(size_t(s2));
                search2.set_sample_offset(sample_offset);
                auto extra=search2.proposals(block,result.chain,tested);
                for(const auto& ir:extra){
                    if(std::find(proposed.begin(),proposed.end(),ir)==proposed.end())proposed.push_back(ir);
                    auto sc=search2.generic_sample_cost.find(ir);
                    if(sc!=search2.generic_sample_cost.end())
                        search.generic_sample_cost.try_emplace(ir,sc->second);
                }
                if(std::getenv("AC_GENERIC_DEBUG"))
                    std::fprintf(stderr,"SAMPLE2 cap=%lu base=%zu off=%zu extra=%zu total=%zu\n",s2,base_sample,sample_offset,extra.size(),proposed.size());
            }
            // No fast path yet: still offer the current streak leader to the
            // normal pool so it can win again and establish a longer streak.
            if(prior&&block.size()<=(32u<<20)){
                std::string ir;unsigned hits=0;
                if(prior->front(block.size(),1,ir,hits,prior_context)&&!ir.empty()&&
                   dynamic::rle_preprocessor_only(ir)&&
                   dynamic::full_shape_applicable(ir,block.size())&&
                   std::find(proposed.begin(),proposed.end(),ir)==proposed.end())
                    proposed.push_back(ir);
            }
        }
        const auto prof1=std::chrono::steady_clock::now();
        struct Ranked{std::string ir;uint64_t val=UINT64_MAX;bool applicable=false;size_t order=0;};
        std::vector<Ranked> ranked;
        // Per-candidate accounting for the whole-block pool.  The trace is
        // encoder-only: a reader never sees or trusts these encoder decisions.
        auto& ledger=t.candidates;
        ledger.reserve(proposed.size());
        for(size_t i=0;i<proposed.size();++i){
            UnifiedTrace::Candidate c;
            c.id=unsigned(i);c.chain=proposed[i];
            c.disposition="pool";c.reason="not_validated";
            auto sc=search.generic_sample_cost.find(proposed[i]);
            if(sc!=search.generic_sample_cost.end())
                c.sample_bytes=uint64_t(std::max(0.0,sc->second));
            ledger.push_back(std::move(c));
        }
        auto mark=[&](size_t i,const char* disposition,const char* reason){
            if(i<ledger.size()){ledger[i].disposition=disposition;ledger[i].reason=reason;}
        };
        auto root_family=[](const std::string& ir){
            const size_t a=ir.rfind("in:",0)==0?3:0;
            const auto e=ir.find_first_of(".:(",a);
            return ir.substr(a,e==std::string::npos?ir.size()-a:e-a);
        };
        // A 64 KiB validation encode is the dominant search cost.  Validate
        // a bounded, family-diverse pool instead of all 48 sample proposals:
        // plain terminals, one representative of every first-operator family
        // (so BWT/recordcols/jsonarray-style full-block reversals remain
        // visible), then fill the remaining slots by sample rank.  Large blocks
        // keep the full pool; their validation input fits in the existing
        // 64 MiB probe budget.
        std::set<size_t> validation_pool;
        if(proposed.size()>24&&block.size()<=(32u<<20)){
            size_t cap=512;
            if(const char* e=std::getenv("AC_EXP_VALIDATE_CAP")){
                const unsigned long v=std::strtoul(e,nullptr,10);
                if(v>=3&&v<=512)cap=size_t(v);
            }
            auto add_pool=[&](size_t i){
                if(i<ledger.size()&&validation_pool.size()<cap)validation_pool.insert(i);
            };
            auto find_pool=[&](std::string_view ir)->size_t{
                for(size_t i=0;i<ledger.size();++i)if(ledger[i].chain==ir)return i;
                return ledger.size();
            };
            for(const char* plain:{"cm.v1","lzma2.xz.v1(level=6,extreme=0)","zstd.v1(level=3)"})
                add_pool(find_pool(plain));
            std::vector<size_t> order(ledger.size());
            std::iota(order.begin(),order.end(),size_t(0));
            std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){
                if(ledger[a].sample_bytes!=ledger[b].sample_bytes)
                    return ledger[a].sample_bytes<ledger[b].sample_bytes;
                return a<b;
            });
            std::set<unsigned> classes;
            for(size_t i:order)if(classes.insert(dynamic::topology_class(ledger[i].chain)).second)add_pool(i);
            std::set<std::string> backends;
            for(size_t i:order)if(backends.insert(dynamic::backend_signature(ledger[i].chain)).second)add_pool(i);
            std::set<std::string> shapes;
            for(size_t i:order)if(shapes.insert(dynamic::topology_key(ledger[i].chain)).second)add_pool(i);
            std::set<std::string> families;
            for(size_t i:order)
                if(families.insert(root_family(ledger[i].chain)).second)add_pool(i);
            for(size_t i:order)add_pool(i);
        }
        if(check.empty()&&block.size()>=(96u<<10)){
            check=make_check();
            if(search.spend(check.size())){
                uint64_t base=UINT64_MAX;
                for(auto name:{"zstd.v1(level=3)","lzma2.xz.v1(level=6,extreme=0)","cm.v1"}){
                    try{
                        auto g=parse_chain(name);
                        auto y=cache.measure(g,check);
                        base=std::min(base,y.bytes()+graph_entry_bytes(g));
                    }catch(const Error&){}
                }
                t.baseline_validation_bytes=base;
            }
        }
        for(size_t i=0;i<proposed.size();++i){
            auto& ir=proposed[i];
            if(!validation_pool.empty()&&!validation_pool.contains(i)){
                mark(i,"not_selected","sample_rank_outside_validation_shortlist");
                continue;
            }
            if(!dynamic::rle_preprocessor_only(ir)){mark(i,"invalid","rle_terminal_not_preprocessor");continue;}
            if(!dynamic::full_shape_applicable(ir,block.size())){mark(i,"invalid","full_shape_not_applicable");continue;}
            GraphChain graph;
            try{graph=materialize(ir);}catch(const Error&){mark(i,"invalid","materialize_error");continue;}
            if(chain_key(graph)==chain_key(result.chain)){mark(i,"duplicate","incumbent");continue;}
            if(tested.contains(chain_key(graph))){mark(i,"duplicate","already_measured");continue;}
            if(check.empty()){ranked.push_back({ir,0,false,i});mark(i,"validated","no_validation_window");continue;}
            if(!search.spend(check.size())){
                // v63: validation budget exhaustion must not collapse the
                // pool to one candidate.  Keep every remaining proposal as
                // unvalidated and let the normal sample-order fallback choose
                // from all of them; all ledger rows now have a terminal state.
                for(size_t j=i;j<proposed.size();++j){
                    ranked.push_back({proposed[j],0,false,j});
                    mark(j,"not_validated","validation_budget_exhausted");
                }
                break;
            }
            try{
                auto y=cache.measure(graph,check);
                const auto val=y.bytes()+graph_entry_bytes(graph);
                ranked.push_back({ir,val,true,i});
                ledger[i].validation_bytes=val;
                ledger[i].disposition="validated";ledger[i].reason="pending_full_selection";
                search.event(ir+" [generic check bytes "+std::to_string(y.bytes())+"]",check.size(),uint64_t(y.bytes()));
            }catch(const Error&){
                ranked.push_back({ir,0,false,i});
                mark(i,"validation_not_applicable","validation_threw");
            }
        }
        const auto prof2=std::chrono::steady_clock::now();
        std::vector<const Ranked*> applicable;
        for(auto& r:ranked)if(r.applicable)applicable.push_back(&r);
        std::stable_sort(applicable.begin(),applicable.end(),[](auto a,auto b){return a->val<b->val;});
        // Experimental small-block ordering: when no 64 KiB validation window
        // exists, the sample price is the only measured signal.  Proposal
        // order is not sample order; sort by sample bytes and let family
        // representatives be drawn from that same measured order.
        const char* sample_order_env=std::getenv("AC_EXP_SAMPLE_ORDER");
        const char* toponly_env=std::getenv("AC_EXP_CHOSEN_TOPONLY");
        const bool exp_sample_order=!sample_order_env||std::string(sample_order_env)!="0";
        const bool exp_valfirst=std::getenv("AC_EXP_CHOSEN_VALFIRST")!=nullptr;
        const bool exp_toponly=!toponly_env||std::string(toponly_env)!="0";
        std::vector<const Ranked*> sample_order;
        if(exp_sample_order){
            for(auto& r:ranked)sample_order.push_back(&r);
            std::stable_sort(sample_order.begin(),sample_order.end(),[&](auto a,auto b){
                const auto sa=ledger[a->order].sample_bytes,sb=ledger[b->order].sample_bytes;
                if(sa!=sb)return sa<sb;
                return a->order<b->order;
            });
        }
        auto sample_view=[&](){
            std::vector<const Ranked*> v;
            if(exp_sample_order)return sample_order;
            for(auto& r:ranked)v.push_back(&r);
            return v;
        };
        for(size_t i=0;i<applicable.size();++i)
            ledger[applicable[i]->order].validation_rank=int64_t(i+1);
        // Budgeted whole-block trial order.  The plain mature terminals anchor
        // the comparison; the best completed-graph validation candidates come
        // next; the strongest pure-sample candidate keeps one bounded chance
        // when its complete-document transform cannot be validated on a middle
        // window; family representatives then keep high-cost/long-context
        // alternatives from being crowded out.
        std::vector<const Ranked*> chosen;
        std::set<size_t> chosen_orders;
        auto find_ir=[&](std::string_view ir)->const Ranked*{
            for(auto& r:ranked)if(r.ir==ir)return &r;
            return nullptr;
        };
        auto add_ranked=[&](const Ranked* r,const char* why)->bool{
            if(!r||chosen.size()>=size_t(search.full_limit())||!chosen_orders.insert(r->order).second)return false;
            chosen.push_back(r);
            if(std::getenv("AC_GENERIC_DEBUG"))
                std::fprintf(stderr,"CHOSEN_WHY %s: %s\n",why,r->ir.c_str());
            return true;
        };
        const bool large_block=block.size()>(32u<<20);
        if(!large_block){
            std::set<unsigned> protected_classes;
            auto admit_shape=[&](const Ranked* r){
                if(protected_classes.insert(dynamic::topology_class(r->ir)).second)
                    add_ranked(r,"independent_topology");
            };
            for(auto* r:applicable)admit_shape(r);
            for(auto* r:sample_view())admit_shape(r);
            std::set<std::string> protected_backends;
            auto admit_backend=[&](const Ranked* r){
                if(protected_backends.insert(dynamic::backend_signature(r->ir)).second)
                    add_ranked(r,"independent_backend");
            };
            for(auto* r:applicable)admit_backend(r);
            for(auto* r:sample_view())admit_backend(r);
            // A complete input can be legal even if a disjoint middle window
            // is not. Charge one member of the existing full-trial budget,
            // not an unbounded retry. No filename, format or codec priors.
            const Ranked* boundary=nullptr;
            for(const auto& r:ranked){
                const auto& x=ledger[r.order];
                if(r.applicable || x.reason!="validation_threw" || !x.sample_bytes)continue;
                if(!boundary || x.sample_bytes<ledger[boundary->order].sample_bytes)
                    boundary=&r;
            }
            if(add_ranked(boundary,"boundary_sample_representative"))
                search.event(boundary->ir+" [generic boundary representative]",0,0);
            if(exp_toponly&&!applicable.empty()){
                // Ratio-first experimental selection: validation is measured
                // on a disjoint 64 KiB window, so for most blocks it is a
                // better whole-block predictor than the 12 KiB sample.  Keep
                // room for one sample anchor, two plain mature terminals and
                // up to `family_slots` root-family representatives, then spend
                // the rest in validation order.  v65: without the family slots
                // a flood of strong single-leaf variants can push an entire
                // family (e.g. recordcols->cm) below chosen 32; reserving one
                // slot per outstanding root family restores that coverage.
                const size_t reserve=3;
                size_t family_slots=4;
                if(const char* fenv=std::getenv("AC_EXP_FAMILY_SLOTS")){
                    const long v=std::strtol(fenv,nullptr,10);
                    family_slots=v<0?0:(v>8?8:size_t(v));
                }
                for(auto* r:applicable){
                    if(chosen.size()+reserve+family_slots>=size_t(search.full_limit()))break;
                    add_ranked(r,"validation_top");
                }
                for(auto* r:sample_view())if(add_ranked(r,"sample_top"))break;
                add_ranked(find_ir("cm.v1"),"plain_terminal");
                add_ranked(find_ir("lzma2.xz.v1(level=6,extreme=0)"),"plain_terminal");
                std::set<std::string> families;
                for(auto* r:chosen)families.insert(root_family(r->ir));
                size_t family_added=0;
                for(auto* r:applicable)
                    if(family_added<family_slots&&families.insert(root_family(r->ir)).second){
                        if(add_ranked(r,"family_representative"))++family_added;
                        else break;
                    }
                for(auto* r:applicable)add_ranked(r,"validation_order");
                for(auto* r:sample_view())add_ranked(r,"sample_order");
            }else{
            // The two strongest prefix-sample candidates keep their v47
            // priority.  Plain mature terminals follow immediately: without
            // these anchors, a complete-document-only sample candidate plus
            // validation-ranked transforms can consume the whole trial set
            // and leave a block at Store (observed on 9.8 MB JSON).
            unsigned sample_added=0;
            for(auto* r:sample_view()){
                if(sample_added>=2)break;
                if(add_ranked(r,"sample_top"))++sample_added;
            }
            add_ranked(find_ir("cm.v1"),"plain_terminal");
            add_ranked(find_ir("lzma2.xz.v1(level=6,extreme=0)"),"plain_terminal");
            // The three best completed-graph validation entries overall (not
            // three new entries beyond the sample anchors) receive priority.
            for(size_t i=0;i<applicable.size()&&i<3;++i)
                add_ranked(applicable[i],"validation_top");
            // One more by validation rank: compound variants such as
            // wrt->recordcols->cm can dominate the plain family representative
            // on the complete block while staying outside the top three.  New
            // families then get their own slots in the pass below.
            std::set<std::string> families;
            for(auto* r:chosen)families.insert(root_family(r->ir));
            // Up to two validation-ranked challengers.  The second slot is
            // reserved for a *longer compound chain in an already-represented
            // root family* (e.g. wrt->recordcols->cm beside wrt->cm); a same-
            // length sibling does not get a second slot, so ordinary family
            // representatives keep their budget.
            auto chain_nodes=[](const std::string& ir){
                size_t nodes=1;
                for(size_t pos=0;(pos=ir.find("->",pos))!=std::string::npos;pos+=2)++nodes;
                return nodes;
            };
            for(unsigned next_n=0;next_n<2;++next_n){
                const Ranked* next_pick=nullptr;
                for(auto* r:applicable)
                    if(!chosen_orders.contains(r->order)){next_pick=r;break;}
                if(!next_pick)break;
                if(next_n==1){
                    const auto fam=root_family(next_pick->ir);
                    bool represented=false;size_t max_nodes=0;
                    for(auto* c:chosen)if(root_family(c->ir)==fam){
                        represented=true;
                        max_nodes=std::max(max_nodes,chain_nodes(c->ir));
                    }
                    if(!represented||chain_nodes(next_pick->ir)<=max_nodes)break;
                }
                if(!add_ranked(next_pick,"validation_next_compound"))break;
            }
            if(!exp_valfirst){
                for(auto* r:applicable)
                    if(families.insert(root_family(r->ir)).second)add_ranked(r,"family_representative");
                if(exp_sample_order)
                    for(auto* r:sample_order)
                        if(families.insert(root_family(r->ir)).second)add_ranked(r,"family_representative");
            }
            add_ranked(find_ir("zstd.v1(level=3)"),"plain_terminal");
            for(auto* r:applicable)add_ranked(r,"validation_order");
            if(exp_valfirst){
                for(auto* r:applicable)
                    if(families.insert(root_family(r->ir)).second)add_ranked(r,"family_representative");
                if(exp_sample_order)
                    for(auto* r:sample_order)
                        if(families.insert(root_family(r->ir)).second)add_ranked(r,"family_representative");
            }
            for(auto* r:sample_view())add_ranked(r,"sample_order");
            }
        }else{
            // Pure terminals are already fully measured outside this budget.
            for(auto* r:applicable)add_ranked(r,"large_validated_structure");
            for(auto* r:sample_view())add_ranked(r,"large_sample_structure");
        }
        // Candidates not admitted to the whole-block budget are accounted for
        // now.  Chosen rows stay pending until their full trial is resolved.
        for(auto& r:ranked){
            if(chosen_orders.contains(r.order))continue;
            if(ledger[r.order].disposition=="validated"){
                ledger[r.order].disposition="not_selected";
                ledger[r.order].reason="validation_rank_outside_budget";
            }else if(ledger[r.order].disposition=="validation_not_applicable"){
                ledger[r.order].disposition="not_selected";
                ledger[r.order].reason="validation_not_applicable_not_selected";
            }
        }
        if(std::getenv("AC_GENERIC_DEBUG")){
            std::fprintf(stderr,"CHOSEN (%zu/%zu):\n",chosen.size(),ranked.size());
            for(auto* r:chosen)std::fprintf(stderr,"  val=%llu app=%d %s\n",
                (unsigned long long)r->val,(int)r->applicable,r->ir.c_str());
        }
        auto ir_nodes=[](const std::string& ir){
            size_t nodes=1;
            for(size_t pos=0;(pos=ir.find("->",pos))!=std::string::npos;pos+=2)++nodes;
            return nodes;
        };
        // v55: use the no-position benefit model to put the most likely
        // whole-block improvements first.  It only reorders the already chosen
        // set (same candidates, same 7-trial cap, same ledger); the state
        // early-stop model then sees the reordered remainder.  Disabled when a
        // cross-block prior exists, matching the single-block training domain.
        if(config.generic_model_early_stop&&
           !std::getenv("AC_GENERIC_NO_MODEL_ORDER")&&
           !(prior&&prior->streak(block.size(),prior_context)>0)&&chosen.size()>1){
            uint64_t best_validation_all=UINT64_MAX;
            for(const auto& c:ledger)
                if(c.validation_bytes>0)best_validation_all=std::min(best_validation_all,c.validation_bytes);
            const double bsz=double(std::max<size_t>(1,block.size()));
            auto terminal_of=[](const std::string& ir){
                if(ir.find("zstd")!=std::string::npos)return std::string("zstd");
                if(ir.find("lzma2")!=std::string::npos)return std::string("lzma2");
                if(ir.find("->cm.v1")!=std::string::npos||
                   (ir.size()>=5&&ir.compare(ir.size()-5,5,"cm.v1")==0))return std::string("cm");
                return std::string("other");
            };
            std::vector<std::pair<double,const Ranked*>> ordered;
            for(auto* r:chosen){
                const auto& c=ledger[r->order];
                const double sb=double(c.sample_bytes),val=double(c.validation_bytes);
                size_t sample_rank=1;
                for(const auto& x:ledger)if(x.sample_bytes<c.sample_bytes)++sample_rank;
                const std::string root=root_family(r->ir),term=terminal_of(r->ir);
                std::array<double,generic_benefit_model::feature_count> x{};
                size_t fi=0;
                x[fi++]=sb/bsz;
                x[fi++]=val/bsz;
                x[fi++]=val>0?1.0:0.0;
                x[fi++]=(val>0&&best_validation_all!=UINT64_MAX)
                    ?(val-double(best_validation_all))/bsz:0.0;
                x[fi++]=val>0?double(c.validation_rank):-1.0;
                x[fi++]=double(sample_rank);
                x[fi++]=double(ir_nodes(r->ir));
                x[fi++]=plain_terminal(r->ir)?1.0:0.0;
                x[fi++]=double(t.baseline_validation_bytes)/bsz;
                x[fi++]=double(incumbent)/bsz;
                for(size_t j=0;j<generic_benefit_model::root_count;++j)
                    x[fi++]=(root==generic_benefit_model::root_names[j])?1.0:0.0;
                for(size_t j=0;j<generic_benefit_model::terminal_count;++j)
                    x[fi++]=(term==generic_benefit_model::terminal_names[j])?1.0:0.0;
                ordered.push_back({generic_benefit_model::probability(x),r});
            }
            std::stable_sort(ordered.begin(),ordered.end(),[](const auto& a,const auto& b){
                return a.first>b.first;
            });
            chosen.clear();
            for(const auto& x:ordered)chosen.push_back(x.second);
            search.event("[generic full benefit order]",block.size(),0,true);
        }
        size_t full_exec_cap=size_t(search.full_limit());
        // With the benefit model ordering active (same single-block domain as
        // training), the top four ordered candidates contain the block winner
        // on every public trace except Spark_2k, where the fifth candidate is
        // the validation winner (validation_rank==1).  Review ooffice also
        // needs the fifth candidate, which is validation rank 2.  Run four
        // trials by default; run the fifth only when it is validation rank<=2.
        // The chosen set stays seven for ledger accounting.  Prior-seeded
        // blocks and AC_GENERIC_NO_MODEL_ORDER keep the full seven-trial budget.
        if(!config.dynamic_quality&&config.generic_search&&config.generic_model_early_stop&&
           search.full_limit()<=7&&
           !std::getenv("AC_GENERIC_NO_MODEL_ORDER")&&
           !(prior&&prior->streak(block.size(),prior_context)>0)){
            const size_t full_limit_base=full_exec_cap;
            full_exec_cap=std::min<size_t>(4,full_limit_base);
            if(chosen.size()>4&&ledger[chosen[4]->order].validation_rank<=2)
                full_exec_cap=std::min<size_t>(5,full_limit_base);
        }
        if(const char* e=std::getenv("AC_GENERIC_FULL_EXEC_CAP")){
            const unsigned long v=std::strtoul(e,nullptr,10);
            if(v>=1&&v<=search.full_limit())full_exec_cap=size_t(v);
        }
        if(std::getenv("AC_GENERIC_DEBUG")&&chosen.size()>4)
            std::fprintf(stderr,"FULLCAP=%zu fifth_rank=%lld fifth=%s\n",full_exec_cap,
                (long long)ledger[chosen[4]->order].validation_rank,chosen[4]->ir.c_str());
        unsigned full=0;
        std::string selected_label;uint64_t selected_cost=0;bool selected=false;
        int best_candidate=-1;
        std::string stop_reason;
        unsigned work_skipped=0;
        uint64_t best_validation_so_far=UINT64_MAX;
        for(size_t ci=0;ci<chosen.size();++ci){
            auto* r=chosen[ci];
            // Trained, encoder-only early stop from real v53 traces.  Only
            // fires after four actual full trials, once a prior trial beat the
            // incumbent, and only when every remaining chosen candidate was
            // validated at rank > 5.  The decision is auditable in the trace.
            if(!config.dynamic_quality&&config.generic_model_early_stop&&search.full_limit()<=7&&!prior_fast_used&&
               !std::getenv("AC_GENERIC_NO_MODEL_STOP")&&
               !(prior&&prior->streak(block.size(),prior_context)>0)&&
               full>=generic_stop_model::min_full_trials&&ci<chosen.size()){
                size_t rem=chosen.size()-ci;
                size_t rem_has_val=0,rem_plain=0;
                uint64_t rem_min_val=UINT64_MAX;
                int rem_min_rank=99;
                size_t rem_nodes_max=0;
                for(size_t j=ci;j<chosen.size();++j){
                    const auto order=chosen[j]->order;
                    const auto val=ledger[order].validation_bytes;
                    if(val>0){
                        ++rem_has_val;
                        rem_min_val=std::min(rem_min_val,val);
                        if(ledger[order].validation_rank>0)
                            rem_min_rank=std::min(rem_min_rank,
                                int(ledger[order].validation_rank));
                    }
                    if(plain_terminal(chosen[j]->ir))++rem_plain;
                    rem_nodes_max=std::max(rem_nodes_max,ir_nodes(chosen[j]->ir));
                }
                const size_t rem_noval=rem-rem_has_val;
                if(best<incumbent&&rem_noval==0&&
                   rem_min_rank>=generic_stop_model::min_remaining_validation_rank){
                    const double bsz=double(std::max<size_t>(1,block.size()));
                    std::array<double,generic_stop_model::feature_count> x={
                        double(full),double(rem),double(rem_has_val),double(rem_noval),
                        rem_min_val==UINT64_MAX?0.0:double(rem_min_val)/bsz,
                        (rem_min_val!=UINT64_MAX&&best_validation_so_far!=UINT64_MAX)
                            ?(double(rem_min_val)-double(best_validation_so_far))/bsz:0.0,
                        best_validation_so_far==UINT64_MAX?0.0:double(best_validation_so_far)/bsz,
                        double(best)/bsz,best<incumbent?1.0:0.0,
                        double(t.baseline_validation_bytes)/bsz,double(incumbent)/bsz,
                        double(rem_nodes_max),double(rem_plain)};
                    const double probability=generic_stop_model::probability(x);
                    if(probability<generic_stop_model::probability_threshold){
                        stop_reason="model_early_stop";
                        search.event(r->ir+" [generic full model early stop] p="+
                            std::to_string(probability),block.size());
                        break;
                    }
                }
            }
            if(full>=full_exec_cap){stop_reason="full_budget_exhausted";break;}
            check_deadline(config.deadline);
            GraphChain graph;
            try{graph=materialize(r->ir);}catch(const Error&){mark(r->order,"invalid","materialize_error");continue;}
            if(chain_key(graph)==chain_key(result.chain)){mark(r->order,"duplicate","incumbent");continue;}
            if(tested.contains(chain_key(graph))){mark(r->order,"duplicate","already_measured");continue;}
            // Large-block work discipline: same cost caps as the legacy
            // dynamic stage, plus a proxy gate against the seeded terminal
            // baseline.  A 100 MB sample must not launch a 100 MB CM/BWT or
            // a pure-terminal retry that cannot beat the already-encoded
            // generic terminal portfolio.
            if(auto why=dynamic::backend_port_limit(r->ir,block.size(),search.known_port_widths);!why.empty()){
                mark(r->order,"skipped",why.data());++work_skipped;
                search.event(r->ir+" [generic full port cap "+std::string(why)+"]",block.size());continue;
            }
            if(block.size()>(32u<<20)){
                const bool plain=r->ir=="cm.v1"||r->ir=="lzma2.xz.v1(level=6,extreme=0)"||
                    r->ir=="zstd.v1(level=3)";
                if(plain||(r->val!=UINT64_MAX&&t.baseline_validation_bytes&&
                           r->val>=t.baseline_validation_bytes)){
                    mark(r->order,"skipped","full_proxy_skip");
                    ++work_skipped;
                    search.event(r->ir+" [generic large-block proxy skip]",block.size(),r->val);
                    continue;
                }
            }
            ++full;++search.full_trials;
            if(r->val>0)best_validation_so_far=std::min(best_validation_so_far,r->val);
            if(config.stats){++config.stats->mature_trials;++config.stats->search_full_trials;}
            StageBudgetTimer full_timer(config.stats?&config.stats->generic_full_us:nullptr);
            search.event(r->ir+" [generic full trial begin]",block.size());
            try{
                auto y=encode_chain(graph,block);tested.insert(chain_key(graph));
                const uint64_t cost=payload_size(y)+graph_entry_bytes(graph);
                ledger[r->order].full_bytes=cost;
                if(cost>=best){
                    mark(r->order,"full_rejected","full_byte_guard");
                    search.event(r->ir+" [generic full byte guard]",block.size(),cost);
                    continue;
                }
                auto inverse=decode_chain(graph,y.data,y.node_metadata);
                if(inverse.size()!=block.size()||!std::equal(inverse.begin(),inverse.end(),block.begin())){
                    mark(r->order,"full_rejected","full_inverse_mismatch");
                    search.event(r->ir+" [generic inverse mismatch]",block.size(),cost);
                    continue;
                }
                if(best_candidate>=0){
                    ledger[size_t(best_candidate)].disposition="superseded";
                    ledger[size_t(best_candidate)].reason="superseded_by_lower_full_cost";
                }
                best=cost;result.chain=std::move(graph);result.metadata=std::move(y.node_metadata);result.payload=std::move(y.data);
                selected=true;selected_cost=cost;best_candidate=int(r->order);
                ledger[r->order].disposition="best";
                ledger[r->order].reason="improved_pending_final";
                selected_label=(result.chain.size()==1&&result.chain.front().codec=="dag.v1")
                    ?r->ir:chain_to_text(result.chain);
                search.event(r->ir+" [generic full candidate]",block.size(),cost,true);
            }catch(const Error&){
                mark(r->order,"full_rejected","full_not_applicable");
                search.event(r->ir+" [generic full not applicable]",block.size());
            }
        }
        const auto prof3=std::chrono::steady_clock::now();
        if(std::getenv("AC_GENERIC_TIMING")){
            auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
            std::fprintf(stderr,"TIMING proposals=%.0f validation=%.0f full=%.0f proposed=%zu ranked=%zu chosen=%zu full=%u calls=%llu\n",
                ms(prof0,prof1),ms(prof1,prof2),ms(prof2,prof3),proposed.size(),ranked.size(),chosen.size(),full,
                (unsigned long long)search.trace.probe_calls);
        }
        if(selected){
            t.decision="dynamic_graph:generic_chosen";
            search.event(selected_label+" [selected]",block.size(),selected_cost,true,true);
            if(best_candidate>=0){
                ledger[size_t(best_candidate)].disposition="selected";
                ledger[size_t(best_candidate)].reason="generic_full_selected";
            }
            if(config.stats)++config.stats->mature_wins;
        }
        if(prior&&selected&&best_candidate>=0){
            std::vector<std::string> shortlist;
            shortlist.push_back(ledger[size_t(best_candidate)].chain);
            for(auto* r:applicable){
                if(shortlist.size()>=7)break;
                if(std::find(shortlist.begin(),shortlist.end(),r->ir)==shortlist.end())
                    shortlist.push_back(r->ir);
            }
            prior->record(shortlist.front(),block.size(),shortlist,prior_context);
        }
        if(prior_fast_used)
            stop_reason=selected?"prior_fast_path":"prior_fast_no_gain";
        // Resolve rows still pending after the full-trial loop.  These were
        // chosen but not reached (budget or validation-gap early stop).
        bool any_pending=false;
        for(auto* r:chosen){
            const auto& d=ledger[r->order].disposition;
            if(d=="validated"||d=="validation_not_applicable"){any_pending=true;break;}
        }
        if(stop_reason.empty())stop_reason=any_pending?
            "full_budget_exhausted":(chosen.empty()?"no_chosen_candidates":
                (full==0&&work_skipped?"large_block_work_or_proxy_cap":"all_chosen_complete"));
        for(auto* r:chosen){
            if(ledger[r->order].disposition=="validated"||
               ledger[r->order].disposition=="validation_not_applicable"){
                ledger[r->order].disposition="not_selected";
                ledger[r->order].reason="full_budget_exhausted";
            }
        }
        if(t.decision=="dynamic_graph:generic_no_gain"){
            t.stop_reason=stop_reason;
            if(proposed.empty())t.decision="dynamic_graph:no_proposal";
            else if(search.budget_hit)t.decision="dynamic_graph:budget_no_gain";
        }else if(t.decision=="dynamic_graph:generic_chosen"){
            t.stop_reason=stop_reason;
        }
        check_deadline(config.deadline);finish();return;
    }
    if(!config.dynamic_quality){challenge_once(block,result,config,tested,cache);return;}
    auto ordinary=config;
    ordinary.dynamic_quality=false;ordinary.dynamic_quality_portfolio=false;
    ordinary.dynamic_quality_legacy=false;ordinary.dynamic_factorized_full=false;ordinary.dynamic_beam=false;
    ordinary.dynamic_deflate=false;ordinary.dynamic_model.reset();
    DynamicUsage used=challenge_once(block,result,ordinary,tested,cache);
    auto extra=config;extra.dynamic_beam=true;
    if(config.dynamic_quality_portfolio){
        auto original=extra;original.dynamic_quality_legacy=true;
        used+=challenge_once(block,result,original,tested,cache);
    }
    extra.dynamic_quality_legacy=false;
    used+=challenge_once(block,result,extra,tested,cache);
    const unsigned phases=config.dynamic_quality_portfolio?2:1;
    const DynamicUsage cap{dynamic::Search::max_actions+phases*384,
        dynamic::Search::max_full+phases*3,dynamic::Search::byte_budget+phases*(8u<<20)};
    if(used.calls<=cap.calls&&used.full<=cap.full&&used.bytes<=cap.bytes)
        challenge_run_post(block,result,config,tested,{cap.calls-used.calls,cap.full-used.full,cap.bytes-used.bytes},used,cache);
    if(used.calls<=cap.calls&&used.full<=cap.full&&used.bytes<=cap.bytes)
        challenge_residual_post(block,result,config,tested,{cap.calls-used.calls,cap.full-used.full,cap.bytes-used.bytes},cache);
}
} // namespace ac
