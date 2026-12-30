// Encoder-only unified resource constrained graph search.
#if defined(__MINGW32__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 16 && __GNUC_MINOR__ == 2
#pragma GCC optimize("no-tree-vrp")
#endif
#include "dynamic_graph.hpp"
#include "dynamic_residual_ops.hpp"
#include "dynamic_residual_search.hpp"
#include "ac/archive_cost.hpp"
#include "ac/unified.hpp"
#include "backend_repr_probe.hpp"
#include "backend_branch_choice.hpp"
#include "codecs/adaptive_numeric_planes.hpp"
#include "codecs/deflate_tokens.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstring>
#include <numeric>
#include <optional>
#include <set>
#include <unordered_map>
namespace ac {
namespace {
uint64_t payload_size(const ChainEncodeResult& e) {
    return e.data.size()+e.total_metadata_bytes+4*e.node_metadata.size();
}
}
// Four-slot encoder-only reversible-tree search. This translation unit is
// included inside namespace ac. No dataset names, fixed chains or decoder state.
namespace free_auto {
using dynamic::Plan; using dynamic::Proposal; using dynamic::Stream; using dynamic::Kind;
using Path=std::vector<unsigned>;
constexpr unsigned slots=4, beam_width=4, actions_per_layer=200, leaf_limit=8;
constexpr size_t sample_cap=8192, sample_storage_cap=1u<<20;
struct Leaf {Path path;Stream data;};
struct State {Plan tree{"?",{}};std::vector<Leaf> leaves;size_t side=0;bool complete_root=false;};
struct Ready {Plan plan;uint64_t score=UINT64_MAX;std::string ir;unsigned depth=0;bool complete_root=false;std::shared_ptr<Plan> fast_variant;};
struct Ranked {State state;Ready fast,strong;};
struct Tally {unsigned generated=0,invalid=0,growth=0,beam_cut=0,action_cut=0,full_cut=0,shape_cut=0,layer_count=0,fit_prices=0,materialized=0,valid_fails=0,whole_views=0,whole_view_fail=0,whole_view_unchecked=0,dp_calls=0;uint64_t dp_transitions=0;uint64_t input_priced=0;std::map<std::string,unsigned> sample_refusals;};
Plan& at(Plan& p,const Path& path){auto* q=&p;for(auto i:path)q=&q->branches.at(i);return *q;}
unsigned forks(const Plan& p){unsigned n=p.branches.size()>1;for(const auto& c:p.branches)n+=forks(c);return n;}
unsigned real_depth(const Plan& p){unsigned d=0;for(const auto& b:p.branches)d=std::max(d,real_depth(b));return p.branches.empty()?0:1+d;}
std::string display(const Plan& p){if(auto c=dynamic::ordinary_chain(p))return *c;return dynamic::spec(p,true);}
GraphChain graph(const Plan& p){if(auto c=dynamic::ordinary_chain(p))return parse_chain(*c);return graph_from_text(dynamic::spec(p,true));}
std::string slots_text(unsigned d){return "logical_slots=4;real_depth="+std::to_string(d)+";null_padding="+std::to_string(slots-d);}
std::vector<std::string> backends(bool zstd_only){
    std::vector<std::string> out;
    for(const auto& d:CodecRegistry::instance().descriptors()){
        if(d.kind!=CodecKind::Store&&d.kind!=CodecKind::Complete&&d.kind!=CodecKind::Entropy)continue;
        // Explicit adaptive-Zstd is a terminal-domain constraint on this same
        // search. It must not pick a different compression backend.
        if(zstd_only&&d.id!="store.v1"&&d.id!="zstd.v1")continue;
        if(d.id=="zstd.v1"){for(int k:{1,3,9,19})out.push_back("zstd.v1(level="+std::to_string(k)+")");}
        else if(d.id=="lzma2.xz.v1")out.push_back("lzma2.xz.v1(level=6,extreme=0)");
        else out.push_back(d.id);
    }return out;
}
// Cheap individual actions only. One proposal cannot return another action or
// a terminal. NULL consumes a logical slot without changing bytes or metadata:
// X,NULL,Y and X,Y,NULL are represented by X,Y. Each depth can stop.
std::vector<Proposal> actions(const Stream& s) {
    std::vector<Proposal> p=dynamic::discover_uniform(s.bytes,s.kind);
    if(s.kind==Kind::Bytes){
        // Registered operators retain their own strict validators. Do not
        // replace failed validation with a permissive format-specific path.
        const auto& reg=CodecRegistry::instance();
        for(const auto& d:reg.descriptors())
            if(d.kind==CodecKind::Transform&&d.invertible){
                // A cropped prefix is not an input for a complete-frame
                // DEFLATE parser. The complete source gets a dedicated
                // measured challenger; never label its missing EOCD invalid.
                if(d.id=="deflatetokens.v2")continue;
                if(d.id=="deflatetokens.v1"&&!tokenflate::detect(s.bytes))continue;
                p.push_back({d.id,1});
            }
        for(auto lag:backend_repr::xor_lags(s.bytes))
            p.push_back({"xorlag.v1(lag="+std::to_string(lag)+")",1});
        for(auto [id,arity]:std::vector<std::pair<const char*,unsigned>>{
            {"wordlex1",5},{"pageports1",5},{"binrecords1",5},{"periodic1",3},
            {"jsonarrayports1",5},{"jsoncolports1",5},{"htmllex1",5},
            {"zipdir1",2},{"jpegscan1",2},{"png",2},{"apngseq1",2},{"webpriff1",2},{"pdf",2},{"office",2},
            {"tensorports1",6},{"tflqports1",4},{"pcmres1",3},{"sqlpage1",6}
        })p.push_back({id,arity});
    } else if(s.kind==Kind::U32) p.push_back({"bytes",1});
    std::set<std::pair<std::string,unsigned>> seen;
    p.erase(std::remove_if(p.begin(),p.end(),[&](const auto& q){
        return !seen.emplace(q.op,q.arity).second ||
               (s.kind==Kind::U32&&q.op=="zigzag");
    }),p.end());return p;
}
// Hashes only select a bucket. Identity always requires an exact byte comparison.
// This cache is a pure terminal function of ONE byte stream and codec parameters;
// structural inverse records, typed port boundaries and graph charges never merge.
inline uint64_t residue_key(ByteView b) {
    uint64_t h=uint64_t(b.size())*0x9e3779b185ebca87ull;
    if(!b.empty()) { size_t step=std::max<size_t>(1,b.size()/32);
        for(size_t i=0;i<b.size();i+=step)h=(h^b[i])*1099511628211ull; }
    return h;
}
// Every profile uses this same candidate space. Only resource allocation
// changes. The rate model starts from operation throughput priors, not
// corpus-specific thresholds; actual sample measurements update it.
struct WorkMeter {
    using Clock=std::chrono::steady_clock;
    const PlannerConfig& cfg;
    Clock::time_point begun=Clock::now();
    uint64_t limit=0, probe_limit=0, probe_stage_limit=0, decode_limit=0, memory_limit=0;
    uint64_t refused=0, probe_refused=0, full_refused=0;
    std::unordered_map<std::string,std::pair<double,uint64_t>> rates;
    explicit WorkMeter(const PlannerConfig& c,size_t n):cfg(c) {
        const double scale=c.mode==CompressionMode::Fast?0.12:
            c.mode==CompressionMode::Extreme||c.mode==CompressionMode::Dense?4.0:1.0;
        double quota=(3000000.0+double(n)*0.025)*scale;
        if(c.resource_incumbent_only)
            quota=c.search_budget.encode_time_us?double(c.search_budget.encode_time_us):3000000.0+double(n)*.025;
        if(c.free_search_audit)quota*=2.0;
        if(c.search_budget.encode_time_us)quota=std::min(quota,double(c.search_budget.encode_time_us));
        if(auto b=c.archive_throughput;b&&b->total){
            const uint64_t remain=std::max<uint64_t>(n,b->total-std::min(b->total,b->committed.load()));
            const uint64_t members=std::max<uint64_t>(1,b->members_total-std::min(b->members_total,b->members_completed.load()));
            const double left=c.deadline==Deadline::max()?180e6:
                std::max(0.0,std::chrono::duration<double,std::micro>(c.deadline-begun).count());
            // Reserve work for remaining mandatory I/O and finalization.
            // The initial throughput prior is independent of input size/type.
            const double elapsed=b->started==Deadline::max()?0.0:
                std::chrono::duration<double>(begun-b->started).count();
            const auto done=b->committed.load();
            const double bw=done&&elapsed>0.2?std::max(1e6,double(done)/elapsed):160.0*1048576.0;
            const double floor_us=double(remain)/bw*1e6;
            const double share=0.5*double(n)/remain+0.5/double(members);
            const double available=std::max(0.0,left-floor_us-left*0.03);
            const double fraction=c.mode==CompressionMode::Fast?0.22:
                c.mode==CompressionMode::Extreme||c.mode==CompressionMode::Dense?0.92:0.65;
            std::lock_guard<std::mutex> lock(b->lock);
            const double fair=std::max(0.0,available-b->reserved_seconds*1e6)
                *std::max(1u,b->workers)*share*fraction;
            quota=std::min(quota,std::max(100.0+0.004*n,fair));
        }
        const auto end=std::min(c.deadline,c.search_soft_deadline);
        if(end!=Deadline::max())
            quota=std::min(quota,std::max(0.0,std::chrono::duration<double,std::micro>(end-begun).count()));
        limit=uint64_t(std::clamp(quota,0.0,1e12));
        probe_limit=limit*55/100;probe_stage_limit=probe_limit/5;
        decode_limit=c.search_budget.decode_time_us;
        memory_limit=c.search_budget.peak_memory_bytes;
    }
    uint64_t spent() const {
        return std::max<int64_t>(0,std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-begun).count());
    }
    bool available(bool probe=false)const{
        return Clock::now()<cfg.search_soft_deadline&&spent()<(probe?probe_stage_limit:limit);
    }
    bool permit(double work,bool probe,uint64_t memory=0) {
        const uint64_t elapsed=spent(), cap=probe?probe_stage_limit:limit;
        const auto end=std::min(cfg.deadline,cfg.search_soft_deadline);
        const double hard=end==Deadline::max()?1e15:
            std::chrono::duration<double,std::micro>(end-Clock::now()).count();
        if(elapsed<=cap&&work<=double(cap-elapsed)&&work<=hard&&
           (!memory_limit||memory<=memory_limit))return true;
        ++refused;if(probe)++probe_refused;else ++full_refused;return false;
    }
    static double prior(const std::string& name) {
        if(name=="store.v1")return .001;
        if(name.starts_with("zstd.v1(level=1)"))return .003;
        if(name.starts_with("zstd.v1(level=3)"))return .006;
        if(name.starts_with("zstd.v1(level=9)"))return .045;
        if(name.starts_with("zstd.v1(level=19)"))return .22;
        if(name.starts_with("cm"))return .9;
        if(name.starts_with("lzma2"))return .45;
        if(name.starts_with("bwt"))return .3;
        if(name.starts_with("deflatetokens"))return .15;
        return .035;
    }
    double cost(const std::string& name,size_t n)const {
        const double base=prior(name);
        auto it=rates.find(name);double rate=base;
        if(it!=rates.end()&&it->second.second) {
            const auto measured=it->second.first/double(it->second.second);
            const auto w=double(it->second.second)/(double(it->second.second)+32768.0);
            rate=std::clamp(base*(1-w)+measured*w,base*.25,base*12.0);
        }
        return 30.0+rate*double(n);
    }
    void learn(const std::string& name,size_t n,double us){
        if(!n||!std::isfinite(us))return;
        auto& v=rates[name];v.first+=us;v.second+=n;
    }
    double plan_cost(const Plan& p,size_t n)const{
        double sum=cost(p.op,n);
        if(p.branches.empty())return sum+double(n)*.002; // optimistic fast inverse, validated before selection
        for(const auto& child:p.branches)sum+=plan_cost(child,(n+p.branches.size()-1)/p.branches.size());
        return sum;
    }
    uint64_t plan_memory(const Plan& p,size_t n)const{
        const uint64_t m=uint64_t(n);uint64_t local=4*m+(2ull<<20);
        if(p.op.starts_with("zstd.v1(level=19)"))local+=128ull<<20;
        else if(p.op.starts_with("zstd"))local+=16ull<<20;
        else if(p.op.starts_with("lzma2"))local+=160ull<<20;
        else if(p.op.starts_with("cm"))local+=96ull<<20;
        else if(p.op.starts_with("bwt"))local+=24*m;
        else if(!p.branches.empty())local+=8*m;
        for(const auto& child:p.branches)
            local=std::max(local,4*m+plan_memory(child,(n+p.branches.size()-1)/p.branches.size()));
        return local;
    }
};
struct Prices {
    struct Entry {Bytes raw;std::map<std::string,uint64_t> costs;};
    std::unordered_map<uint64_t,std::vector<Entry>> memo;size_t memory=0;
    Tally& tally;const PlannerConfig& cfg;WorkMeter* meter=nullptr;
    std::map<std::string,GraphChain> compiled;
    size_t compiled_bytes=0,graph_hits=0,graph_misses=0;
    GraphChain compile(const Plan& p){
        const auto key=display(p);
        if(auto it=compiled.find(key);it!=compiled.end()){++graph_hits;return it->second;}
        ++graph_misses;auto g=graph(p);validate_chain(g);
        const auto charge=key.size()+graph_entry_bytes(g)+128;
        if(charge<=2*sample_storage_cap-compiled_bytes){
            compiled.emplace(key,g);compiled_bytes+=charge;
        }
        return g;
    }

    uint64_t get(const Bytes& b,const std::string& terminal){
        if(terminal=="cmchunk.v1"&&!b.empty()&&b.size()<=(32u<<20)){
            auto same=get(b,"cm.v1");return same==UINT64_MAX?same:same+12;
        }
        const auto id=residue_key(b);Entry* entry=nullptr;
        if(auto bucket=memo.find(id);bucket!=memo.end())for(auto& e:bucket->second)
            if(e.raw==b){entry=&e;break;}
        if(entry){auto i=entry->costs.find(terminal);if(i!=entry->costs.end())return i->second;}
        if(terminal=="store.v1")return b.size()+4;
        if(meter&&!meter->permit(meter->cost(terminal,b.size()),true,meter->plan_memory(Plan{terminal,{}},b.size())))return UINT64_MAX;
        check_deadline(cfg.deadline);uint64_t value=UINT64_MAX;
        const auto tick=std::chrono::steady_clock::now();
        try{auto z=encode_chain(compile(Plan{terminal,{}}),b);value=payload_size(z);}
        catch(const Error&){}
        if(meter)meter->learn(terminal,b.size(),std::chrono::duration<double,std::micro>(std::chrono::steady_clock::now()-tick).count());
        ++tally.fit_prices;tally.input_priced+=b.size();
        size_t charge=terminal.size()+128+(entry?0:b.size()+96);
        if(charge<=4*sample_storage_cap-memory){
            if(!entry){auto& bucket=memo[id];bucket.push_back({b,{}});entry=&bucket.back();}
            entry->costs.emplace(terminal,value);memory+=charge;
        }
        return value;
    }
};
// Per-block ordinary-node executor. Each cached result carries the actual inverse
// record. An equivalent suffix with the exact same byte input may reuse the codec
// output, but we still emit the original graph and its separate prefix metadata.
// No siblings, typed ports, lossy summaries, or different parameters are conflated.

// Bounded memo of exact bytes+codec parameters. It shares execution, not
// inverse metadata across unrelated graphs. Each emitted graph retains its
// own node inverse records and receives an independent final decode check.
struct FullMemo {
    struct Entry {std::string key;bool root=false;Bytes input;EncodeResult out;};
    ByteView original;
    size_t capacity=0,used=0,hits=0,misses=0,root_hits=0,root_misses=0;
    std::unordered_map<uint64_t,std::vector<Entry>> nodes;
    std::map<std::pair<std::string,unsigned>,std::vector<Bytes>> roots;
    FullMemo(ByteView b,uint64_t memory):original(b){
        capacity=memory?std::min<uint64_t>(64ull<<20,memory/8):64ull<<20;
    }
    EncodeResult step(const GraphNode& node,ByteView input){
        const auto key=node.codec+"|"+node.params.key();
        const auto hash=residue_key(input)^uint64_t(std::hash<std::string>{}(key));
        if(auto it=nodes.find(hash);it!=nodes.end())for(const auto& e:it->second){
            if(e.key!=key)continue;
            const ByteView prior=e.root?original:ByteView(e.input);
            if(prior.size()==input.size()&&std::equal(prior.begin(),prior.end(),input.begin())){
                ++hits;return e.out;
            }
        }
        ++misses;
        auto out=CodecRegistry::instance().require(node.codec).encode(input,node.params);
        const bool root=input.data()==original.data()&&input.size()==original.size();
        const size_t charge=key.size()+out.data.size()+out.metadata.size()+(root?0:input.size())+128;
        if(charge<=capacity-used){
            Entry e;e.key=key;e.root=root;if(!root)e.input.assign(input.begin(),input.end());e.out=out;
            nodes[hash].push_back(std::move(e));used+=charge;
        }
        return out;
    }
    ChainEncodeResult run(const GraphChain& g,const Plan& p,const std::vector<Bytes>& members,const std::vector<Bytes>& periodic){
        if(g.size()==1&&g.front().codec=="dag.v1"){
            if(p.op=="memberports1")return encode_split_dag(g,p.op,members);
            if(p.op=="periodic1")return encode_split_dag(g,p.op,periodic);
            // Exact complete root partition can be reused across downstream
            // DAGs; different arity or order never share a cache entry.
            if(p.branches.size()>1){
                auto key=std::make_pair(p.op,unsigned(p.branches.size()));
                if(auto it=roots.find(key);it!=roots.end()){
                    ++root_hits;return encode_split_dag(g,p.op,it->second);
                }
                ++root_misses;auto m=dynamic::apply({p.op,key.second},original);
                std::vector<Bytes> lanes;size_t charge=128+key.first.size();
                for(auto& x:m.ports){charge+=x.bytes.size()+32;lanes.push_back(std::move(x.bytes));}
                if(lanes.size()!=key.second)fail("memo partition arity mismatch");
                if(charge<=capacity-used){roots.emplace(key,lanes);used+=charge;}
                return encode_split_dag(g,p.op,std::move(lanes));
            }
            return encode_chain(g,original);
        }
        ChainEncodeResult result;ByteView x=original;
        for(const auto& n:g){
            auto y=step(n,x);
            result.total_metadata_bytes+=y.metadata.size();
            result.node_metadata.push_back(std::move(y.metadata));
            result.data=std::move(y.data);x=result.data;
        }
        return result;
    }
};

// Per-object feedback calibrates estimated bytes with actual complete encodes.
// Ratios are bounded and shared first globally, then by graph family. This
// is a ranking model only: a low forecast cannot prove an unmeasured loss.
struct CostFeedback {
    struct Moments {
        unsigned n=0;double sum=0,square=0;
        void add(double x){++n;sum+=x;square+=x*x;}
        double mean()const{return n?sum/n:0;}
        double sigma()const{return n?std::sqrt(std::max(0.0,square/n-mean()*mean())):0;}
    };
    Moments all;std::map<std::string,Moments> groups;
    static std::string family(const Plan& p){
        std::set<std::string> terminals;
        auto add=[&](auto&& self,const Plan& q)->void {
            if(q.branches.empty()){terminals.insert(q.op.substr(0,q.op.find('(')));return;}
            for(auto& c:q.branches)self(self,c);
        };
        add(add,p);
        std::string key=p.branches.empty()?"raw:":"graph:";
        key+=p.op.substr(0,p.op.find('('));key+=":";
        for(const auto& t:terminals)key+=t+",";
        key+=":"+std::to_string(std::min(2u,forks(p)));
        return key;
    }
    void observe(const Plan& p,double prediction,uint64_t actual){
        if(prediction<=0||!actual||!std::isfinite(prediction))return;
        const double k=std::clamp(std::log(double(actual)/prediction),-1.5,1.5);
        all.add(k);groups[family(p)].add(k);
    }
    unsigned observations(const Plan& p)const {
        auto it=groups.find(family(p));return it==groups.end()?0:it->second.n;
    }
    std::pair<double,double> estimate(const Plan& p,double initial)const{
        const auto it=groups.find(family(p));double mu=all.mean(),sigma=all.sigma();
        if(it!=groups.end()){
            const double w=double(it->second.n)/(it->second.n+2.0);
            mu=(1-w)*mu+w*it->second.mean();
            sigma=(1-w)*sigma+w*it->second.sigma();
        }
        // Uncertainty shrinks as complete measurements accumulate. This
        // is a heuristic interval, not a statistical coverage claim.
        const double correction=std::exp(mu);
        const double spread=std::max(.015,sigma)+.12/std::sqrt(1.0+observations(p));
        return {initial*correction,initial*correction*std::exp(-spread)};
    }
};
std::optional<Ready> price(const State& s,const std::vector<std::string>& terms,Prices& prices){
    auto tree=s.tree;uint64_t total=s.side;std::vector<Plan*> endpoints;
    std::vector<std::vector<backend_repr::TerminalOption>> choices;
    for(const auto& leaf:s.leaves){
        Plan* p=&at(tree,leaf.path);
        const Bytes* raw=&leaf.data.bytes;Bytes converted;
        if(leaf.data.kind==Kind::Residual){converted=typed::transform("zigzag",leaf.data.bytes,false);raw=&converted;*p={"zigzag",{{"?",{}}}};p=&p->branches[0];}
        if(leaf.data.kind!=Kind::Bytes){*p={"bytes",{{"?",{}}}};p=&p->branches[0];}
        uint64_t best=UINT64_MAX;std::string terminal;
        choices.emplace_back();auto& opts=choices.back();
        for(const auto& t:terms){auto v=prices.get(*raw,t);if(v==UINT64_MAX)continue;
            opts.push_back({t,v});if(v<best){best=v;terminal=t;}}
        endpoints.push_back(p);
        if(best==UINT64_MAX)return {};
        *p={terminal,{}};total+=best;
    }
    // Fixed topology / measured leaf price DP; neither a global topology
    // optimum nor an extrapolated proof on full source bytes.
    if(endpoints.size()>1 && terms.size()>1){
        constexpr char marker[]="terminal.placeholder";for(auto p:endpoints)p->op=marker;
        const auto fixed=dynamic::spec(tree,true).size()-endpoints.size()*(sizeof(marker)-1);
        try{
            auto assignment=backend_repr::choose_terminals(fixed,choices);total=s.side;
            for(unsigned j=0;j<choices.size();++j){const auto& v=choices[j][assignment.choices[j]];
                endpoints[j]->op=v.text;total+=v.serialized_price;}
            ++prices.tally.dp_calls;prices.tally.dp_transitions+=assignment.transitions;
        }catch(const std::invalid_argument&){return {};}
    }
    auto depth=real_depth(tree);if(depth>slots)return {};
    try{auto g=prices.compile(tree);Ready r{tree,total+graph_entry_bytes(g),display(tree),depth,s.complete_root};
        // Fixed-topology Pareto proposal. With <=8 leaves enumerate the actual
        // two-way terminal substitutions on this sample, not all arbitrary DAGs.
        // Objective is potential slow bytes removed. This is ONLY a proposal;
        // physical sizes and inverse timing decide on the whole input later.
        if(endpoints.size()>1&&terms.size()>2){
            struct Switch{unsigned i;std::string from,to;int64_t delta;uint64_t relief;};
            std::vector<Switch> switches;
            for(unsigned i=0;i<endpoints.size();++i){
                const auto& id=endpoints[i]->op;
                if(id!="cm.v1"&&id!="cm.v2"&&id!="cmchunk.v1")continue;
                const auto& group=choices[i];auto old=std::find_if(group.begin(),group.end(),[&](const auto& x){return x.text==id;});
                const backend_repr::TerminalOption* z=nullptr;
                for(const auto& v:group)if(v.text.starts_with("zstd.v1")||v.text=="store.v1")
                    if(!z||v.serialized_price<z->serialized_price)z=&v;
                if(old!=group.end()&&z)switches.push_back({i,id,z->text,int64_t(z->serialized_price)-int64_t(old->serialized_price),s.leaves[i].data.bytes.size()});
            }
            uint64_t high=0;int64_t low=INT64_MAX;unsigned mask_best=0;
            for(unsigned m=1;m<(1u<<switches.size());++m){
                int64_t d=0;uint64_t relief=0;
                for(unsigned j=0;j<switches.size();++j)if(m&(1u<<j)){d+=switches[j].delta;relief+=switches[j].relief;}
                // Size spread on short spans is noisy; reserve a wider 5% SAMPLE
                // window but never relax the final 1% physical archive limit.
                if(d<=int64_t(r.score/20)&& (relief>high||(relief==high&&d<low))){high=relief;low=d;mask_best=m;}
            }
            if(mask_best){
                for(unsigned j=0;j<switches.size();++j)if(mask_best&(1u<<j))endpoints[switches[j].i]->op=switches[j].to;
                r.fast_variant=std::make_shared<Plan>(tree);
            }
        }
        return r;}
    catch(const Error&){return {};}
}
std::optional<State> extend(const State& parent,unsigned index,const Proposal& op,Tally& t){
    const auto& leaf=parent.leaves.at(index);
    if(!op.arity||leaf.path.size()>=slots||parent.leaves.size()-1+op.arity>leaf_limit){++t.shape_cut;return {};}
    try{
        auto m=dynamic::apply(op,leaf.data.bytes);++t.materialized;
        size_t n=0;for(auto& child:m.ports)n+=child.bytes.size();
        if(n>4*sample_cap || m.side_bytes>4*sample_cap){++t.growth;return {};}
        State q=parent;q.side+=m.side_bytes;
        at(q.tree,leaf.path)={op.op,std::vector<Plan>(m.ports.size(),Plan{"?",{}})};
        q.leaves.erase(q.leaves.begin()+index);
        for(unsigned i=0;i<m.ports.size();++i){Path path=leaf.path;path.push_back(i);q.leaves.push_back({std::move(path),std::move(m.ports[i])});}
        return q;
    }catch(const Error&){++t.invalid;++t.sample_refusals[op.op];return {};}
}
// These guards describe *individual* complete-frame operators. They may
// enable a parser even when neither a prefix nor a middle fragment is a legal
// input. No guard supplies a downstream transform, backend, chain or winner.
bool whole_contract(ByteView b,const Proposal& op){
    if(b.size()<=sample_cap||b.size()>(32u<<20))return false;
    const auto& s=op.op;
    if(s=="tensorports1")return tensorplanes::signature(b);
    if(s=="tflqports1")return tflquant::signature(b);
    if(s=="sqlpage1")return b.size()>=100&&std::memcmp(b.data(),"SQLite format 3",15)==0;
    if(s=="zipdir1"||s=="office")return container::detect(b)=="office";
    if(s=="png"||s=="pdf"||s=="apngseq1"||s=="webpriff1"||s=="jpegscan1")return container::matches(s,b);
    if(s=="pcmres1")return b.size()>12&&!std::memcmp(b.data(),"RIFF",4)&&!std::memcmp(b.data()+8,"WAVE",4);
    if(s=="pagereorder.v1"||s=="pageports1"){
        auto v=std::string_view(reinterpret_cast<const char*>(b.data()),std::min<size_t>(128u<<10,b.size()));
        auto k=v.find("<page>");return k!=v.npos&&v.find("<page>",k+6)!=v.npos;
    }
    return false;
}
// GCC 16.2 MinGW also ICEs in reload for this existing complete view routine
// after changes to the neighbouring free-search function; isolate the compiler
// workaround to this one function. No codec or wire semantics are altered.
#if defined(__MINGW32__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 16 && __GNUC_MINOR__ == 2
__attribute__((optimize("O2"), noinline))
#endif
std::optional<State> project_complete(ByteView b,const Proposal& op,Tally& t,Prices& prices,const std::vector<std::string>& families,std::vector<Ready>& complete_finals,const std::vector<Bytes>* known=nullptr,const std::vector<std::string>* additional_families=nullptr) {
    try{
        dynamic::Materialized m;
        if(known){for(const auto& lane:*known)m.ports.push_back({Kind::Bytes,lane});}
        else m=dynamic::apply(op,b);
        size_t total=0;
        for(auto& port:m.ports)total+=port.bytes.size();
        if(total>4*b.size()||m.side_bytes>4*b.size()){++t.growth;return {};}
        // Complete frames have known real port lengths. A 500-byte header
        // in a 2MiB container must not be judged from a two-byte projection.
        // Price each sufficiently long true port at head/tail, shorter ports
        // in their entirety; no backend assignment is prescribed.
        if(known){
            // The writer knows the original member offsets. The descriptor
            // lives in port zero. No file name, template chain or selected
            // terminal is supplied. Each eligible terminal is priced per
            // port; graph-name cost is optimized with the same modulo-3 DP.
            Plan root{op.op,std::vector<Plan>(m.ports.size(),{"terminal.placeholder",{}})};
            // Measure a low-cost candidate for every port first. Then admit
            // stronger terminal families independently under the same meter.
            // Keep the initial measured candidate even if the second pass
            // exhausts the budget; no forced terminal or source-specific rule.
            std::vector<std::vector<backend_repr::TerminalOption>> costs(m.ports.size());
            const bool exact=b.size()<=(1u<<20);
            auto add_family=[&](const std::string& family,size_t index){
                const auto& raw=m.ports[index].bytes;
                if(std::any_of(costs[index].begin(),costs[index].end(),[&](const auto& v){return v.text==family;}))return;
                uint64_t v=UINT64_MAX;
                if(exact||raw.size()<=2*sample_cap)v=prices.get(raw,family);
                else{
                    Bytes first(raw.begin(),raw.begin()+sample_cap),last(raw.end()-sample_cap,raw.end());
                    auto a=prices.get(first,family),z=prices.get(last,family);
                    if(a!=UINT64_MAX&&z!=UINT64_MAX)v=(a+z)*raw.size()/(2*sample_cap);
                }
                if(v!=UINT64_MAX)costs[index].push_back({family,v});
            };
            auto offer_assignment=[&]{
                if(!std::all_of(costs.begin(),costs.end(),[](const auto& x){return !x.empty();}))return;
                for(auto& branch:root.branches)branch.op="terminal.placeholder";
                const auto fixed=dynamic::spec(root,true).size()-m.ports.size()*std::string_view("terminal.placeholder").size();
                auto opt=backend_repr::choose_terminals(fixed,costs);
                ++t.dp_calls;t.dp_transitions+=opt.transitions;
                uint64_t data=0;
                for(unsigned i=0;i<costs.size();++i){const auto& c=costs[i][opt.choices[i]];root.branches[i].op=c.text;data+=c.serialized_price;}
                auto g=prices.compile(root);
                const auto score=((data+graph_entry_bytes(g))*sample_cap+b.size()-1)/b.size();
                auto ir=display(root);
                if(std::none_of(complete_finals.begin(),complete_finals.end(),[&](const Ready& r){return r.ir==ir;}))
                    complete_finals.push_back({root,score,std::move(ir),1,true});
            };
            for(size_t i=0;i<m.ports.size();++i)for(const auto& family:families)add_family(family,i);
            offer_assignment();
            if(additional_families){
                // A small complete port's true evidence must not be starved by
                // a large high-entropy sibling. Price the cheaper extents first.
                std::vector<size_t> port_order(m.ports.size());std::iota(port_order.begin(),port_order.end(),0);
                std::stable_sort(port_order.begin(),port_order.end(),[&](size_t i,size_t j){return m.ports[i].bytes.size()<m.ports[j].bytes.size();});
                for(auto i:port_order)for(const auto& family:*additional_families){
                    if(prices.meter&&!prices.meter->available(true))break;
                    add_family(family,i);
                }
                offer_assignment();
            }
        }else if(!m.ports.empty()){
            Plan tree{op.op,{}};uint64_t estimate=m.side_bytes;
            for(auto& port:m.ports){
                if(port.kind!=Kind::Bytes){tree.branches.clear();break;}
                const size_t w=std::min<size_t>(sample_cap,port.bytes.size());
                std::vector<Bytes> spans;
                spans.emplace_back(port.bytes.begin(),port.bytes.begin()+w);
                if(port.bytes.size()>=2*w&&w)spans.emplace_back(port.bytes.end()-w,port.bytes.end());
                uint64_t best=UINT64_MAX;std::string codec;
                for(const auto& family:families){
                    uint64_t sum=0;bool good=true;
                    for(const auto& span:spans){auto cost=prices.get(span,family);if(cost==UINT64_MAX){good=false;break;}sum+=cost;}
                    if(good&&sum<best){best=sum;codec=family;}
                }
                if(codec.empty()){tree.branches.clear();break;}
                tree.branches.push_back({codec,{}});
                estimate+=w?((best*port.bytes.size())/(w*spans.size())):best;
            }
            if(tree.branches.size()==m.ports.size()){
                try{auto g=prices.compile(tree);auto cost=estimate+graph_entry_bytes(g);
                    complete_finals.push_back({tree,(cost*sample_cap+b.size()-1)/b.size(),display(tree),1,true});
                }catch(const Error&){}
            }
        }
        State q;q.complete_root=true;
        q.tree={op.op,std::vector<Plan>(op.arity,Plan{"?",{}})};
        q.side=(uint64_t(m.side_bytes)*sample_cap+b.size()-1)/b.size();
        for(unsigned i=0;i<op.arity;++i){
            auto& v=m.ports[i];auto n=std::min<size_t>(v.bytes.size(),(uint64_t(v.bytes.size())*sample_cap+b.size()-1)/b.size());
            // A contiguous crop per genuine port, not concatenated artificial
            // boundaries. Preserve natural alignment of numeric ports.
            size_t offset=((v.bytes.size()-n)/2)&~size_t(7);
            Bytes crop(v.bytes.begin()+offset,v.bytes.begin()+offset+n);
            q.leaves.push_back({{i},Stream{v.kind,std::move(crop)}});
        }++t.whole_views;return q;
    }catch(const Error&){++t.whole_view_fail;return {};}
}
// Only propagate proven lengths; a size limit on the ORIGINAL block must
// never be treated as a proof about a variable-length transformed child.
std::string extent_reason(const Plan& p,std::optional<size_t> n){
    if(n&&lexports::node(p.op)&&*n>lexports::cap)return p.op+":registered_input_extent";
    if(n&&p.op=="bwt.v1"&&*n>(8u<<20))return "bwt.v1:encoder_memory_policy";
    for(size_t i=0;i<p.branches.size();++i){
        std::optional<size_t> k;
        if(n&&p.op=="split") k=*n/p.branches.size()+(i<*n%p.branches.size());
        else if(p.branches.size()==1&&(p.op=="bytes"||p.op=="u32"||p.op=="delta32"||
            p.op=="zigzag"||p.op=="bcj.v2"||p.op.starts_with("xorlag.v1")||
            p.op.starts_with("stride.v1")))k=n;
        auto reason=extent_reason(p.branches[i],k);if(!reason.empty())return reason;
    }return {};
}
inline uint64_t order_key(std::string_view s) {
    // Only for deterministic diversity among nonmonotone intermediate states;
    // it is not used to identify equal graphs, to price them or to prune matches.
    uint64_t h=1469598103934665603ull;for(auto c:s)h=(h^uint8_t(c))*1099511628211ull;return h;
}
// Complete usable container boundaries are discovered by the caller.
// Rather than trying DEFLATE on
// arbitrary byte crops, rely on the candidate's strict parser and exact inverse.
// A resource refusal is not a dominance proof about any unmeasured graph.

} // namespace free_auto

void free_auto_archive_block(ByteView block,BlockCompressResult& out,const PlannerConfig& cfg,BlockCompressor::SolidMembers members){
    using namespace free_auto;
    if(block.empty())return;
    using Clock=std::chrono::steady_clock;
    const auto begin=Clock::now();
    WorkMeter meter(cfg,block.size());
    Tally counts;Prices prices{{},0,counts,cfg,&meter};auto stats=cfg.stats;
    FullMemo memo(block,meter.memory_limit);CostFeedback feedback;
    UnifiedTrace trace;trace.block_bytes=block.size();auto& rows=trace.candidates;
    auto row=[&](std::string ir,std::string disposition,std::string reason,uint64_t fit=0,uint64_t check=0,uint64_t full=0){
        rows.push_back({unsigned(rows.size()),std::move(ir),std::move(disposition),std::move(reason),fit,check,-1,full});
        return rows.size()-1;
    };
    auto event=[&](std::string what,uint64_t bytes=0){if(cfg.route_trace)
        trace.trials.push_back({unsigned(trace.trials.size()),std::move(what),block.size(),bytes,0,true,false});};
    auto terms=backends(cfg.adaptive_zstd);
    auto wire_cost=[&](const GraphChain& g,size_t n,const std::vector<Bytes>& meta){
        if(cfg.object_wire_cost)return cfg.object_wire_cost(g,n,meta);
        uint64_t c=n+4*meta.size()+graph_entry_bytes(g);for(const auto& m:meta)c+=m.size();
        return c;
    };
    const uint64_t store_cost=wire_cost(out.chain,out.payload.size(),out.metadata);
    uint64_t best=store_cost,best_pure=best,best_transform=UINT64_MAX;
    auto win=row("store.v1","whole_backend","initial feasible identity;all other candidates compete",0,0,best);
    event("store.v1 [whole-block backend floor measured]",best);
    if(stats)++stats->floor_reused_store;
    std::set<std::string> measured{"store.v1"};
    std::vector<Bytes> member_lanes,periodic_lanes;
    unsigned full_attempts=0,floor_ok=1,floor_failed=0,transform_ok=0,transform_failed=0;
    unsigned transform_depth=0,max_trial_depth=0,multistream_trials=0,complete_admitted=0,frame_trials=0;
    unsigned complete_refused=0,raw_budget_skip=0;
    unsigned complete_encodes=0,nonwinning_unverified=0,predicted_refused=0,exploration_trials=0;uint64_t exploration_us=0;
    uint64_t best_decode_ns=0;
    if(cfg.verified_incumbent){
        const auto& prior=*cfg.verified_incumbent;
        const auto charge=wire_cost(prior.chain,prior.payload.size(),prior.metadata);
        // The writer verifies exact raw equality before handing this off.
        // Canonical graph keys avoid buying an already verified terminal.
        const auto ir=chain_to_text(prior.chain);
        const bool raw=prior.chain.size()==1&&std::any_of(terms.begin(),terms.end(),
            [&](const auto& t){return chain_key(parse_chain(t))==chain_key(prior.chain);});
        measured.insert(ir);
        if(raw) for(const auto& t:terms)
            if(chain_key(parse_chain(t))==chain_key(prior.chain))measured.insert(t);
        const auto i=row(ir,"verified_incumbent_reused","caller verified exact object;actual incremental wire charge",0,0,charge);
        if(raw)best_pure=std::min(best_pure,charge);else best_transform=charge;
        if(charge<=best){
            out=prior;out.free_fast.reset();best=charge;win=i;
            best_decode_ns=cfg.initial_verified_decode_ns;
            transform_depth=raw?0u:std::min(4u,unsigned(prior.chain.size()));
        }
    }
    const size_t width=std::min(sample_cap,block.size());
    const unsigned windows_count=block.size()>=3*width?3u:block.size()>=2*width?2u:1u;
    auto base_forecast=[&](const Ready& c,uint64_t val){
        return val?double(val)*block.size()/(double(windows_count)*width):
                   double(c.score)*block.size()/width;
    };
    const unsigned bp=std::min(100u,cfg.free_decode_tolerance_bp);
    auto ceiling=[&](uint64_t n){return n+(n/10000)*bp+((n%10000)*bp)/10000;};
    struct Faster {BlockCompressResult result;uint64_t cost=0,ns=0;};
    std::optional<Faster> fast_alt;
    auto inverse=[&](const GraphChain& g,const Bytes& payload,const std::vector<Bytes>& meta)->uint64_t{
        const auto tic=Clock::now();auto raw=decode_chain(g,payload,meta);
        if(raw.size()!=block.size()||!std::equal(raw.begin(),raw.end(),block.begin()))return 0;
        return std::max<int64_t>(1,std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-tic).count());
    };
    auto retain_faster=[&](BlockCompressResult r,uint64_t cost,uint64_t ns){
        if(!bp||!ns||cost>ceiling(best))return;
        if(!fast_alt||fast_alt->cost>ceiling(best)||ns<fast_alt->ns)
            fast_alt=Faster{std::move(r),cost,ns};
    };
    auto full=[&](const Ready& c,bool raw,uint64_t val=0,const char* origin="unified_queue"){
        if(measured.contains(c.ir))return false;
        const auto shape=extent_reason(c.plan,block.size());
        if(!shape.empty()||!dynamic::full_shape_applicable(c.ir,block.size())){
            row(c.ir,"full_shape_or_policy_skip",shape.empty()?"registered shape invalid at complete extent":shape,c.score,val);
            measured.insert(c.ir);return false;
        }
        const double forecast=meter.plan_cost(c.plan,block.size());
        const auto memory=meter.plan_memory(c.plan,block.size())+memo.used;
        if(!meter.permit(forecast,false,memory)){
            if(raw)++raw_budget_skip;
            row(c.ir,"resource_budget_skip","forecast_encode_inverse_us="+std::to_string(uint64_t(forecast))+
                ";forecast_peak_memory_bytes="+std::to_string(memory)+";not proof of inferiority",c.score,val);
            return false;
        }
        measured.insert(c.ir);++full_attempts;if(!raw){
            max_trial_depth=std::max(max_trial_depth,c.depth);
            if(forks(c.plan))++multistream_trials;
        }
        if(stats){if(raw)++stats->floor_encode_attempts;else ++stats->search_full_trials;}
        check_deadline(cfg.deadline);
        const auto t0=Clock::now();
        try{
            auto g=prices.compile(c.plan);
            auto y=cfg.resource_incumbent_only?encode_chain(g,block):
                memo.run(g,c.plan,member_lanes,periodic_lanes);
            const auto cost=wire_cost(g,y.data.size(),y.node_metadata);
            ++complete_encodes;
            feedback.observe(c.plan,base_forecast(c,val),cost);
            // Noncompetitive encodes cannot change the feasible incumbent.
            // Preserve their exact byte charge for calibration, but avoid
            // inverse work; explicit trace says NOT verified, not dominated.
            if(cost>ceiling(best)){
                const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-t0).count();
                ++nonwinning_unverified;
                if(stats){++stats->mature_trials;if(raw)stats->floor_encode_us+=elapsed;else stats->generic_full_us+=elapsed;}
                row(c.ir,"whole_encoded_nonwinning_unverified",std::string("source=")+origin+
                    ";inverse_check=not_purchased_nonwinning;encode_us="+std::to_string(elapsed),c.score,val,cost);
                if(raw)meter.learn(c.ir,block.size(),double(elapsed));
                check_deadline(cfg.deadline);return true;
            }
            const uint64_t ns=inverse(g,y.data,y.node_metadata);
            const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-t0).count();
            if(!ns)fail("complete inverse mismatch");
            if(stats){++stats->mature_trials;if(raw)++stats->floor_encode_success;}
            if(raw){++floor_ok;best_pure=std::min(best_pure,cost);if(stats)stats->floor_encode_us+=elapsed;}
            else {++transform_ok;best_transform=std::min(best_transform,cost);if(stats)stats->generic_full_us+=elapsed;}
            const bool decode_ok=!meter.decode_limit||ns/1000<=meter.decode_limit;
            const auto i=row(c.ir,decode_ok?(raw?"whole_backend":"whole_transform"):"resource_budget_skip",
                std::string("source=")+origin+";inverse_check=passed;encode_inverse_us="+std::to_string(elapsed)+
                ";full_inverse_ns="+std::to_string(ns)+";forecast_peak_memory_bytes="+std::to_string(memory)+
                ";serialized_graph_bytes="+std::to_string(graph_entry_bytes(g))+
                (decode_ok?"":";decode_budget_exceeded"),c.score,val,cost);
            event(c.ir+(raw?" [whole-block backend floor measured]":" [whole-block transform measured]"),cost);
            if(!decode_ok)return true;
            BlockCompressResult candidate;candidate.chain=std::move(g);candidate.payload=std::move(y.data);
            candidate.metadata=std::move(y.node_metadata);candidate.features=out.features;
            if(cost<best||(cost==best&&best_decode_ns&&ns<best_decode_ns)){
                const auto previous=best;const auto prev_decode=best_decode_ns;
                best=cost;transform_depth=c.depth;win=i;best_decode_ns=ns;
                if(bp&&previous<=ceiling(best)&&prev_decode)retain_faster(std::move(out),previous,prev_decode);
                out=std::move(candidate);if(fast_alt&&fast_alt->cost>ceiling(best))fast_alt.reset();
                if(stats)++stats->mature_wins;
            }else if(bp&&cost<=ceiling(best))retain_faster(std::move(candidate),cost,ns);
            if(raw)meter.learn(c.ir,block.size(),double(elapsed));
            check_deadline(cfg.deadline);return true;
        }catch(const Error& e){
            if(raw){++floor_failed;if(stats)++stats->floor_encode_failed;}else ++transform_failed;
            row(c.ir,"whole_not_applicable_or_failed",e.what(),c.score,val);
        }
        check_deadline(cfg.deadline);return true;
    };
    // Same raw and structural action catalogue even when optional work is
    // constrained; unknown/unmeasured is never counted as a losing trial.
    auto fit=block.first(width);trace.profile_bytes=width;
    std::vector<ByteView> checks;
    if(block.size()>=2*width){
        if(block.size()>=3*width)checks.push_back(block.subspan(((block.size()-width)/2)&~size_t(7),width));
        checks.push_back(block.last(width));
    }
    std::vector<ByteView> sample_windows{fit};sample_windows.insert(sample_windows.end(),checks.begin(),checks.end());
    struct RankedFinal {Ready candidate;uint64_t validation=UINT64_MAX;bool raw=false;};
    std::vector<RankedFinal> candidates;
    std::stable_sort(terms.begin(),terms.end(),[&](const auto& a,const auto& b){
        return meter.cost(a,width)<meter.cost(b,width);
    });
    // Every registered terminal is offered. Fast pricing first preserves
    // resources for structural discovery, rather than measuring all on full.
    if(cfg.resource_incumbent_only){
        // Mandatory acquisition is not a distinct compression policy. It
        // buys the cheapest registered nonidentity terminal when feasible;
        // additional terminal/structure competition belongs to the same
        // optional queue once all objects have a complete incumbent.
        const auto it=std::find(terms.begin(),terms.end(),"zstd.v1(level=1)");
        if(it!=terms.end()&&!measured.contains(*it)){
            Ready cheap{Plan{*it,{}},store_cost,*it,0};
            full(cheap,true,0,"mandatory_feasible_incumbent");
        }
        for(const auto& term:terms)if(!measured.contains(term))
            row(term,"resource_budget_skip","mandatory acquisition;additional common-domain competition deferred");
    }
    for(const auto& term:terms){
        if(cfg.resource_incumbent_only||measured.contains(term))continue;
        if(!meter.available(true)){
            row(term,"raw_probe_refused","common resource allowance exhausted;complete cost unknown");
            continue;
        }
        uint64_t sum=0;bool good=true;
        for(auto x:sample_windows){
            auto cost=prices.get(Bytes(x.begin(),x.end()),term);
            if(cost==UINT64_MAX){good=false;break;}
            sum+=cost+graph_entry_bytes(prices.compile(Plan{term,{}}));
        }
        if(good)candidates.push_back({{Plan{term,{}},sum/sample_windows.size(),term,0},sum,true});
        else row(term,"raw_probe_refused","sample unavailable or budget exhausted;complete cost unknown");
    }
    const auto cheap_floor=[&]()->const RankedFinal*{
        const RankedFinal* result=nullptr;double rank=-1;
        for(const auto& c:candidates){
            const auto estimate=double(c.validation)/sample_windows.size()/width*block.size();
            const auto work=meter.plan_cost(c.candidate.plan,block.size());
            const auto utility=(double(store_cost)-estimate)/(1+work);
            if(work>std::max(1000.0,double(meter.limit)*.20))continue;
            if(utility>rank){rank=utility;result=&c;}
        }
        return result;
    };
    if(auto* c=cheap_floor())full(c->candidate,true,c->validation,"shared_queue_early_incumbent");
    trace.baseline_sample_bytes=best_pure;
    const auto floor_end=Clock::now();
    std::vector<Ready> finalists,complete_finals;
    std::set<std::string> final_keys;
    auto offer=[&](Ready r){if(final_keys.insert(r.ir).second)finalists.push_back(std::move(r));};
    std::vector<std::string> low_time{"store.v1","zstd.v1(level=1)","zstd.v1(level=3)"};
    std::vector<std::string> strong=low_time;
    auto raw_rank=candidates;
    std::stable_sort(raw_rank.begin(),raw_rank.end(),[](const auto& a,const auto& b){return a.validation<b.validation;});
    for(const auto& r:raw_rank)if(std::find(strong.begin(),strong.end(),r.candidate.ir)==strong.end())strong.push_back(r.candidate.ir);
    for(const auto& t:terms)if(std::find(strong.begin(),strong.end(),t)==strong.end())strong.push_back(t);

    meter.probe_stage_limit=meter.probe_limit;
    std::vector<Proposal> root_extra;
    if(cfg.dynamic_graph&&!cfg.resource_incumbent_only&&meter.available(true)){
        // Full boundaries expose additional legal candidate actions. The
        // member fraction is evidence, not a switch excluding other actions.
        if(tokenflate::sig(block,0,"PK\003\004")&&meter.permit(50.0+double(block.size())*.01,true)){
            for(bool v2:{false,true}){
                if(block.size()>(v2?tokenflate::input_cap_v2:tokenflate::input_cap))continue;
                try {
                    auto e=tokenflate::zip_evidence(block,v2);
                    if(e.validated&&e.count){
                        const std::string name=v2?"deflatetokens.v2":"deflatetokens.v1";
                        row(name,"complete_frame_applicable","complete directory and member boundaries verified;eligible_bytes="+std::to_string(e.packed));
                        root_extra.push_back({name,1});
                    }
                }catch(const Error& e){row(v2?"deflatetokens.v2":"deflatetokens.v1","complete_frame_not_applicable",e.what());}
            }
        }
        if(meter.permit(50.0+double(block.size())*.001,true)&&memberports::promising(block,members)){
            try{member_lanes=memberports::split(block,members);root_extra.push_back({"memberports1",unsigned(member_lanes.size())});}
            catch(const Error& e){row("memberports1","whole_root_refused",e.what());}
        }
        // Minimum periodic tile length and maximum supported extent are
        // algorithm preconditions, not archive or profile-specific thresholds.
        if(block.size()>=(256u<<10)&&block.size()<=periodic::cap&&
           meter.permit(100+double(std::min(block.size(),periodic::tile))*.035,true)){
            try{
                auto model=periodic::discover(block.first(std::min(block.size(),periodic::tile)));
                if(model.period&&meter.permit(meter.cost("periodic1",block.size()),true)){
                    periodic_lanes=periodic::split(block,model);root_extra.push_back({"periodic1",unsigned(periodic_lanes.size())});
                }
            }catch(const Error& e){row("periodic1","whole_root_refused",e.what());}
        }
    }
    State start;start.leaves.push_back({{},Stream{Kind::Bytes,Bytes(fit.begin(),fit.end())}});
    std::vector<State> frontier{std::move(start)};
    unsigned catalogue=cfg.dynamic_graph&&!cfg.resource_incumbent_only&&meter.available(true)?
        unsigned(actions(frontier[0].leaves[0].data).size()+root_extra.size()):0;
    if(cfg.dynamic_graph&&(!catalogue||cfg.resource_incumbent_only))
        row("registered_reversible_graph_domain","resource_budget_skip",
            "candidate catalogue materialization deferred;registered 4-slot graph space remains eligible;complete cost unknown");
    for(unsigned layer=1;cfg.dynamic_graph&&!cfg.resource_incumbent_only&&layer<=slots&&!frontier.empty()&&meter.available(true);++layer){
        ++counts.layer_count;
        const auto used_time=meter.spent();
        meter.probe_stage_limit=used_time>=meter.probe_limit?meter.probe_limit:
            used_time+(meter.probe_limit-used_time)/(slots-layer+1);
        const auto layer_limit=meter.probe_stage_limit;
        meter.probe_stage_limit=used_time>=layer_limit?layer_limit:used_time+(layer_limit-used_time)*2/3;
        struct Action{unsigned parent,leaf;Proposal op;};
        std::vector<std::vector<Action>> by_parent(frontier.size());
        for(unsigned i=0;i<frontier.size();++i){
            const auto& parent=frontier[i];
            std::vector<std::vector<Proposal>> ops;
            for(const auto& l:parent.leaves)ops.push_back(actions(l.data));
            if(layer==1&&i==0)ops[0].insert(ops[0].begin(),root_extra.begin(),root_extra.end());
            for(unsigned k=0;;++k){
                bool added=false;
                for(unsigned j=0;j<ops.size();++j)if(k<ops[j].size()){
                    by_parent[i].push_back({i,j,ops[j][k]});added=true;
                }
                if(!added)break;
            }
        }
        size_t possible=0;for(const auto& a:by_parent)possible+=a.size();
        std::set<std::string> canonical;std::vector<Ranked> pool;
        unsigned used=0;
        for(unsigned k=0;used<actions_per_layer&&meter.available(true);++k){
            bool added=false;
            for(const auto& list:by_parent)if(k<list.size()&&used<actions_per_layer){
                const auto& a=list[k];added=true;++used;
                const auto& leaf=frontier[a.parent].leaves[a.leaf];
                const bool complete=layer==1&&a.parent==0&&a.leaf==0&&(
                    whole_contract(block,a.op)||a.op.op.starts_with("deflatetokens.")||
                    a.op.op=="memberports1"||a.op.op=="periodic1");
                std::optional<State> q;
                if(complete){
                    const auto work=meter.cost(a.op.op,block.size());
                    if(meter.permit(work,true,meter.plan_memory({a.op.op,{{"store.v1",{}}}},block.size()))){
                        ++counts.generated;++complete_admitted;
                        const std::vector<Bytes>* known=a.op.op=="memberports1"?&member_lanes:a.op.op=="periodic1"?&periodic_lanes:nullptr;
                        q=project_complete(block,a.op,counts,prices,low_time,complete_finals,known,&strong);
                    }else{++complete_refused;row(a.op.op,"resource_budget_skip","complete boundary materialization deferred by common resource budget");}
                    if(a.op.op.starts_with("deflatetokens.")&&!q)continue;
                }
                if(!q){
                    if(!meter.permit(meter.cost(a.op.op,leaf.data.bytes.size()),true))continue;
                    ++counts.generated;
                    const auto tic=Clock::now();q=extend(frontier[a.parent],a.leaf,a.op,counts);
                    meter.learn(a.op.op,leaf.data.bytes.size(),std::chrono::duration<double,std::micro>(Clock::now()-tic).count());
                }
                if(!q)continue;
                if(!canonical.insert(dynamic::spec(q->tree)).second)continue;
                auto f=price(*q,low_time,prices);
                if(!f)continue;
                pool.push_back({std::move(*q),std::move(*f),{}});
            }
            if(!added)break;
        }
        counts.action_cut+=unsigned(possible-used);
        meter.probe_stage_limit=layer_limit;
        if(pool.empty())break;
        std::stable_sort(pool.begin(),pool.end(),[](const auto& a,const auto& b){return a.fast.score<b.fast.score;});
        std::vector<unsigned> selected;std::set<unsigned> seen;
        auto add=[&](unsigned i){if(seen.insert(i).second)selected.push_back(i);};
        for(unsigned i=0;i<std::min<size_t>(pool.size(),8);++i)add(i);
        std::set<std::pair<unsigned,std::string>> shapes;
        for(unsigned i=0;i<pool.size();++i){
            auto sig=std::make_pair(std::min(2u,forks(pool[i].fast.plan)),pool[i].state.tree.op);
            if(shapes.insert(sig).second)add(i);
            if(selected.size()>=20)break;
        }
        // Reserve a nonmonotone exploration seat, rather than deleting all
        // intermediate prefixes with poor immediate compression.
        unsigned exotic=0;
        for(unsigned i=1;i<pool.size();++i)if(order_key(pool[i].fast.ir)<order_key(pool[exotic].fast.ir))exotic=i;
        add(exotic);
        for(auto i:selected){
            offer(pool[i].fast);
            if(meter.available(true)){
                auto q=price(pool[i].state,strong,prices);
                if(q){pool[i].strong=*q;offer(*q);
                    if(q->fast_variant){auto p=*q->fast_variant;offer({p,q->score,display(p),real_depth(p),q->complete_root});}}
            }
        }
        std::stable_sort(selected.begin(),selected.end(),[&](auto a,auto b){
            auto score=[&](auto i){return std::min(pool[i].fast.score,pool[i].strong.score);};
            return score(a)<score(b);
        });
        std::vector<unsigned> next;std::set<std::string> heads;
        for(auto i:selected)if(forks(pool[i].fast.plan)){next.push_back(i);heads.insert(pool[i].state.tree.op);break;}
        for(auto i:selected){
            if(next.size()>=beam_width-1)break;
            if(heads.insert(pool[i].state.tree.op).second&&std::find(next.begin(),next.end(),i)==next.end())next.push_back(i);
        }
        for(auto i:selected){
            if(next.size()>=beam_width-1)break;
            if(std::find(next.begin(),next.end(),i)==next.end())next.push_back(i);
        }
        if(std::find(next.begin(),next.end(),exotic)==next.end())next.push_back(exotic);
        counts.beam_cut+=unsigned(pool.size()-next.size());
        frontier.clear();for(auto i:next)frontier.push_back(std::move(pool[i].state));
        meter.probe_stage_limit=meter.probe_limit;
    }
    meter.probe_stage_limit=meter.probe_limit;
    for(auto& c:complete_finals)offer(std::move(c));
    // Complete parses do not need invalid fragment controls. Other candidates
    // get independent windows, limited by the same resource meter.
    std::stable_sort(finalists.begin(),finalists.end(),[](const auto& a,const auto& b){return a.score<b.score;});
    for(auto& c:finalists){
        uint64_t score=c.score;unsigned n=1;
        if(!c.complete_root){
            for(auto x:checks){
                if(!meter.permit(meter.plan_cost(c.plan,x.size()),true))break;
                try{auto g=prices.compile(c.plan);auto e=encode_chain(g,x);score+=payload_size(e)+graph_entry_bytes(g);++n;
                    ++counts.fit_prices;counts.input_priced+=x.size();}
                catch(const Error&){++counts.valid_fails;break;}
            }
        }else ++counts.whole_view_unchecked;
        candidates.push_back({std::move(c),score*sample_windows.size()/n,false});
    }
    // Optional ranking model has exactly the former encoder-only contract:
    // a bounded correction to sample-derived queue priority. It never
    // decides validity, feasibility, exploration budget or the measured
    // minimum. Scores are cached once per candidate, not per comparator.
    unsigned model_score_calls=0,model_nonidentity_hints=0;
    std::map<std::string,double> model_factors;
    if(cfg.dynamic_model){
        const auto x=dynamic_data_features(fit,block.size());
        for(const auto& c:candidates){
            if(measured.contains(c.candidate.ir)||model_factors.count(c.candidate.ir))continue;
            check_deadline(cfg.deadline);
            const auto hint=cfg.dynamic_model->score(x,dynamic::spec(c.candidate.plan));
            const auto factor=std::exp(std::clamp(0.30*hint,-0.2,0.2));
            model_factors.emplace(c.candidate.ir,factor);
            ++model_score_calls;
            if(std::abs(factor-1.)>1e-12)++model_nonidentity_hints;
        }
    }
    const auto probes_end=Clock::now();
    // Complete raw and transformed plans share one marginal gain/work queue;
    // each verified winner updates the incumbent. Forecast errors cannot
    // publish a non-reversible candidate and unmeasured never means dominated.
    // A time envelope is a cap, not a target. The queue spends only on
    // estimated marginal gains or explicit uncertainty/diversity exploration.
    // The estimate is recalibrated using COMPLETE encodes already purchased.
    const uint64_t exploratory_cap=(meter.limit-meter.probe_limit)/5;
    bool structural_purchase=false;
    while(meter.available()){
        size_t pick=candidates.size();double utility=-1e300;
        bool chosen_exploration=false;
        for(size_t i=0;i<candidates.size();++i){
            const auto& c=candidates[i];
            if(measured.contains(c.candidate.ir))continue;
            const auto [mean,optimistic]=feedback.estimate(c.candidate.plan,base_forecast(c.candidate,c.validation));
            const double work=meter.plan_cost(c.candidate.plan,block.size());
            const auto left=meter.spent()<meter.limit?meter.limit-meter.spent():0;
            if(work>left)continue;
            const bool novel=feedback.observations(c.candidate.plan)==0;
            const bool explore=mean>=double(best);
            const bool first_structure=cfg.dynamic_graph&&!c.raw&&!structural_purchase;
            // One affordable representation trial retains real graph
            // reachability even under a low work budget. Additional uncertain
            // candidates must fit the same fixed fraction of remaining work.
            const bool can_explore=(novel||optimistic<double(best))&&
                exploration_us<exploratory_cap&&work<=double(exploratory_cap-exploration_us);
            if(explore&&!can_explore&&!first_structure)continue;
            const auto hint=model_factors.find(c.candidate.ir);
            const double factor=hint==model_factors.end()?1.:hint->second;
            const double gain=double(best)-mean*factor;
            double priority=(std::max(0.0,gain)+.1*std::max(0.0,double(best)-optimistic*factor))/(1+work);
            if(explore&&novel)priority+=1.0/(1+work);
            // Prefer buying one structurally distinct opportunity before
            // consuming all work on competing terminals. This is a queue
            // exploration seat, never a guarantee or fixed winning codec.
            if(first_structure)priority+=1.0;
            if(priority>utility){utility=priority;pick=i;chosen_exploration=explore;}
        }
        if(pick==candidates.size())break;
        auto c=std::move(candidates[pick]);candidates.erase(candidates.begin()+pick);
        if(c.candidate.plan.op.starts_with("deflatetokens."))++frame_trials;
        const auto start=Clock::now();
        if(full(c.candidate,c.raw,c.validation,c.candidate.complete_root?"complete_member_boundary":"unified_queue")){
            if(!c.raw)structural_purchase=true;
            if(chosen_exploration){++exploration_trials;exploration_us+=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();}
        }else ++counts.full_cut;
    }
    for(const auto& c:candidates)if(!measured.contains(c.candidate.ir)){
        ++counts.full_cut;
        const auto [mean,optimistic]=feedback.estimate(c.candidate.plan,base_forecast(c.candidate,c.validation));
        const auto work=meter.plan_cost(c.candidate.plan,block.size());
        const auto left=meter.spent()<meter.limit?meter.limit-meter.spent():0;
        const bool resource=work>left;
        if(!resource)++predicted_refused;
        row(c.candidate.ir,resource?"resource_budget_skip":"not_full_measured",
            std::string(resource?"common resource allowance exhausted":"predicted marginal benefit/exploration allowance insufficient")+
            ";predicted_bytes="+std::to_string(uint64_t(mean))+";optimistic_proxy_bytes="+std::to_string(uint64_t(optimistic))+
            ";complete inverse and cost unknown",c.candidate.score,c.validation);
    }
    if(fast_alt&&fast_alt->cost<=ceiling(best)&&best_decode_ns&&
       fast_alt->ns<best_decode_ns&&best_decode_ns-fast_alt->ns>=std::max<uint64_t>(100000,best_decode_ns/20)){
        out.free_fast=std::make_shared<BlockCompressResult>(std::move(fast_alt->result));
        out.free_fast->free_decode_saving_ns=best_decode_ns-fast_alt->ns;
    }
    rows[win].disposition=transform_depth?"selected_transform":"selected_backend";
    rows[win].reason+=";best_among_complete_inverse_verified_candidates";
    if(!transform_depth&&best_transform==UINT64_MAX)rows[win].reason+=";attribution=unknown_no_complete_transform_measured";
    trace.decision=cfg.dynamic_graph?(transform_depth?"dynamic_graph:free_auto_transform":"dynamic_graph:free_auto_direct"):"dynamic_graph:terminal_only";
    trace.probe_calls=counts.fit_prices;trace.probe_input_bytes=counts.input_priced;
    const auto spent=meter.spent();
    trace.stop_reason="resource_policy=unified_constraints;candidate_space=registered_actions_shared;template=off;optimality=measured_only;"
        +slots_text(transform_depth)+";budget_encode_us="+std::to_string(meter.limit)+
        ";budget_spent_us="+std::to_string(spent)+";budget_remaining_us="+std::to_string(spent<meter.limit?meter.limit-spent:0)+
        ";budget_refused="+std::to_string(meter.refused)+";budget_probe_refused="+std::to_string(meter.probe_refused)+
        ";budget_full_refused="+std::to_string(meter.full_refused)+";budget_decode_us="+std::to_string(meter.decode_limit)+
        ";budget_memory_bytes="+std::to_string(meter.memory_limit)+";root_catalogue_actions="+std::to_string(catalogue)+
        ";phase="+std::string(cfg.resource_incumbent_only?"mandatory_feasibility":"optional_joint_search")+
        ";prior_verified_incumbent="+std::to_string(bool(cfg.verified_incumbent))+
        ";soft_deadline_exhausted="+std::to_string(Clock::now()>=cfg.search_soft_deadline)+
        ";generated="+std::to_string(counts.generated)+";expanded_layers="+std::to_string(counts.layer_count)+
        ";full_attempts="+std::to_string(full_attempts)+
        ";complete_encodes="+std::to_string(complete_encodes)+";nonwinning_inverse_not_purchased="+std::to_string(nonwinning_unverified)+
        ";prediction_feedback_observations="+std::to_string(feedback.all.n)+";predicted_trials_not_purchased="+std::to_string(predicted_refused)+
        ";exploration_full_trials="+std::to_string(exploration_trials)+";exploration_full_us="+std::to_string(exploration_us)+
        ";transforms_full_ok="+std::to_string(transform_ok)+
        ";transforms_failed="+std::to_string(transform_failed)+";floor_ok="+std::to_string(floor_ok)+
        ";floor_failed="+std::to_string(floor_failed)+";raw_budget_skip="+std::to_string(raw_budget_skip)+
        ";multistream_full_trials="+std::to_string(multistream_trials)+";max_trial_depth="+std::to_string(max_trial_depth)+
        ";complete_root_admitted="+std::to_string(complete_admitted)+";complete_root_budget_refused="+std::to_string(complete_refused)+
        ";complete_frame_trials="+std::to_string(frame_trials)+";complete_root_views="+std::to_string(counts.whole_views)+
        ";complete_root_invalid="+std::to_string(counts.whole_view_fail)+";complete_view_fragment_inapplicable="+std::to_string(counts.whole_view_unchecked)+
        ";sample_materialized="+std::to_string(counts.materialized)+";sample_op_invalid="+std::to_string(counts.invalid)+
        ";action_budget_cut="+std::to_string(counts.action_cut)+";beam_pruned="+std::to_string(counts.beam_cut)+
        ";full_budget_cut="+std::to_string(counts.full_cut)+";shape_cut="+std::to_string(counts.shape_cut)+
        ";sample_growth_cut="+std::to_string(counts.growth)+";leaf_terminal_dp_sample_calls="+std::to_string(counts.dp_calls)+
        ";leaf_terminal_dp_transitions="+std::to_string(counts.dp_transitions)+";best_pure_bytes="+std::to_string(best_pure)+
        ";best_measured_bytes="+std::to_string(best)+";strict_full_inverse_ns="+std::to_string(best_decode_ns)+
        ";decode_tolerance_bp="+std::to_string(bp)+";scope=per_object_payload_inverse_graph_incremental_wire";
    auto us=[](auto a,auto b){return std::chrono::duration_cast<std::chrono::microseconds>(b-a).count();};
    trace.stop_reason+=";raw_floor_us="+std::to_string(us(begin,floor_end))+
        ";search_probe_us="+std::to_string(us(floor_end,probes_end))+
        ";full_challenge_us="+std::to_string(us(probes_end,Clock::now()))+
        ";member_boundaries="+std::to_string(members.size())+";member_ports="+std::to_string(member_lanes.size())+
        ";periodic_ports="+std::to_string(periodic_lanes.size())+
        ";sample_memo_limit=4194304;graph_compile_hits="+std::to_string(prices.graph_hits)+
        ";graph_compile_misses="+std::to_string(prices.graph_misses)+";full_node_memo_hits="+std::to_string(memo.hits)+
        ";full_node_memo_misses="+std::to_string(memo.misses)+";root_partition_memo_hits="+std::to_string(memo.root_hits)+
        ";root_partition_memo_misses="+std::to_string(memo.root_misses)+";full_memo_resident_bytes="+std::to_string(memo.used)+
        ";logical_null=identity_not_serialized"+
        std::string(";dynamic_model_loaded=")+std::to_string(bool(cfg.dynamic_model))+
        ";dynamic_model_score_calls="+std::to_string(model_score_calls)+
        ";dynamic_model_nonidentity_hints="+std::to_string(model_nonidentity_hints);
    if(cfg.route_trace)for(auto& [op,n]:counts.sample_refusals)
        row(op,"sample_only_refusal","operator rejected "+std::to_string(n)+" sampled residual(s);not proof of whole-input inapplicability");
    if(stats){++stats->calls;stats->layers+=counts.layer_count;stats->generated+=counts.generated;
        stats->pruned+=counts.beam_cut+counts.full_cut+counts.action_cut;stats->search_probe_calls+=counts.fit_prices;
        stats->search_probe_input_bytes+=counts.input_priced;stats->floor_policy_skips+=raw_budget_skip;
        std::lock_guard<std::mutex> lock(stats->trace_lock);auto& c=stats->component_costs[rows[win].chain];
        ++c[0];++c[1];++c[2];c[3]+=block.size();c[4]+=best_pure>=best?best_pure-best:0;
    }
    check_deadline(cfg.deadline);
    if(cfg.route_trace)cfg.route_trace(trace);
}
} // namespace ac
