// Private course search implementation, compiled once in compressor.cpp.
namespace ac {
namespace {
std::vector<GraphNode> course_domain(const std::vector<std::string>& names,bool terminal) {
    static const std::set<std::string> transforms={"delta.v1","stride.v1","bitshuffle.v1","wordplane.v1","mtf.v1","rle.v1","bcj.v1","wrt.v1","jsoncols.v1","recordcols.v1","pagereorder.v1","xmill.v1"};
    static const std::set<std::string> terminals={"store.v1","huffman.byte.v1","lz77h.v1","lzrans.v2","rans.v1","rans.v2","zstd.v1","lzma2.xz.v1"};
    std::vector<GraphNode> out;
    std::set<std::string> seen;
    for(const auto& text:names){
        auto n=parse_chain(text);
        if(n.size()!=1||!(terminal?terminals:transforms).count(n[0].codec))
            fail("Invalid course operator role: "+text);
        validate_chain(n);
        if(!seen.insert(chain_key(n)).second) fail("Duplicate course operator: "+text);
        out.push_back(n.front());
    }
    return out;
}
}
void validate_course_search(const CourseSearchConfig& c){
    if(c.kind!="exhaustive"&&c.kind!="greedy"&&c.kind!="beam"&&c.kind!="adaptive_beam") fail("Unknown course search kind: "+c.kind);
    if(c.search_version!=1&&c.search_version!=2) fail("Unknown course search policy version: "+std::to_string(c.search_version));
    if(c.split_width!=0 && c.split_width!=2 && c.split_width!=4) fail("Course split width must be 0, 2 or 4");
    if(c.depth>6 || c.width<1||c.width>64 || c.max_expansions>65536 || c.max_probes>65536 ||
       c.probe_bytes>(1ull<<32)||c.transforms.size()>32||c.terminals.empty()||c.terminals.size()>16)
        fail("Invalid course domain or budget");
    course_domain(c.transforms,false); course_domain(c.terminals,true);
}
namespace {
// Build only a registered one-level DAG; serialization/decoder are unchanged.
GraphChain course_lane_graph(const std::vector<GraphChain>& lanes){
    std::string a,b,body;
    for(std::size_t k=0;k<lanes.size();++k){
        auto l="l"+std::to_string(k),r="r"+std::to_string(k);
        if(k){a+='+';b+='+';}a+=l;b+=r;
        body+="|"+l+":"+chain_to_text(lanes[k])+":"+r;
    }
    return graph_from_text("in:split:"+a+body+"|"+b+":join:out");
}
bool course_lane_op(const GraphNode& n){
    return n.codec=="delta.v1"||n.codec=="bitshuffle.v1"||n.codec=="wordplane.v1"||
           n.codec=="stride.v1"||n.codec=="mtf.v1";
}
struct CourseCandidate {GraphChain graph; std::uint64_t cost;};
struct CoursePrefix {GraphChain graph; double rank;};
double course_rank(ByteView src,ByteView out,std::uint64_t overhead,unsigned depth){
    if(src.empty())return double(overhead);
    auto repeat=[](ByteView v){std::size_t n=0;for(std::size_t i=1;i<v.size();++i)n+=v[i]==v[i-1];return v.size()>1?double(n)/(v.size()-1):0.;};
    std::array<unsigned,256> h{};for(auto b:out)++h[b];
    double bytes=0;
    for(auto f:h)if(f)bytes+=f*std::log2(double(out.size())/f)/8.;
    return .65*(bytes+overhead)/src.size()+.25*std::max(0.,repeat(src)-repeat(out))+.10*depth*double(out.size())/src.size();
}
BlockCompressResult course_compress_legacy(ByteView raw,const PlannerConfig& cfg,
                                    std::optional<std::uint64_t> stable_block_id=std::nullopt){
    const auto& c=cfg.course; validate_course_search(c);
    auto t=course_domain(c.transforms,false), e=course_domain(c.terminals,true);
    const bool oracle=c.kind=="exhaustive", adaptive=c.kind=="adaptive_beam";
    const bool caching=adaptive&&c.prefix_cache;
    GraphChain store{GraphNode("store.v1")};
    BlockCompressResult out; out.features.size=raw.size(); out.chain=store;
    auto direct=encode_chain(store,raw);
    auto bytes=[](const GraphChain& g,const ChainEncodeResult& z){return std::uint64_t(z.data.size())+z.total_metadata_bytes+4*z.node_metadata.size()+graph_entry_bytes(g);};
    auto best=bytes(store,direct);out.payload=std::move(direct.data);out.metadata=std::move(direct.node_metadata);
    const std::string key=(c.trace||caching)?sha256_hex(sha256(raw)):"";
    std::uint64_t expanded=0,probes=0,spent=0,hits=0;bool exhausted=false;
    auto id=[](const GraphChain& g){return g.empty()?std::string("root"):chain_to_text(g);};
    // Archive writers pass the logical archive chunk index so parallel and
    // serial runs attribute the same block to the same id. Direct API callers
    // without an archive context keep a local unique invocation id.
    static std::atomic<std::uint64_t> next_block{0};
    const auto bid=c.trace?(stable_block_id?*stable_block_id:next_block.fetch_add(1,std::memory_order_relaxed)):0;
    auto emit=[&](std::string kind,const GraphChain& g,const GraphChain& parent,std::string why,std::uint64_t cost=0,bool complete=false){
        if(c.trace)c.trace({key,std::move(kind),id(g),id(parent),std::move(why),cost,expanded,probes,spent,hits,complete,bid});
    };
    emit("begin",{},{},c.kind);
    auto choose=[&](const GraphChain& g,ChainEncodeResult z){
        auto b=bytes(g,z);if(b>best || (b==best&&id(g)>=id(out.chain)))return;
        auto restored=decode_chain(g,z.data,z.node_metadata);
        if(restored.size()!=raw.size()||!std::equal(restored.begin(),restored.end(),raw.begin()))fail("Course endpoint failed native round trip");
        best=b;out.chain=g;out.payload=std::move(z.data);out.metadata=std::move(z.node_metadata);
    };
    const auto bytecap=oracle?c.probe_bytes:std::min<std::uint64_t>(c.probe_bytes,raw.size()/12);
    auto reserve=[&](std::size_t n,unsigned leaves=1){check_deadline(cfg.deadline);if(leaves>c.max_probes-probes||n>bytecap-spent)return false;probes+=leaves;spent+=n;return true;};
    if(oracle){
        auto visit=[&](auto&& self,const GraphChain& p,unsigned d)->void{
            for(const auto& term:e){auto g=p;g.push_back(term);
                if(!reserve(raw.size())){exhausted=true;emit("skip",g,p,"budget");return;}
                auto z=encode_chain(g,raw);emit("trial",g,p,"full",bytes(g,z));choose(g,std::move(z));
            }
            if(d==c.depth)return;
            for(const auto& op:t){if(expanded>=c.max_expansions){exhausted=true;emit("skip",p,p,"expansion_budget");return;}
                ++expanded;auto g=p;g.push_back(op);emit("expand",g,p,"legal");self(self,g,d+1);if(exhausted)return;}
        };
        visit(visit,{},0);
        if(!exhausted&&c.split_width){
            std::vector<GraphChain> recipes,lanes(c.split_width);
            for(const auto& term:e)recipes.push_back({term});
            if(c.depth)for(const auto& op:t)if(course_lane_op(op))for(const auto& term:e)recipes.push_back({op,term});
            // Lazy cartesian product: O(width * recipe_size) traversal storage.
            auto branch=[&](auto&& self,unsigned lane)->void{
                if(lane<c.split_width){for(const auto& r:recipes){lanes[lane]=r;self(self,lane+1);if(exhausted)return;}return;}
                auto g=course_lane_graph(lanes);
                if(expanded>=c.max_expansions || !reserve(raw.size(),c.split_width)){exhausted=true;emit("skip",g,{},"split_budget");return;}
                ++expanded;auto z=encode_chain(g,raw);emit("trial",g,{},"split_full",bytes(g,z));choose(g,std::move(z));
            };branch(branch,0);
        }
        // Store fallback is always in the feasible domain, even if omitted from configured trials.
        emit("selected",out.chain,{},exhausted?"oracle_truncated":"oracle_complete",best,!exhausted);return out;
    }
    std::size_t n=std::min<std::uint64_t>({2048,raw.size()/5,bytecap/std::max(1u,c.max_probes)});
    // Full-archive publication is handled by the writer. At block level the
    // plain LZ guard avoids extrapolating a tiny-sample codebook to the entire
    // input. This is a distinct full encode, never hidden in sample counters.
    std::string guard_key;
    std::set<std::string> guard_keys;
    if(c.max_probes && c.probe_bytes && !raw.empty()){
        bool old_guard=false;
        for (const auto& term:e) {
            const bool mature=term.codec=="zstd.v1" || term.codec=="lzma2.xz.v1";
            if (!mature && (term.codec!="lz77h.v1" || old_guard)) continue;
            if (!mature) old_guard=true;
            GraphChain g{term}; guard_keys.insert(id(g)); check_deadline(cfg.deadline);
            auto z=encode_chain(g,raw);emit("full",g,{},mature?"plain_mature_guard":"plain_lz_guard",bytes(g,z));choose(g,std::move(z));
        }
        if(guard_keys.count(id(out.chain))) guard_key=id(out.chain);
    }
    // Keep sample concatenation and original byte-lane phase consistent.
    const unsigned align=c.split_width?c.split_width:1;
    if(c.split_width)n-=n%(6*align);
    if(!n || !c.max_probes){emit("selected",out.chain,{},guard_key.empty()?"budget_fallback":"no_sample_guard",best);return out;}
    Bytes sample; sample.reserve(n);
    // Three disjoint training spans; both quarter spans remain untouched.
    for(unsigned i=0;i<3;++i){auto len=n*(i+1)/3-n*i/3;auto pos=i==0?0:(i==1?(raw.size()-len)/2:raw.size()-len);
        pos-=pos%align;sample.insert(sample.end(),raw.begin()+pos,raw.begin()+pos+len);}
    PrefixCacheConfig pc;pc.executor_version="course-1";pc.input_sha256=key;pc.input_end=sample.size();
    pc.max_depth=c.depth;pc.max_entries=128;pc.max_bytes=1u<<20;
    // Avoid constructing a zero-depth cache if depth zero.
    pc.max_depth=std::max<std::size_t>(1,pc.max_depth);
    if(pc.input_sha256.empty())pc.input_sha256=std::string(64,'0');
    PrefixEncodeCache cache(pc);
    std::vector<CourseCandidate> measured;
    const unsigned review=(adaptive&&c.independent_review&&c.max_probes>=4)?std::min(2u,c.max_probes/4):0;
    const unsigned train_calls=c.max_probes-review;
    auto sample_cost=[&](const GraphChain& g,const ChainEncodeResult& z){return static_cast<std::uint64_t>(
        (static_cast<long double>(z.data.size())/n)*raw.size())+z.total_metadata_bytes+4*z.node_metadata.size()+graph_entry_bytes(g);};
    auto run_endpoint=[&](const GraphChain& p,const GraphNode& terminal){
        auto g=p;g.push_back(terminal);
        if(probes>=train_calls||!reserve(n))return false;
        auto z=caching?encode_chain_cached(g,sample,cache):encode_chain(g,sample);
        hits=caching?cache.stats().hits:0;auto cost=sample_cost(g,z);
        measured.push_back({g,cost});emit("trial",g,p,"sample",cost);return true;
    };
    if(c.split_width && c.split_width<=train_calls && expanded<c.max_expansions){
        // A deterministic proposal from the SAME grammar as the oracle. For each
        // byte lane, favor a transform only if its measured entropy proxy improves.
        // No data-dependent decoding: the exact recipe is in the graph table.
        std::vector<GraphChain> lanes;
        for(unsigned k=0;k<c.split_width;++k){
            Bytes lane;for(std::size_t i=k;i<sample.size();i+=c.split_width)lane.push_back(sample[i]);
            GraphChain prefix;
            double score=course_rank(lane,lane,0,0);
            if(c.depth)for(const auto& op:t)if(course_lane_op(op)&&expanded+1<c.max_expansions){
                ++expanded;check_deadline(cfg.deadline);
                auto z=encode_chain({op},lane);
                auto trial=course_rank(lane,z.data,z.total_metadata_bytes+4,1);
                if(trial<score){score=trial;prefix={op};}
            }
            auto preferred=std::find_if(e.begin(),e.end(),[&](auto& op){return score<.3?op.codec=="rans.v2":op.codec=="lz77h.v1";});
            if(preferred==e.end())preferred=std::find_if(e.begin(),e.end(),[](auto& op){return op.codec!="store.v1";});
            prefix.push_back(preferred==e.end()?e.front():*preferred); lanes.push_back(std::move(prefix));
        }
        auto g=course_lane_graph(lanes);
        if(reserve(n,c.split_width)){++expanded;auto z=encode_chain(g,sample);auto cost=sample_cost(g,z);
            measured.push_back({g,cost});emit("trial",g,{},"split_sample",cost);}
    }
    for(const auto& term:e)if(!run_endpoint({},term))break;
    auto cmp=[](const auto& a,const auto& b){return a.cost!=b.cost?a.cost<b.cost:chain_to_text(a.graph)<chain_to_text(b.graph);};
    std::vector<CoursePrefix> frontier={{{},course_rank(sample,sample,0,0)}};
    for(unsigned d=1;d<=c.depth&&!frontier.empty()&&probes<train_calls;++d){
        std::vector<CoursePrefix> ranked;
        for(const auto& parent:frontier){for(const auto& op:t){
            auto g=parent.graph;g.push_back(op);
            if(expanded>=c.max_expansions){emit("skip",g,parent.graph,"expansion_budget");break;}
            ++expanded;check_deadline(cfg.deadline);
            auto z=caching?encode_chain_cached(g,sample,cache):encode_chain(g,sample);hits=caching?cache.stats().hits:0;
            auto score=course_rank(sample,z.data,z.total_metadata_bytes+4*z.node_metadata.size(),d);
            ranked.push_back({g,score});emit("expand",g,parent.graph,"legal");
        }}
        std::sort(ranked.begin(),ranked.end(),[](auto& a,auto& b){return a.rank!=b.rank?a.rank<b.rank:chain_to_text(a.graph)<chain_to_text(b.graph);});
        if(ranked.empty())break;
        if(c.kind=="greedy" && ranked.front().rank>=frontier.front().rank){emit("prune",ranked.front().graph,frontier.front().graph,"no_proxy_improvement");break;}
        const unsigned w=c.kind=="greedy"?1u:(adaptive&&c.dynamic_width?std::min(c.width,static_cast<unsigned>(train_calls-probes)):c.width);
        frontier.clear();std::set<std::string> picked,families;
        auto take=[&](const CoursePrefix& x){if(frontier.size()<w&&picked.insert(id(x.graph)).second)frontier.push_back(x);};
        if(adaptive&&c.family_reserve)for(const auto& x:ranked)if(families.insert(x.graph.back().codec).second)take(x);
        for(const auto& x:ranked)take(x);
        for(const auto& x:ranked){auto parent=x.graph;parent.pop_back();bool kept=picked.count(id(x.graph));emit(kept?"keep":"prune",x.graph,parent,kept?"beam":"width");}
        // Share trials between remaining depths (do not exhaust all trials at depth one).
        const auto layer_end=probes+(train_calls-probes+c.depth-d)/(c.depth-d+1);
        // Try a compressing terminal first: raw Store is already the fallback.
        for(std::size_t j=0;j<e.size()&&probes<layer_end;++j)
          for(const auto& x:frontier){if(probes>=layer_end)break;run_endpoint(x.graph,e[(j+(e.size()>1&&e.front().codec=="store.v1"))%e.size()]);}
    }
    std::stable_sort(measured.begin(),measured.end(),cmp);
    if(review && !measured.empty()){
        Bytes valid;valid.reserve(n);
        for(unsigned i=0;i<2;++i){auto len=n*(i+1)/2-n*i/2;auto pos=(i?3:1)*(raw.size()/4)-len/2;
            pos-=pos%align;valid.insert(valid.end(),raw.begin()+pos,raw.begin()+pos+len);}
        std::vector<CourseCandidate> checked;
        for(const auto& x:measured){if(checked.size()>=review)break;
            const unsigned leaves=x.graph.front().codec=="dag.v1"?c.split_width:1;
            if(!reserve(n,leaves))continue;
            auto z=encode_chain(x.graph,valid);auto cost=sample_cost(x.graph,z);emit("review",x.graph,{},"disjoint_sample",cost);
            checked.push_back({x.graph,cost/2+x.cost/2+(cost%2+x.cost%2)/2});}
        if(!checked.empty()){std::stable_sort(checked.begin(),checked.end(),cmp);measured=std::move(checked);}
    }
    if(!measured.empty()&&id(measured.front().graph)!=id(store)&&!guard_keys.count(id(measured.front().graph))){check_deadline(cfg.deadline);
        auto& g=measured.front().graph;auto z=encode_chain(g,raw);emit("full",g,{},"sample_finalist",bytes(g,z));choose(g,std::move(z));}
    emit("selected",out.chain,{},id(out.chain)==id(store)?"store_guard":(guard_keys.count(id(out.chain))?(out.chain.front().codec=="lz77h.v1"?"plain_lz_guard":"plain_mature_guard"):"measured"),best);
    return out;
}
}
}
