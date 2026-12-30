// Graph search unit/contract checks using the real in-tree codecs.
#include "ac/compressor.hpp"
#include "ac/registry.hpp"
#include "ac/archive_cost.hpp"
#include <iostream>
#include <stdexcept>
#include <algorithm>
using namespace ac;
static int assertions=0;
static void ck(bool ok,const char* why){++assertions;if(!ok)throw std::runtime_error(why);}
int main(){
 register_builtin_codecs();
 Bytes raw(24576);
 for(std::size_t i=0;i<raw.size();++i)raw[i]=std::uint8_t((i/37+i%7)&255);
 auto run=[&](CourseSearchConfig c,const Bytes& in,std::vector<CourseSearchEvent>& ev){
   PlannerConfig p;
   c.trace=[&ev](const CourseSearchEvent& e){ev.push_back(e);};
   p.course=c;
   auto r=BlockCompressor(p).compress(in);
   ck(decode_chain(r.chain,r.payload,r.metadata)==in,"native decode differs");
   ck(!ev.empty()&&ev.front().kind=="begin"&&ev.back().kind=="selected","event endpoints");
   for(const auto& e:ev){
     ck(e.block_id==ev.front().block_id&&e.block_key==ev.front().block_key,"block identity");
     ck(e.expanded<=c.max_expansions&&e.probes<=c.max_probes&&e.probe_bytes<=c.probe_bytes,"budget exceeded");
   }
   return r;
 };
 CourseSearchConfig c; c.search_version=1; c.kind="exhaustive"; c.depth=2; c.transforms={"delta.v1(width=1)","stride.v1"};
 c.terminals={"store.v1","rans.v2","lz77h.v1(level=6)"};c.max_probes=40;c.probe_bytes=40ull*raw.size();c.max_expansions=100;
 std::vector<CourseSearchEvent> oracle;auto r=run(c,raw,oracle);
 ck(oracle.back().complete&&oracle.back().probes==21,"complete tiny grammar");
 auto minimum=UINT64_MAX;
 GraphChain p;
 auto enumerate=[&](auto&& self,unsigned depth)->void {
    for(const auto& terminal:c.terminals){
       auto g=p;g.push_back(parse_chain(terminal).at(0)); auto z=encode_chain(g,raw);
       minimum=std::min<std::uint64_t>(minimum,z.data.size()+serialize_metadata(z.node_metadata).size()+graph_entry_bytes(g));
    }
    if(depth<c.depth) for(auto& op:c.transforms){p.push_back(parse_chain(op).at(0));self(self,depth+1);p.pop_back();}
 };
 enumerate(enumerate,0);ck(oracle.back().cost==minimum,"independent oracle");
 c.max_probes=2;std::vector<CourseSearchEvent> trunc;run(c,raw,trunc);
 ck(!trunc.back().complete&&trunc.back().reason=="oracle_truncated","truncated oracle flag");
 for(auto s:{"greedy","beam","adaptive_beam"}){
   c.kind=s; c.max_probes=12; c.probe_bytes=2048;
   std::vector<CourseSearchEvent> e;run(c,raw,e);ck(e.back().cost>=minimum,"oracle domination");
 }
 c.kind="adaptive_beam";c.max_probes=20; c.width=4;std::vector<CourseSearchEvent> a,b;
 c.prefix_cache=false;auto off=run(c,raw,a);c.prefix_cache=true;auto on=run(c,raw,b);
 ck(chain_key(off.chain)==chain_key(on.chain)&&off.payload==on.payload&&off.metadata==on.metadata,"cache changes output");
 ck(b.back().cache_hits>0,"no shared prefix hit");
 ck(a.back().block_id!=b.back().block_id,"duplicate-input invocation IDs");
 // Archive writers supply a logical block id; every event of that invocation
 // must retain it even when the call order changes (parallel determinism).
 c.kind="adaptive_beam"; c.depth=2; c.width=4; c.max_probes=8; c.probe_bytes=1024;
 auto run_fixed=[&](std::uint64_t block_id,std::vector<CourseSearchEvent>& events){
   PlannerConfig p; auto cfg=c;
   cfg.trace=[&events](const CourseSearchEvent& e){events.push_back(e);};
   p.course=cfg;
   auto result=BlockCompressor(p).compress(raw,block_id);
   ck(decode_chain(result.chain,result.payload,result.metadata)==raw,"fixed-id decode differs");
   return result;
 };
 std::vector<CourseSearchEvent> fixed_a,fixed_b;
 auto fixed_result_a=run_fixed(41,fixed_a);
 auto fixed_result_b=run_fixed(41,fixed_b);
 ck(!fixed_a.empty()&&std::all_of(fixed_a.begin(),fixed_a.end(),[](const auto& e){return e.block_id==41;}),
    "explicit block id not propagated to every event");
 ck(chain_key(fixed_result_a.chain)==chain_key(fixed_result_b.chain)&&
    fixed_result_a.payload==fixed_result_b.payload,"explicit block id changed the selected graph");
 // Buffered events: the archive layer uses this for --similar candidates and
 // replays only the adopted candidate, so the archive trace keeps one selected.
 std::vector<CourseSearchEvent> original_trace,buffered_trace;
 auto buffered_config=c;
 buffered_config.trace=[&original_trace](const CourseSearchEvent& e){original_trace.push_back(e);};
 PlannerConfig buffered_plan; buffered_plan.course=buffered_config;
 auto buffered_result=BlockCompressor(buffered_plan).compress(raw,43,&buffered_trace);
 ck(original_trace.empty()&&!buffered_trace.empty()&&
    std::all_of(buffered_trace.begin(),buffered_trace.end(),[](const auto& e){return e.block_id==43;}),
    "buffered event callback leaked or lost block id");
 ck(decode_chain(buffered_result.chain,buffered_result.payload,buffered_result.metadata)==raw&&
    chain_key(buffered_result.chain)==chain_key(fixed_result_a.chain),"buffered result differs");
 c.probe_bytes=0;std::vector<CourseSearchEvent> none;auto st=run(c,raw,none);ck(st.chain[0].codec=="store.v1"&&none.back().probes==0,"zero-budget fallback");
 c.kind="adaptive_beam";c.probe_bytes=1;c.max_probes=8;c.terminals={"store.v1","lz77h.v1(level=6)"};
 std::vector<CourseSearchEvent> guard;auto guarded=run(c,raw,guard);
 ck(guarded.chain.front().codec=="lz77h.v1","tiny sample must not force Store on patterned data");
 ck(std::count_if(guard.begin(),guard.end(),[](auto& x){return x.kind=="full"&&x.reason=="plain_lz_guard";})==1,"guard not explicit");
 c.terminals={"store.v1","rans.v2"};std::vector<CourseSearchEvent> no_lz;run(c,raw,no_lz);
 ck(std::none_of(no_lz.begin(),no_lz.end(),[](auto& x){return x.reason=="plain_lz_guard";}),"guard escaped explicit domain");
 // depth zero: two serial terminals + 2^r DAG combinations; four lanes
 // charge four actual leaf trials per DAG and one raw length in bytes.
 for(unsigned w:{2u,4u}){
   c.kind="exhaustive";c.split_width=w;c.depth=0;c.max_probes=100;c.probe_bytes=100ull*raw.size();c.terminals={"store.v1","rans.v2"};
   std::vector<CourseSearchEvent> split;run(c,raw,split);
   auto trials=std::count_if(split.begin(),split.end(),[](auto& x){return x.reason=="split_full";});
   ck(trials==(1<<w)&&split.back().complete,"all lane combinations");
   ck(split.back().probes==2+w*(1u<<w),"split leaf probe budget");
   ck(split.back().probe_bytes==raw.size()*(2+(1u<<w)),"split byte budget");
   c.depth=1;c.max_probes=16;c.probe_bytes=2048;c.kind="adaptive_beam";
   std::vector<CourseSearchEvent> s;run(c,raw,s);
   ck(std::any_of(s.begin(),s.end(),[](auto& x){return x.reason=="split_sample";}),"sampled lane proposal absent");
 }
 // ---- v2 adaptive search (default policy) ----
 {
  // T08 fixture: direct LZ = 4646 bytes, stride.v1->lz77h = 570 bytes (819 B archive).
  Bytes p(1u<<17);
  for(std::size_t i=0;i<p.size();++i)p[i]=std::uint8_t(((i/4)*7+i%5)%256);
  CourseSearchConfig v; v.search_version=2; v.kind="adaptive_beam"; v.depth=1;
  v.transforms={"delta.v1(width=1)","stride.v1"};
  v.terminals={"store.v1","lz77h.v1(level=6)","rans.v2"};
  v.max_probes=40; v.probe_bytes=12000000; v.max_expansions=64;
  std::vector<CourseSearchEvent> e40; auto r40=run(v,p,e40);
  ck(chain_to_text(r40.chain)=="stride.v1->lz77h.v1(level=6)","v2 40 probes did not select the T08 819-byte graph");
  ck(e40.back().cost==570,"v2 T08 selected cost");
  ck(e40.back().probes==8&&e40.back().probe_bytes==53248,"v2 T08 probe accounting");
  ck(e40.back().sample_train==8192&&e40.back().sample_valid==4096&&e40.back().sample_reviews==3,"v2 sample plan fields");
  ck(e40.back().full_calls==2&&e40.back().full_bytes==2*p.size(),"v2 full ledger");
  ck(e40.back().verify_calls==1&&e40.back().verify_bytes==p.size(),"v2 deferred verify once");
  ck(e40.back().work_bytes==e40.back().probe_bytes+e40.back().full_bytes+
     e40.back().transform_bytes+e40.back().verify_bytes,"v2 work ledger sum");
  v.max_probes=8; std::vector<CourseSearchEvent> e8; auto r8=run(v,p,e8);
  ck(chain_to_text(r8.chain)=="stride.v1->lz77h.v1(level=6)"&&e8.back().cost==570,"v2 8 probes missed 819-byte path");
  ck(e8.back().probe_bytes==53248,"v2 8-probe byte ledger");
  // C1 ablation: without charging the fixed header once, the same 8-probe run keeps the 4646 guard.
  CourseSearchConfig nf=v; nf.max_probes=8; nf.fixed_cost_model=false;
  std::vector<CourseSearchEvent> ne; auto nr=run(nf,p,ne);
  ck(ne.back().cost==4646,"no-fixed-cost ablation unexpectedly found the 819-byte path");
  // Legacy switch replays the old T08 result exactly.
  CourseSearchConfig lv=v; lv.search_version=1; lv.max_probes=40;
  std::vector<CourseSearchEvent> le; auto lr=run(lv,p,le);
  ck(chain_to_text(lr.chain)=="lz77h.v1(level=6)"&&le.back().cost==4646,"legacy adaptive replay changed");
  // Deferred verification toggle: eager mode decodes guard and finalist.
  CourseSearchConfig ev2=v; ev2.max_probes=8; ev2.deferred_verify=false;
  std::vector<CourseSearchEvent> ee; auto er=run(ev2,p,ee);
  ck(er.chain.size()==2&&ee.back().verify_calls==2&&ee.back().verify_bytes==2*p.size(),"eager verify ledger");
  // Short-block whole-block comparison: rANS beats Store and plain LZ on 512 zero bytes.
  Bytes tiny(512,0); CourseSearchConfig s=v; s.max_probes=8; s.probe_bytes=65536;
  std::vector<CourseSearchEvent> se; auto sr=run(s,tiny,se);
  ck(chain_to_text(sr.chain)=="rans.v2","short-block direct compare missed rANS");
  ck(std::any_of(se.begin(),se.end(),[](auto& x){return x.reason=="short_direct";}),"short_direct event absent");
  // Zero budget in v2: Store, no guard, no full encode, no verification.
  CourseSearchConfig z=v; z.max_probes=0; z.probe_bytes=0;
  std::vector<CourseSearchEvent> ze; auto zr=run(z,p,ze);
  ck(zr.chain[0].codec=="store.v1"&&ze.back().probes==0&&ze.back().full_calls==0&&
     ze.back().work_bytes==0,"v2 zero-budget fallback");
 }
 c.terminals={"delta.v1"};bool rejected=false;try{validate_course_search(c);}catch(const Error&){rejected=true;}ck(rejected,"invalid terminal role");
 std::cout<<"course-search: "<<assertions<<" assertions passed; oracle graphs=21\n";
}
