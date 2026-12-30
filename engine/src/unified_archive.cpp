#include "ac/archive.hpp"
#include "ac/hash.hpp"
#include "ac/registry.hpp"
#include "object_archive.hpp"
#include "unified_layout.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <cstdio>
#include <deque>
#include <fstream>
#include <future>
#include <numeric>
#include <random>
#include <sstream>
#include <unordered_map>
#include <tuple>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace ac {
namespace oa=object_archive;
namespace ul=unified_layout;
namespace {
using Clock=std::chrono::steady_clock;
uint64_t micros(Deadline start) {
    return static_cast<uint64_t>(std::max<int64_t>(0,std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count()));
}
uint64_t remaining_us(Deadline end) {
    if(end==Deadline::max())return UINT64_MAX;
    return static_cast<uint64_t>(std::max<int64_t>(0,std::chrono::duration_cast<std::chrono::microseconds>(end-Clock::now()).count()));
}
std::string escape(std::string_view s) {
    std::string r;
    for(unsigned char c:s){
        switch(c) { case '\r':r+="\\r";break;case '\n':r+="\\n";break;case '\t':r+="\\t";break;
        case '\\':r+="\\\\";break;case '"':r+="\\\"";break;
        default: if(c<32){char b[7];std::snprintf(b,sizeof(b),"\\u%04x",unsigned(c));r+=b;}else r+=char(c);
        }
    }
    return r;
}
class PayloadStage {
public:
    explicit PayloadStage(const fs::path& final_path) {
        std::random_device rng;
        path=final_path.parent_path()/("ac-plan-"+std::to_string(rng())+"-"+std::to_string(rng()));
        if(!fs::create_directory(path))fail("cannot reserve candidate staging directory");
        path/= "payload";
    }
    ~PayloadStage(){std::error_code ec;fs::remove(path,ec);fs::remove(path.parent_path(),ec);}
    PayloadStage(const PayloadStage&)=delete;
    PayloadStage& operator=(const PayloadStage&)=delete;
    fs::path path;
};
struct CachedObject {
    std::string key,context;
    uint64_t token=0,budget=0,decode_us=0,work_us=0,charge=0,tick=0;
    bool explored=false;
    Bytes raw;
    BlockCompressResult result;
};
class VerifiedObjectCache {
public:
    explicit VerifiedObjectCache(uint64_t cap):capacity_(cap){}
    std::shared_ptr<const CachedObject> find(const std::string& key,ByteView raw){
        std::lock_guard<std::mutex> lock(mutex_);
        auto it=entries_.find(key);
        if(it==entries_.end()||it->second->raw.size()!=raw.size()||
           !std::equal(raw.begin(),raw.end(),it->second->raw.begin()))return {};
        it->second->tick=++clock_;return it->second;
    }
    bool has_token(uint64_t token) {
        std::lock_guard<std::mutex> lock(mutex_);
        return tokens_.count(token)!=0;
    }
    void keep(std::string key,std::string context,uint64_t token,uint64_t budget,
              const Bytes& raw,const BlockCompressResult& result,uint64_t decode_us,uint64_t work_us,bool explored){
        const uint64_t charge=raw.size()+result.payload.size()+oa::graph_record_bytes(result.chain)+[&]{uint64_t n=0;for(const auto& m:result.metadata)n+=m.size()+4;return n;}()+256;
        if(charge>capacity_)return;
        std::lock_guard<std::mutex> lock(mutex_);
        if(auto it=entries_.find(key);it!=entries_.end()){
            if(it->second->context==context&&it->second->budget>=budget&&it->second->result.payload.size()<=result.payload.size()&&(!explored||it->second->explored))return;
            drop(it);
        }
        while(!entries_.empty()&&charge>capacity_-bytes_){
            auto it=std::min_element(entries_.begin(),entries_.end(),[](auto const& a,auto const& b){return a.second->tick<b.second->tick;});
            drop(it);
        }
        auto item=std::make_shared<CachedObject>();item->key=key;item->context=std::move(context);item->token=token;item->budget=budget;
        item->raw=raw;item->result=result;item->result.free_fast.reset();item->decode_us=decode_us;item->work_us=work_us;
        item->explored=explored;item->charge=charge;item->tick=++clock_;bytes_+=charge;peak_=std::max(peak_,bytes_);++tokens_[token];entries_.emplace(std::move(key),std::move(item));
    }
    uint64_t peak()const {return peak_;}
private:
    using Map=std::map<std::string,std::shared_ptr<CachedObject>>;
    void drop(Map::iterator it){
        bytes_-=it->second->charge;
        auto pos=tokens_.find(it->second->token);
        if(pos!=tokens_.end()&&!--pos->second)tokens_.erase(pos);
        entries_.erase(it);
    }
    std::mutex mutex_;Map entries_;
    std::unordered_map<uint64_t,unsigned> tokens_;
    uint64_t capacity_,bytes_=0,clock_=0,peak_=0;
};
uint64_t object_token(const ul::Object& o){
    uint64_t h=1469598103934665603ull;
    for(auto r:o.ranges)for(auto n:{uint64_t(r.file),r.offset,uint64_t(r.length)}){h^=n;h*=1099511628211ull;}
    return h^o.raw_size;
}
struct Encoded {
    Bytes raw;
    BlockCompressResult choice;
    std::shared_ptr<const CachedObject> cached;
    bool reused=false;
    std::string cache_key,context;
    uint64_t token=0,budget=0,work_us=0;
};
// A layout's pricing probe reads only the requested representation slice.
// It is explicitly a cost forecast, never a validated complete graph.
Bytes layout_probe(const ul::Object& object,const std::vector<ul::Input>& inputs,uint64_t offset,size_t n){
    Bytes out(n);size_t target=0;uint64_t position=0;
    for(auto range:object.ranges){
        const uint64_t end=position+range.length;
        if(end>offset && target<n){
            const auto begin=std::max(offset,position);
            const auto take=std::min<uint64_t>(end-begin,n-target);
            std::ifstream input(inputs.at(range.file).path,std::ios::binary);
            if(!input)fail("layout probe source open failed");
            ul::read_exact(input,range.offset+begin-position,MutByteView(out).subspan(target,take));
            target+=take;offset+=take;
        }
        position=end;if(target==n)break;
    }
    if(target!=n)fail("layout probe range not covered");
    return out;
}
struct MeasuredPlan {
    // Immutable inverse-verified payloads survive the originating plan.
    std::vector<std::shared_ptr<PayloadStage>> stages;
    std::vector<oa::PayloadExtent> extents;
    oa::Plan wire;
    uint64_t payload=0, bytes=0, elapsed_us=0, decode_us=0;
    uint64_t objects=0,shared=0,members=0,raw_read=0,access=0;
    size_t layout_idx=0;
    std::vector<uint64_t> per_object_decode;
    std::vector<uint32_t> per_object_payload_crc;
    double amp=0;
    std::string name;
};
uint64_t sat_mul(uint64_t a,uint64_t b){return b&&a>UINT64_MAX/b?UINT64_MAX:a*b;}
uint64_t sat_add(uint64_t a,uint64_t b){return a>UINT64_MAX-b?UINT64_MAX:a+b;}
uint64_t object_cost(const oa::Object& o,const GraphChain& chain,const std::map<std::string,uint32_t>& known) {
    return oa::add(oa::add(o.payload_size,oa::object_record_bytes(o)),known.count(chain_key(chain))?0:oa::graph_record_bytes(chain));
}
std::uint64_t default_encoder_memory() {
    // Fixed resource baseline, not an input-size/mode threshold.  The reader
    // has a separate 512 MiB cap; choose a conservative object working set.
    return 1ull<<30;
}
}
CompressReport ArchiveWriter::finish_unified_objects() {
    if(finished_||entries_.empty()||imported_)fail("unified compression requires a new archive");
    const auto began=options_.auto_archive_started==Deadline::max()?Clock::now():options_.auto_archive_started;
    if(options_.deadline==Deadline::max()&&!options_.free_search_audit)
        options_.deadline=began+std::chrono::seconds(480);
    check_deadline(options_.deadline);
    const fs::path output=path_from_utf8(archive_path_);
    if(!output.parent_path().empty())fs::create_directories(output.parent_path());
    if(!overwrite_&&fs::exists(output))fail("archive already exists");
    const uint64_t memory=options_.resource_memory_bytes?options_.resource_memory_bytes:default_encoder_memory();
    if(memory<16ull<<20)fail("unified resource memory budget below 16 MiB minimum");
    // Reserve capacity for the layout table, verification buffers and codec;
    // the same capacity calculation applies to all modes and all inputs.
    const uint32_t capacity=static_cast<uint32_t>(std::min<uint64_t>({options_.chunk_size,32ull<<20,memory/16}));
    if(!capacity)fail("unified resource budget admits no object");
    std::vector<ul::Input> sources(entries_.size());
    std::vector<oa::File> files(entries_.size());
    std::vector<fs::file_time_type> initial_times(entries_.size());
    uint64_t raw=0,regular_count=0;
    for(size_t i=0;i<entries_.size();++i){
        const auto& e=entries_[i];
        sources[i].size=e.size;sources[i].directory=e.type==EntryType::Directory;
        files[i].path=e.path;files[i].directory=sources[i].directory;
        files[i].size=e.size;files[i].mtime_ms=e.mtime_ms;
        if(!sources[i].directory){raw=oa::add(raw,e.size);++regular_count;}
    }
    for(const auto& p:pending_files_){sources.at(p.entry_index).path=p.source;initial_times[p.entry_index]=fs::last_write_time(p.source);}
    if(regular_count!=pending_files_.size())fail("unified source manifest mismatch");
    // Necessary V9 wire bytes are independent of codec/layout choice.
    // Every nonempty file needs at least ceil(size/object_capacity) slice
    // records, and at least one physical object and graph must exist.
    // Payload and inverse metadata can only increase this conservative bound.
    oa::Plan minimum_wire;minimum_wire.files=files;
    uint64_t mandatory_bytes=oa::archive_bytes(minimum_wire,0);
    for(const auto& f:files)if(!f.directory&&f.size){
        const uint64_t slices=1+(f.size-1)/capacity;
        mandatory_bytes=oa::add(mandatory_bytes,oa::mul(slices,20));
    }
    if(raw)mandatory_bytes=oa::add(mandatory_bytes,41+4+8+1);
    if(options_.max_archive_bytes&&options_.max_archive_bytes<mandatory_bytes)
        fail("infeasible archive byte budget: mandatory V9 wire lower bound "+
             std::to_string(mandatory_bytes)+" bytes exceeds "+std::to_string(options_.max_archive_bytes));
    if(options_.max_ratio_percent>0&&raw&&
       (long double)mandatory_bytes*100.0L>(long double)raw*options_.max_ratio_percent)
        fail("infeasible archive ratio budget: mandatory V9 wire lower bound "+std::to_string(mandatory_bytes)+" bytes");

    const double exploration=options_.mode==CompressionMode::Fast?0.20:
        options_.mode==CompressionMode::Extreme?0.90:0.55;
    const auto limit=options_.deadline;
    ul::Config lc;lc.object_bytes=capacity;lc.memory_bytes=memory;
    lc.deadline=limit;
    lc.access_bytes=options_.max_access_bytes?options_.max_access_bytes:512ull<<20;
    lc.access_amplification=options_.max_access_amplification;
    if(options_.max_access_bytes){
        lc.access_floor_bytes=std::min<uint64_t>(lc.access_floor_bytes,lc.access_bytes);
        for(const auto& f:sources)if(!f.directory&&f.size>options_.max_access_bytes)
            fail("file length exceeds explicit single-file access byte constraint");
    }
    if(options_.access_amplification_explicit)lc.access_floor_bytes=0;
    lc.enable_container_boundaries=!options_.no_container_pool;
    lc.enable_sharing=options_.block_history&&!options_.no_auto_layout&&!options_.no_container_pool;
    lc.enable_grouping=!options_.no_auto_layout && (!options_.custom_group_member||options_.solid_threshold>0);
    // A specified graph is a hard constraint on the caller's partitions.
    if(!options_.explicit_graph.empty()){
        lc.enable_container_boundaries=false;
        lc.enable_grouping=false;
        lc.enable_sharing=options_.dedup&&options_.block_history&&!options_.no_container_pool;
    }else if(options_.dedup&&options_.block_history&&!options_.no_container_pool){
        lc.enable_sharing=true;
    }
    if(options_.custom_group_member)lc.group_member_max=options_.solid_threshold;
    if(options_.custom_group_capacity)lc.group_bytes=options_.solid_group_size;
    // A fixed set of enabled operators, with discovery bounded by the user's
    // resource budget rather than an archive size/count/profile route.
    // Mandatory source CRC scan also measures the machine's actual input
    // throughput, including small-file open overhead. Do not assume a
    // fixed data-size cutover or grant speculative work before this cost.
    const auto io_started=Clock::now();
    for(size_t i=0;i<sources.size();++i){
        check_cancel();check_deadline(limit);
        if(!sources[i].directory)files[i].crc=ul::file_crc(sources[i],limit);
    }
    const uint64_t io_us=std::max<uint64_t>(1,micros(io_started));
    const long double io_per_byte=(long double)io_us/std::max<uint64_t>(1,raw);
    const auto remaining=remaining_us(limit);
    if(remaining!=UINT64_MAX){
        // Reserve a measured source scan, baseline read/write and final copy before discovery.
        const auto mandatory_reserve=std::min<uint64_t>(remaining,sat_mul(io_us,4));
        const auto share=static_cast<uint64_t>((remaining-mandatory_reserve)*(0.10+0.18*exploration));
        lc.discovery_deadline=Clock::now()+std::chrono::microseconds(share);
    }
    auto plans=ul::enumerate(sources,lc);
    CompressReport report;
    report.budget_decision="unified-resource-search";report.archive_version=oa::kVersion;
    report.entries=entries_.size();report.files=regular_count;report.directories=report.entries-report.files;report.raw_bytes=raw;
    report.unified_layout_diagnostics=plans.diagnostics;
    report.unified_memory_budget=memory;
    report.unified_object_capacity=capacity;
    uint64_t decode_budget=options_.max_decode_us;
    report.unified_decode_budget_us=decode_budget;
    report.unified_auto_decode_multiplier=options_.auto_decode_multiplier;
    report.unified_access_budget=lc.access_bytes;
    report.unified_access_amplification_budget=lc.access_amplification;
    report.unified_exploration_fraction=exploration;
    if(plans.layouts.empty())fail("unified search produced no feasible layout");
    SearchStats stats;
    std::ofstream trace;
    if(!options_.route_trace_path.empty()){
        trace.open(path_from_utf8(options_.route_trace_path),std::ios::binary|std::ios::trunc);
        if(!trace)fail("cannot open unified route trace");
    }
    std::mutex trace_lock;
    uint64_t sequence=0;std::atomic<uint64_t> observed{0};
    auto tracer=[&](const UnifiedTrace& t){
        ++observed;
        std::lock_guard<std::mutex> guard(trace_lock);
        ++report.unified_blocks;report.unified_profile_bytes+=t.profile_bytes;
        report.unified_probe_calls+=t.probe_calls;report.unified_probe_input_bytes+=t.probe_input_bytes;
        report.unified_baseline_sample_bytes+=t.baseline_sample_bytes;
        report.unified_baseline_validation_bytes+=t.baseline_validation_bytes;
        // Search receipts contain the word "budget" even when nothing was
        // refused. Count actual refusal/exhaustion markers, not substrings.
        const auto no_budget=[&]{
            const std::string_view receipt=t.stop_reason;
            constexpr std::string_view key=";budget_refused=";
            const auto pos=receipt.find(key);
            const bool refused=pos!=std::string_view::npos &&
                receipt.substr(pos+key.size(),2)!="0;";
            return refused || receipt.find(";budget_remaining_us=0;")!=std::string_view::npos ||
                receipt.find(";soft_deadline_exhausted=1;")!=std::string_view::npos;
        };
        if(no_budget())++report.unified_no_budget_blocks;
        if(!trace.is_open())return;
        trace<<"{\"sequence\":"<<sequence++<<",\"block_bytes\":"<<t.block_bytes<<",\"decision\":\""<<escape(t.decision)
             <<"\",\"profile_bytes\":"<<t.profile_bytes<<",\"probe_budget_bytes\":"<<t.probe_budget_bytes
             <<",\"probe_input_bytes\":"<<t.probe_input_bytes<<",\"probe_calls\":"<<t.probe_calls
             <<",\"baseline_sample_bytes\":"<<t.baseline_sample_bytes<<",\"baseline_validation_bytes\":"<<t.baseline_validation_bytes
             <<",\"stop_reason\":\""<<escape(t.stop_reason)<<"\",\"trials\":[";
        for(size_t i=0;i<t.trials.size();++i){
            const auto& a=t.trials[i];if(i)trace<<',';
            trace<<"{\"id\":"<<a.id<<",\"chain\":\""<<escape(a.chain)<<"\",\"sample_input\":"<<a.sample_input
                 <<",\"sample_bytes\":"<<a.sample_bytes<<",\"validation_bytes\":"<<a.validation_bytes
                 <<",\"admitted\":"<<(a.admitted?"true":"false")<<",\"chosen\":"<<(a.chosen?"true":"false")<<'}';
        }
        trace<<"],\"candidates\":[";
        for(size_t i=0;i<t.candidates.size();++i){
            const auto& a=t.candidates[i];if(i)trace<<',';
            trace<<"{\"id\":"<<a.id<<",\"chain\":\""<<escape(a.chain)<<"\",\"disposition\":\""<<escape(a.disposition)
                 <<"\",\"reason\":\""<<escape(a.reason)<<"\",\"sample_bytes\":"<<a.sample_bytes
                 <<",\"validation_bytes\":"<<a.validation_bytes<<",\"validation_rank\":"<<a.validation_rank
                 <<",\"full_bytes\":"<<a.full_bytes<<'}';
        }
        trace<<"]}\n";
    };
    // Cheap lower estimate only schedules which full candidates to measure.
    // Every accepted plan competes on exact wire bytes; no estimated-size
    // winner is published. Tie-break independent first, preserving boundaries.
    std::vector<size_t> queue(plans.layouts.size());std::iota(queue.begin(),queue.end(),0u);
    auto proxy=[&](const ul::Layout& p){return sat_add(p.raw_read_bytes,p.structural_overhead);};
    struct Forecast {uint64_t wire=0,probe_us=0,sample_bytes=0;};
    std::vector<Forecast> forecasts(plans.layouts.size());
    std::unordered_map<uint64_t,unsigned> appearances;
    for(const auto& layout:plans.layouts)for(const auto& o:layout.objects)++appearances[object_token(o)];
    VerifiedObjectCache cache(memory/8);
    const auto probe_left=remaining_us(limit);
    // Round-robin cheap pricing: every eligible family gets an equal
    // first chance. The forecast uses concrete sample bytes and is only
    // ranking evidence, not authorization to discard a feasible winner.
    const uint64_t probe_total=probe_left==UINT64_MAX?500000:static_cast<uint64_t>(
        (probe_left-std::min(probe_left,sat_mul(io_us,4)))*0.05*exploration);
    const Deadline probe_end=Clock::now()+std::chrono::microseconds(probe_total);
    const auto cheap_graph=parse_chain("zstd.v1(level=1)");
    for(size_t k=0;k<plans.layouts.size();++k){
        const auto& layout=plans.layouts[k];auto& forecast=forecasts[k];forecast.wire=proxy(layout);
        if(layout.objects.empty()||Clock::now()>=probe_end)continue;
        const auto probe_start=Clock::now();
        const auto family_end=probe_start+(probe_end-probe_start)/std::max<size_t>(1,plans.layouts.size()-k);
        size_t small=0,large=0;
        for(size_t j=1;j<layout.objects.size();++j){
            if(layout.objects[j].raw_size<layout.objects[small].raw_size)small=j;
            if(layout.objects[j].raw_size>layout.objects[large].raw_size)large=j;
        }
        auto rate=[&](size_t j)->double{
            const auto& o=layout.objects[j];if(Clock::now()>=family_end||!o.raw_size)return 1.0;
            const auto available=remaining_us(family_end);
            const size_t n=std::min<uint64_t>({o.raw_size,16384ull,static_cast<uint64_t>(available/std::max<long double>(io_per_byte,0.002L))});
            if(!n)return 1.0;
            try {
                auto sample=layout_probe(o,sources,(o.raw_size-n)/2,n);
                auto encoded=encode_chain(cheap_graph,sample);forecast.sample_bytes+=n;
                return std::min(1.0,double(encoded.data.size())/double(n));
            }catch(const Error&){return 1.0;}
        };
        const double a=rate(small),b=small==large?a:rate(large);
        const uint64_t split=(uint64_t(layout.objects[small].raw_size)+layout.objects[large].raw_size)/2;
        long double predicted=layout.structural_overhead;
        for(auto& o:layout.objects)predicted+=o.raw_size*(o.raw_size<=split?a:b);
        forecast.wire=static_cast<uint64_t>(std::min<long double>(UINT64_MAX,predicted));
        forecast.probe_us=micros(probe_start);
    }
    // Full layouts are evaluated best-first, then by expected improvement
    // per outstanding measured unit of work. Raw estimates never win writes.
    std::stable_sort(queue.begin(),queue.end(),[&](size_t a,size_t b){return forecasts[a].wire<forecasts[b].wire;});
    // Independent and layouts of identical physical objects need not be
    // re-encoded. This is exact equivalence, not a data-dependent shortcut.
    auto equivalent=[](const ul::Layout& a,const ul::Layout& b){
        if(a.objects.size()!=b.objects.size()||a.recipes.size()!=b.recipes.size())return false;
        for(size_t i=0;i<a.objects.size();++i){
            const auto& x=a.objects[i];const auto& y=b.objects[i];
            if(x.raw_size!=y.raw_size||x.ranges.size()!=y.ranges.size())return false;
            for(size_t j=0;j<x.ranges.size();++j){
                const auto& p=x.ranges[j];const auto& q=y.ranges[j];
                if(p.file!=q.file||p.offset!=q.offset||p.length!=q.length)return false;
            }
        }
        for(size_t i=0;i<a.recipes.size();++i){
            const auto& x=a.recipes[i];const auto& y=b.recipes[i];if(x.size()!=y.size())return false;
            for(size_t j=0;j<x.size();++j)if(x[j].object!=y[j].object||x[j].offset!=y[j].offset||x[j].length!=y[j].length)return false;
        }
        return true;
    };
    // Keep exact-charge, inverse-verified logical plans without archive copies.
    std::vector<std::unique_ptr<MeasuredPlan>> frontier;
    MeasuredPlan* best=nullptr;
    uint64_t rate_work=0,rate_us=0,sequence_id=0;
    std::vector<size_t> encoded_layouts;
    bool incumbent_pass=true,incremental_round_pending=true;
    std::optional<size_t> best_layout_idx;
    uint64_t floor_bytes=0,floor_objects=0,floor_work_us=0,floor_payload=0,stage_write_us=0;
    const auto final_reserve=[&](uint64_t wire_bytes){
        // One payload read, one output write, two copy CRCs and one
        // destination readback CRC. Estimate conservatively from measured rates.
        const auto write_per_byte=floor_payload?static_cast<long double>(stage_write_us)/floor_payload:io_per_byte;
        return std::max<uint64_t>(5000,static_cast<uint64_t>(std::min<long double>(UINT64_MAX,
            (3*io_per_byte+std::max(io_per_byte,write_per_byte))*wire_bytes*1.15L)));
    };
    const auto output_dir=output.parent_path().empty()?fs::current_path():output.parent_path();
    // Concurrent graph work uses bounded lanes determined only by memory
    // reservation and requested threads, never by input kind or count.
    const unsigned workers=static_cast<unsigned>(std::clamp<uint64_t>(std::min<uint64_t>(options_.threads,memory/std::max<uint64_t>(128ull<<20,8ull*capacity)),1,32));
    const uint64_t lane_memory=memory/workers;
    report.unified_workers=workers;
    Deadline optional_end=Deadline::max();
    while(!queue.empty()){
        check_cancel();
        auto unresolved=[&](size_t k){
            uint64_t work=0;
            for(const auto& o:plans.layouts[k].objects){
                work=sat_add(work,cache.has_token(object_token(o))?o.raw_size/16+1:o.raw_size+4096);
            }
            return std::max<uint64_t>(1,work);
        };
        if(best){
            auto merit=[&](size_t k){
                const auto prediction=forecasts[k].wire;
                const long double upside=best->bytes>prediction?best->bytes-prediction:0;
                // One uncertainty allowance keeps nonwinning forecasts
                // explorable rather than treating a sample as exact proof.
                return (upside+double(best->bytes)/std::sqrt(double(report.free_measured_archive_plans+1))*0.05)/unresolved(k);
            };
            std::stable_sort(queue.begin(),queue.end(),[&](size_t a,size_t b){return merit(a)>merit(b);});
        }
        // Refine the already verified incumbent incrementally before a full alternative
        // layout purchase. It is eligible for every archive, not a large-data route.
        if(best&&best_layout_idx&&incremental_round_pending){
            if(auto it=std::find(queue.begin(),queue.end(),*best_layout_idx);it!=queue.end())std::rotate(queue.begin(),it,it+1);
        }
        const size_t idx=queue.front();queue.erase(queue.begin());
        const auto& layout=plans.layouts[idx];
        CompressReport::UnifiedLayoutCandidate row;
        const bool mandatory=incumbent_pass;
        const bool incremental=!mandatory&&best&&best_layout_idx&&idx==*best_layout_idx&&incremental_round_pending;
        if(incremental)incremental_round_pending=false;
        row.name=layout.name+(mandatory?":incumbent":"");row.objects=layout.objects.size();row.raw_read_bytes=layout.raw_read_bytes;
        row.shared_bytes=layout.shared_bytes;row.estimated_bytes=forecasts[idx].wire;row.access_bytes=layout.worst_access_raw_bytes;
        row.probe_sample_bytes=forecasts[idx].sample_bytes;row.probe_us=forecasts[idx].probe_us;
        row.access_amplification=layout.worst_read_amplification;row.sampled_ranges=layout.sampled_ranges;
        row.unexamined_ranges=layout.unexamined_ranges;
        bool same=false;
        for(auto prior:encoded_layouts)if(equivalent(layout,plans.layouts[prior])){same=true;break;}
        if(same){row.disposition="equivalent";row.reason="identical physical objects and recipes";report.unified_layout_candidates.push_back(row);continue;}
        if((options_.max_access_bytes&&layout.worst_access_raw_bytes>options_.max_access_bytes)||
           (options_.access_amplification_explicit&&layout.worst_read_amplification>lc.access_amplification)){
            row.disposition="resource-refused";row.reason="explicit access constraint";report.unified_layout_candidates.push_back(row);continue;
        }
        const uint64_t left=remaining_us(limit);
        // The read/CRC scan supplies actual throughput for the final copy
        // reserve. Additional layout trials spend one shared exploration
        // deadline and reuse already verified object measurements.
        uint64_t reserve=final_reserve(best?best->bytes:layout.raw_read_bytes);
        if(options_.free_decode_tolerance_bp)reserve=sat_add(reserve,reserve/100+1);
        if(best && left!=UINT64_MAX){
            const auto extra=remaining_us(optional_end);
            const auto estimate=rate_work?static_cast<uint64_t>(std::min<long double>(UINT64_MAX,(long double)unresolved(idx)*rate_us/rate_work)):reserve;
            if(left<=reserve || extra==0 || (estimate>std::min(extra,left-reserve) && report.free_measured_archive_plans>=2)){
                row.disposition="resource-refused";row.reason="shared remaining encode time / unresolved object work / finalization reserve";report.unified_layout_candidates.push_back(row);continue;
            }
        }
        if(best){
            std::error_code ec;auto space=fs::space(output_dir,ec);
            const uint64_t need=sat_add(layout.raw_read_bytes,best->bytes);
            if(!ec&&space.available<need){row.disposition="resource-refused";row.reason="staging disk budget";report.unified_layout_candidates.push_back(row);continue;}
        }
        const auto plan_start=Clock::now();
        const auto reserved=best?std::min(reserve,left):std::min(reserve,left/2);
        const auto finalize_limit=limit==Deadline::max()?limit:limit-std::chrono::microseconds(reserved);
        const auto trial_limit=best?std::min(finalize_limit,optional_end):finalize_limit;
        // Give other feasible layout families part of the common optional budget.
        // Incremental refinement can finish even when this soft exploration ends.
        auto search_limit=trial_limit;
        if(incremental&&trial_limit!=Deadline::max()){
            size_t eligible=1;for(auto k:queue){const auto& p=plans.layouts[k];
                if((!options_.max_access_bytes||p.worst_access_raw_bytes<=options_.max_access_bytes)&&
                   (!options_.access_amplification_explicit||p.worst_read_amplification<=lc.access_amplification))++eligible;}
            search_limit=Clock::now()+std::chrono::microseconds(static_cast<uint64_t>(remaining_us(trial_limit)/std::sqrt(double(eligible))));
        }
        // The verified incumbent payloads remain on disk during optional work.
        try{
            MeasuredPlan candidate;
            candidate.name=row.name;candidate.layout_idx=idx;candidate.objects=layout.objects.size();candidate.shared=layout.shared_bytes;
            candidate.raw_read=layout.raw_read_bytes;candidate.access=layout.worst_access_raw_bytes;candidate.amp=layout.worst_read_amplification;
            auto stage=std::make_shared<PayloadStage>(output_dir/output.filename());
            candidate.stages.push_back(stage);
            candidate.wire.files=files;
            for(size_t i=0;i<files.size();++i){
                for(const auto& s:layout.recipes.at(i))candidate.wire.files[i].slices.push_back({s.object,s.offset,s.length});
            }
            std::ofstream out(stage->path,std::ios::binary|std::ios::trunc);
            if(!out)fail("unified candidate payload staging failed");
            std::map<std::string,uint32_t> known;
            if(incremental){
                candidate.extents=best->extents;
                candidate.stages.insert(candidate.stages.end(),best->stages.begin(),best->stages.end());
                candidate.wire.objects=best->wire.objects;candidate.wire.graphs=best->wire.graphs;
                candidate.per_object_decode=best->per_object_decode;candidate.per_object_payload_crc=best->per_object_payload_crc;
                candidate.decode_us=best->decode_us;
                for(uint32_t k=0;k<candidate.wire.graphs.size();++k)known.emplace(chain_key(candidate.wire.graphs[k]),k);
            }
            auto graph_id=[&](const GraphChain& chain){
                auto key=chain_key(chain);auto it=known.find(key);if(it!=known.end())return it->second;
                auto id=oa::count(candidate.wire.graphs.size());candidate.wire.graphs.push_back(chain);known.emplace(std::move(key),id);return id;
            };
            // Index the immutable verified physical objects of the current complete plan.
            // This is disk-backed: the incumbent does not need to fit in the cache.
            std::unordered_multimap<uint64_t,size_t> staged_index;
            if(best&&best_layout_idx)for(size_t k=0;k<plans.layouts[*best_layout_idx].objects.size();++k)
                staged_index.emplace(object_token(plans.layouts[*best_layout_idx].objects[k]),k);
            uint64_t processed=0,processed_objects=0,changed_objects=0,failed_objects=0;
            std::vector<size_t> order(layout.objects.size());std::iota(order.begin(),order.end(),0u);
            if(incremental){
                // Generic optimistic marginal value / predicted work. Each object has
                // a nonzero uncertainty allowance; no format, name or extent cutoff.
                auto merit=[&](size_t k){const auto& o=best->wire.objects[k];
                    const auto previous_gain=o.raw_size>o.payload_size?o.raw_size-o.payload_size:0;
                    const long double gain=std::min<long double>(o.payload_size,previous_gain+std::sqrt((long double)o.raw_size+1));
                    const long double cost=1+floor_work_us/(long double)std::max<uint64_t>(1,floor_objects)+o.raw_size*io_per_byte;
                    return gain/cost;};
                std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){return merit(a)>merit(b);});
            }
            struct Pending{size_t id;std::future<Encoded> result;};
            std::deque<Pending> pending;
            size_t next=0;
            auto enqueue=[&](size_t j){
                const uint64_t size=layout.objects[j].raw_size;
                const uint64_t available=remaining_us(incremental?search_limit:trial_limit);
                const uint64_t work_left=std::max<uint64_t>(1,layout.raw_read_bytes-std::min(processed,layout.raw_read_bytes));
                const double share=0.55*double(size)/double(work_left)+0.45/double(std::max<size_t>(1,layout.objects.size()-processed_objects));
                const auto object_left=std::max<size_t>(1,layout.objects.size()-processed_objects);
                // Reserve measured mandatory work before buying exploration. Both byte and
                // object counts matter (many small objects have fixed per-call costs).
                const long double floor_rate=floor_bytes?
                    0.5L*floor_work_us*work_left/floor_bytes+0.5L*floor_work_us*object_left/std::max<uint64_t>(1,floor_objects):
                    work_left*io_per_byte*3;
                const auto mandatory_io=static_cast<uint64_t>(std::min<long double>(available,std::max(work_left*io_per_byte,floor_rate*1.35L)));
                const auto slack=available==UINT64_MAX?UINT64_MAX:available-mandatory_io;
                const double mode_scale=options_.mode==CompressionMode::Fast?0.12:options_.mode==CompressionMode::Extreme?4.0:1.0;
                const uint64_t work_envelope=static_cast<uint64_t>((3000000.0+double(size)*0.025)*mode_scale);
                uint64_t local_us=slack==UINT64_MAX?work_envelope:std::max<uint64_t>(1,std::min(work_envelope,
                    static_cast<uint64_t>(slack*share*exploration*workers)));
                if(mandatory) local_us=available==UINT64_MAX?1000000:std::max<uint64_t>(1,std::min<uint64_t>(1000000,static_cast<uint64_t>(available*share*workers)));
                if(incremental)local_us=available==UINT64_MAX?work_envelope:std::max<uint64_t>(1,std::min<uint64_t>(work_envelope,
                    static_cast<uint64_t>(available*workers*exploration/std::sqrt(double(std::max<size_t>(1,layout.objects.size()-processed_objects))))));
                const auto allocated_search_limit=incremental?search_limit:trial_limit;
                const uint64_t block_id=sequence_id++;
                const auto budget_decode=decode_budget?std::max<uint64_t>(1,static_cast<uint64_t>((long double)decode_budget*size/std::max<uint64_t>(1,layout.raw_read_bytes))):0;
                std::set<std::string> registered;
                for(const auto& [key,v]:known){(void)v;registered.insert(key);}
                pending.push_back(Pending{j,std::async(std::launch::async,[&,j,block_id,local_us,budget_decode,allocated_search_limit,registered=std::move(registered)]{
                    const auto started=Clock::now();
                    check_deadline(trial_limit);
                    Encoded e;e.raw=ul::materialize(layout,oa::count(j),sources,trial_limit);
                    e.token=object_token(layout.objects[j]);e.budget=local_us;
                    // The constraint signature contains the actual graph domain
                    // and machine budget; a SHA is never accepted as equality
                    // without comparing the current object's exact raw bytes.
                    std::string graph_context;
                    for(const auto& k:registered){graph_context+=std::to_string(k.size())+":"+k;}
                    e.context=std::move(graph_context);
                    if(appearances.at(e.token)>1&&e.raw.size()<=memory/8){
                        const auto digest=sha256_hex(sha256(e.raw));
                        e.cache_key=digest+"|"+options_.route_goal+"|"+std::to_string(options_.dynamic_graph)+"|"+
                            chain_key(options_.explicit_graph)+"|"+std::to_string(lane_memory)+"|"+std::to_string(budget_decode);
                        e.cached=cache.find(e.cache_key,e.raw);
                        if(!mandatory&&e.cached&&e.cached->explored&&e.cached->context==e.context&&e.cached->budget>=local_us){
                            e.choice=e.cached->result;e.reused=true;e.work_us=micros(started);return e;
                        }
                    }
                    // Reuse an exact whole object from the verified disk incumbent.
                    if(!mandatory&&!e.cached&&best&&best_layout_idx){
                        auto [a,b]=staged_index.equal_range(e.token);
                        for(;a!=b;++a){
                            const auto k=a->second;const auto& previous=plans.layouts[*best_layout_idx].objects[k];
                            const auto& current=layout.objects[j];
                            if(previous.raw_size!=current.raw_size||previous.ranges.size()!=current.ranges.size())continue;
                            bool equal=true;for(size_t ri=0;ri<previous.ranges.size();++ri){
                                const auto& x=previous.ranges[ri];const auto& y=current.ranges[ri];
                                if(x.file!=y.file||x.offset!=y.offset||x.length!=y.length){equal=false;break;}
                            }
                            if(!equal)continue;
                            const auto& old=best->wire.objects.at(k);auto c=std::make_shared<CachedObject>();
                            c->result.chain=best->wire.graphs.at(old.graph);c->result.metadata=old.metadata;
                            const auto& extent=best->extents.at(k);
                            std::ifstream in(extent.source,std::ios::binary);if(!in)fail("verified incumbent payload unavailable");
                            oa::seek(in,extent.offset);c->result.payload=oa::read_bytes(in,old.payload_size);
                            if(crc32c(c->result.payload)!=extent.crc)fail("verified incumbent payload checksum mismatch");
                            const auto d0=Clock::now();auto decoded=decode_chain(c->result.chain,c->result.payload,c->result.metadata);
                            c->decode_us=std::max<uint64_t>(1,micros(d0));
                            if(decoded!=e.raw)fail("verified incumbent source bytes changed");
                            e.cached=std::move(c);break;
                        }
                    }
                    PlannerConfig cfg;
                    cfg.mode=options_.mode;cfg.level=options_.level;cfg.deadline=trial_limit;
                    cfg.route_model="unified";cfg.route_goal=options_.route_goal;
                    cfg.mature_backend=true;cfg.dynamic_graph=options_.dynamic_graph;cfg.generic_search=true;
                    cfg.auto_archive_budget=true;cfg.free_search_audit=options_.free_search_audit;
                    // Whole-archive tolerance is applied exactly once, after actual plan measurement.
                    cfg.free_decode_tolerance_bp=0;
                    cfg.explicit_graph=options_.explicit_graph;cfg.stats=&stats;
                    cfg.adaptive_zstd=options_.adaptive_zstd;cfg.dynamic_model=rank_model_;
                    cfg.dynamic_grade_marginal=options_.dynamic_grade_marginal;
                    cfg.dynamic_factorized_full=options_.dynamic_factorized_full;
                    cfg.dynamic_quality_portfolio=options_.dynamic_quality_portfolio;
                    cfg.dynamic_quality=options_.dynamic_quality;
                    cfg.dynamic_beam=options_.dynamic_beam;cfg.dynamic_deflate=options_.dynamic_deflate;
                    cfg.beam_width=options_.beam_width;cfg.decode_slack=options_.decode_slack;
                    cfg.search_budget.encode_time_us=local_us;cfg.search_budget.decode_time_us=budget_decode;
                    cfg.search_budget.peak_memory_bytes=lane_memory;cfg.search_budget.max_read_amplification=lc.access_amplification;
                    cfg.resource_incumbent_only=mandatory;
                    cfg.search_soft_deadline=mandatory?trial_limit:std::min(allocated_search_limit,started+std::chrono::microseconds(local_us));
                    cfg.route_trace=tracer;
                    cfg.object_wire_cost=[&registered](const GraphChain& chain,size_t payload,const std::vector<Bytes>& metadata){
                        oa::Object o;o.payload_size=payload;o.metadata=metadata;
                        return oa::add(oa::add(payload,oa::object_record_bytes(o)),registered.count(chain_key(chain))?0:oa::graph_record_bytes(chain));
                    };
                    // Existing cache is an exact verified candidate, not a heuristic path.
                    if(e.cached){cfg.verified_incumbent=&e.cached->result;cfg.initial_verified_decode_ns=sat_mul(e.cached->decode_us,1000);}
                    BlockCompressor compressor(cfg);
                    std::vector<std::pair<size_t,uint64_t>> members;
                    uint64_t offset=0;
                    for(auto r:layout.objects[j].ranges){members.emplace_back(r.file,offset);offset+=r.length;}
                    e.choice=members.size()>1?compressor.compress_solid(e.raw,block_id,members):compressor.compress(e.raw,block_id);
                    e.work_us=micros(started);return e;
                })});
            };
            while(next<layout.objects.size()||!pending.empty()){
                check_cancel();
                while(next<order.size()&&pending.size()<workers&&(!incremental||Clock::now()<search_limit))enqueue(order[next++]);
                if(pending.empty())break;
                auto id=pending.front().id;
                Encoded e;
                try {e=pending.front().result.get();}catch(const Error&){pending.pop_front();if(!incremental)throw;
                    ++failed_objects;search_limit=Clock::now();continue;}
                pending.pop_front();
                if(!incremental){check_deadline(trial_limit);if(id!=candidate.wire.objects.size())fail("unified object scheduling order mismatch");}
                else check_deadline(limit);
                // Recheck exact decoded bytes and compare complete marginal
                // record cost to Store. This also accounts for graph reuse.
                oa::Object o;o.raw_size=e.raw.size();o.crc=crc32c(e.raw);o.payload_offset=candidate.payload;
                o.metadata=e.choice.metadata;o.payload_size=e.choice.payload.size();
                const auto store=parse_chain("store.v1");
                oa::Object raw_o=o;raw_o.metadata={Bytes{}};raw_o.payload_size=e.raw.size();
                const bool manual=!options_.explicit_graph.empty()||options_.mode==CompressionMode::Store;
                if(!options_.explicit_graph.empty()&&chain_key(e.choice.chain)!=chain_key(options_.explicit_graph))
                    fail("explicit graph contract violated by encoder");
                if(options_.mode==CompressionMode::Store&&options_.explicit_graph.empty()&&chain_key(e.choice.chain)!=chain_key(store))
                    fail("Store mode contract violated by encoder");
                uint64_t dt=0;
                if(e.reused){
                    // Cache lookup compared every input byte and retained the
                    // inverse-verified exact graph/metadata/payload tuple.
                    dt=e.cached->decode_us;++report.unified_cache_hits;report.unified_cache_reused_raw+=e.raw.size();
                    ++row.cache_hits;
                }else{
                    auto d0=Clock::now();
                    auto decoded=decode_chain(e.choice.chain,e.choice.payload,e.choice.metadata);
                    dt=std::max<uint64_t>(1,micros(d0));
                    if(decoded!=e.raw)fail("unified selected graph inverse verification failed");
                    if(e.cached){
                        oa::Object cached_o=o;cached_o.payload_size=e.cached->result.payload.size();cached_o.metadata=e.cached->result.metadata;
                        // A cached result remains an ordinary verified
                        // candidate when the graph table context changed.
                        if((!decode_budget||e.cached->decode_us<=dt)&&
                           object_cost(cached_o,e.cached->result.chain,known)<object_cost(o,e.choice.chain,known)){
                            o=std::move(cached_o);e.choice=e.cached->result;dt=e.cached->decode_us;e.reused=true;
                            ++report.unified_cache_hits;report.unified_cache_reused_raw+=e.raw.size();++row.cache_hits;
                        }
                    }
                }
                bool use_store=!manual&&object_cost(raw_o,store,known)<object_cost(o,e.choice.chain,known);
                if(decode_budget&&!manual){
                    const uint64_t share=static_cast<uint64_t>((long double)decode_budget*e.raw.size()/std::max<uint64_t>(1,layout.raw_read_bytes));
                    if(dt>share)use_store=true;
                }
                if(use_store){
                    o=std::move(raw_o);
                    // Store still has its ordinary one-node metadata contract.
                    auto enc=encode_chain(store,e.raw);o.metadata=std::move(enc.node_metadata);
                    o.payload_size=enc.data.size();e.choice.chain=store;e.choice.payload=std::move(enc.data);
                    const auto start=Clock::now();auto x=decode_chain(store,e.choice.payload,o.metadata);dt=std::max<uint64_t>(1,micros(start));
                    if(x!=e.raw)fail("unified store inverse verification failed");
                }
                e.choice.metadata=o.metadata;
                if(!options_.explicit_graph.empty()&&chain_key(e.choice.chain)!=chain_key(options_.explicit_graph))
                    fail("explicit graph contract violated by incumbent substitution");
                if(!e.cache_key.empty()&&!e.reused)
                    cache.keep(e.cache_key,e.context,e.token,e.budget,e.raw,e.choice,dt,e.work_us,!mandatory);
                if(incremental){
                    const auto& old=best->wire.objects[id];const auto& previous_graph=best->wire.graphs[old.graph];
                    const auto cost=object_cost(o,e.choice.chain,known),old_cost=object_cost(old,previous_graph,known);
                    ++processed_objects;processed=oa::add(processed,e.raw.size());
                    ArchiveProgress pg;pg.stage="optimize";pg.total_bytes=layout.raw_read_bytes;pg.processed_bytes=processed;
                    pg.files_total=regular_count;pg.chunks=processed_objects;pg.compressed_bytes=best->bytes;emit_progress(pg);
                    const auto packed_crc=crc32c(e.choice.payload);
                    // An identical representation is not an improvement due to timer jitter.
                    if((o.payload_size==old.payload_size&&packed_crc==best->per_object_payload_crc[id]&&
                        chain_key(e.choice.chain)==chain_key(previous_graph)&&o.metadata==old.metadata)||
                       cost>old_cost||(cost==old_cost&&dt>=best->per_object_decode[id]))continue;
                    o.graph=graph_id(e.choice.chain);
                    oa::write_bytes(out,e.choice.payload);
                    candidate.extents[id]={stage->path,candidate.payload,o.payload_size,packed_crc};
                    candidate.payload=oa::add(candidate.payload,o.payload_size);
                    candidate.decode_us=sat_add(candidate.decode_us-candidate.per_object_decode[id],dt);
                    candidate.per_object_decode[id]=dt;candidate.per_object_payload_crc[id]=packed_crc;
                    candidate.wire.objects[id]=std::move(o);++changed_objects;
                    continue;
                }
                o.graph=graph_id(e.choice.chain);
                const auto write_start=Clock::now();
                oa::write_bytes(out,e.choice.payload);
                if(mandatory){stage_write_us=sat_add(stage_write_us,micros(write_start));floor_payload=sat_add(floor_payload,o.payload_size);}
                candidate.payload=oa::add(candidate.payload,o.payload_size);
                // Full extraction dispatches each physical Literal once; random access amplification is independent.
                candidate.decode_us=sat_add(candidate.decode_us,dt);
                const auto packed_crc=crc32c(e.choice.payload);
                candidate.per_object_decode.push_back(dt);candidate.per_object_payload_crc.push_back(packed_crc);
                candidate.extents.push_back({stage->path,o.payload_offset,o.payload_size,packed_crc});
                candidate.wire.objects.push_back(std::move(o));
                processed=oa::add(processed,e.raw.size());++processed_objects;
                ArchiveProgress pg;pg.stage="compress";pg.total_bytes=raw;pg.processed_bytes=std::min(raw,processed);
                pg.files_total=regular_count;pg.chunks=candidate.wire.objects.size();pg.compressed_bytes=candidate.payload;emit_progress(pg);
            }
            out.flush();if(!out)fail("unified staged payload write failed");out.close();
            if(!out||fs::file_size(stage->path)!=candidate.payload)
                fail("unified staged payload physical size mismatch");
            if(incremental){
                report.unified_incremental_explored=sat_add(report.unified_incremental_explored,processed_objects);
                report.unified_incremental_improved=sat_add(report.unified_incremental_improved,changed_objects);
                report.unified_incremental_inherited=sat_add(report.unified_incremental_inherited,layout.objects.size()-changed_objects);
                // Unexplored/failed objects retain the already inverse-verified encoding.
                // Rebuild compact graph IDs and contiguous logical payload offsets.
                uint64_t bytes=0;std::map<uint32_t,uint32_t> remap;std::vector<GraphChain> compact;
                for(auto& o:candidate.wire.objects){o.payload_offset=bytes;bytes=oa::add(bytes,o.payload_size);
                    auto [it,new_id]=remap.emplace(o.graph,oa::count(compact.size()));
                    if(new_id)compact.push_back(candidate.wire.graphs.at(o.graph));o.graph=it->second;}
                candidate.wire.graphs=std::move(compact);candidate.payload=bytes;
                row.reason="incremental verified objects="+std::to_string(processed_objects)+";improved="+std::to_string(changed_objects)+
                    ";inherited="+std::to_string(layout.objects.size()-changed_objects)+";failed_optional="+std::to_string(failed_objects);
            }else if(processed!=layout.raw_read_bytes)fail("unified candidate input coverage mismatch");
            if(candidate.extents.size()!=candidate.wire.objects.size())fail("verified plan lacks payload extents");
            uint64_t extent_bytes=0;
            for(size_t k=0;k<candidate.extents.size();++k){
                const auto& e=candidate.extents[k];const auto& o=candidate.wire.objects[k];
                if(e.length!=o.payload_size||o.payload_offset!=extent_bytes)fail("verified plan payload extent mismatch");
                extent_bytes=oa::add(extent_bytes,e.length);
            }
            if(extent_bytes!=candidate.payload)fail("verified plan payload coverage mismatch");
            // Release stage files no longer referenced by this plan. Other
            // frontier plans retain their own shared ownership.
            std::set<fs::path> referenced;
            for(const auto& e:candidate.extents)referenced.insert(e.source);
            candidate.stages.erase(std::remove_if(candidate.stages.begin(),candidate.stages.end(),
                [&](const auto& p){return !referenced.count(p->path);}),candidate.stages.end());
            // Only header/metadata serialize here; no candidate archive writes.
            candidate.bytes=oa::prepare_wire(candidate.wire,candidate.payload,std::min(memory,oa::kDefaultMemory)).size;
            {
                std::error_code ec;auto space=fs::space(output_dir,ec);
                if(!ec&&space.available<candidate.bytes)fail("staging disk budget cannot admit final complete archive");
            }
            candidate.elapsed_us=micros(plan_start);
            row.actual_bytes=candidate.bytes;row.encode_us=candidate.elapsed_us;row.decode_us=candidate.decode_us;
            rate_work=sat_add(rate_work,std::max<uint64_t>(1,incremental?processed:layout.raw_read_bytes));
            rate_us=sat_add(rate_us,candidate.elapsed_us);
            if(!mandatory)encoded_layouts.push_back(idx);
            if(mandatory){floor_bytes=layout.raw_read_bytes;floor_objects=layout.objects.size();floor_work_us=candidate.elapsed_us;}
            if(decode_budget&&candidate.decode_us>decode_budget){
                row.disposition="resource-refused";row.reason="measured physical-object inverse work above complete archive decode constraint";report.unified_layout_candidates.push_back(row);continue;
            }
            // Strict mode keeps the smallest verified plan, while an
            // explicit decode tolerance retains the size/decode frontier.
            const auto dominates=[&](const auto& a,const auto& b){
                if(!options_.free_decode_tolerance_bp)
                    return std::tie(a.bytes,a.decode_us)<=std::tie(b.bytes,b.decode_us);
                return a.bytes<=b.bytes&&a.decode_us<=b.decode_us;
            };
            const bool nondominated=std::none_of(frontier.begin(),frontier.end(),[&](const auto& f){
                return dominates(*f,candidate);
            });
            row.disposition="measured";
            ++report.free_measured_archive_plans;
            if(!best){
                // Budget only the optional work after a complete feasible
                // fallback. The same candidate sequence is retained if there
                // is no time left; additional budgets can improve it.
                const auto available=remaining_us(limit);
                const auto final_cost=final_reserve(candidate.bytes);
                const auto remain=available==UINT64_MAX?UINT64_MAX:available-std::min(available,final_cost);
                optional_end=remain==UINT64_MAX?Deadline::max():Clock::now()+
                    std::chrono::microseconds(static_cast<uint64_t>(remain*exploration));
            }
            if(mandatory){
                report.unified_incumbent_decode_us=candidate.decode_us;
                if(!options_.max_decode_us&&options_.auto_decode_multiplier>0){
                    const long double estimate=options_.auto_decode_multiplier*static_cast<long double>(std::max({candidate.decode_us,io_us,candidate.elapsed_us}));
                    decode_budget=std::max<uint64_t>(1,static_cast<uint64_t>(std::min<long double>(UINT64_MAX,estimate)));
                    report.unified_decode_budget_us=decode_budget;
                }
            }
            if(nondominated){
                frontier.erase(std::remove_if(frontier.begin(),frontier.end(),[&](const auto& f){
                    return dominates(candidate,*f);
                }),frontier.end());
                frontier.push_back(std::make_unique<MeasuredPlan>(std::move(candidate)));
                best=std::min_element(frontier.begin(),frontier.end(),[](const auto& a,const auto& b){
                    return std::tie(a->bytes,a->decode_us)<std::tie(b->bytes,b->decode_us);
                })->get();
                best_layout_idx=best->layout_idx;
            }
            if(mandatory){incumbent_pass=false;
                if(options_.explicit_graph.empty()&&options_.mode!=CompressionMode::Store)queue.push_back(idx);
                report.unified_layout_diagnostics.push_back(layout.name+": inverse-verified complete logical incumbent before optional graph/layout exploration");}
            report.unified_layout_candidates.push_back(row);
        } catch(const Error& ex){
            row.disposition="resource-or-validation-refused";row.reason=ex.what();row.encode_us=micros(plan_start);
            report.unified_layout_candidates.push_back(row);
            // A failed optional trial cannot replace an already verified
            // candidate. A cancellation or hard deadline is not swallowed.
            check_cancel();check_deadline(limit);
            if(!best&&(!options_.explicit_graph.empty()||options_.mode==CompressionMode::Store||remaining_us(trial_limit)<1000))throw;
        }
    }
    if(!best)fail("no verified complete archive plan satisfies resource constraints");
    const uint64_t strict_bytes=best->bytes;
    const auto bp=std::min(100u,options_.free_decode_tolerance_bp);
    uint64_t ceiling=sat_add(strict_bytes,sat_add((strict_bytes/10000)*bp,((strict_bytes%10000)*bp)/10000));
    if(options_.max_archive_bytes)ceiling=std::min(ceiling,options_.max_archive_bytes);
    if(options_.max_ratio_percent>0&&raw)ceiling=std::min<uint64_t>(ceiling,static_cast<uint64_t>(std::min<long double>(UINT64_MAX,(long double)raw*options_.max_ratio_percent/100)));
    if(ceiling<strict_bytes)fail("no verified archive meets full size/ratio constraint");
    for(const auto& plan:frontier)if(plan->bytes<=ceiling&&std::tie(plan->decode_us,plan->bytes)<std::tie(best->decode_us,best->bytes))best=plan.get();
    report.unified_pareto_candidates=frontier.size();
    for(auto& row:report.unified_layout_candidates)
        if(row.name==best->name&&row.actual_bytes==best->bytes&&row.disposition=="measured")row.disposition="selected";
    for(size_t i=0;i<sources.size();++i)if(!sources[i].directory){
        std::error_code ec;
        if(fs::file_size(sources[i].path,ec)!=sources[i].size||ec||fs::last_write_time(sources[i].path,ec)!=initial_times[i]||ec)fail("source changed during unified compression");
    }
    if(options_.max_archive_bytes&&best->bytes>options_.max_archive_bytes)fail("unified archive size constraint unsatisfied");
    if(options_.max_ratio_percent>0&&raw&&100.0*double(best->bytes)/double(raw)>options_.max_ratio_percent)fail("unified archive ratio constraint unsatisfied");
    ArchiveProgress final;final.stage="finalize";final.total_bytes=final.processed_bytes=raw;final.files_total=final.files_done=regular_count;
    final.chunks=best->wire.objects.size();final.compressed_bytes=best->bytes;emit_progress(final);
    check_deadline(limit);
    // Sole physical archive write, including extent CRC, final readback
    // checksum and atomic publication.
    const auto final_started=Clock::now();
    oa::write_extents(output,best->extents,best->wire,overwrite_,limit,std::min(memory,oa::kDefaultMemory));
    report.unified_finalize_us=std::max<uint64_t>(1,micros(final_started));
    report.unified_full_writes=1;
    if(fs::file_size(output)!=best->bytes)fail("unified exact archive charge mismatch");
    report.unified_layout_winner=best->name;report.unified_selected_wire_bytes=best->bytes;report.unified_selected_decode_us=best->decode_us;
    report.unified_selected_access=best->access;report.unified_selected_access_amplification=best->amp;
    report.chunks=report.unique_chunks=best->wire.objects.size();report.compressed_bytes=best->bytes;report.data_bytes=best->payload;
    report.free_strict_archive_bytes=strict_bytes;report.free_fast_archive_bytes=best->bytes;
    report.container_pool_reason=best->shared?"unified-measured-shared":"unified-layout-other";
    report.container_pool_duplicates=best->shared;report.dedup_saved_bytes=best->shared;
    report.dedup_chunks=plans.layouts.at(best->layout_idx).verified_matches;
    report.container_pool_duplicate_count=report.dedup_chunks;
    if(best->shared){
        report.container_pool_frames=best->wire.objects.size();
        for(const auto& f:best->wire.files)if(!f.directory&&!f.slices.empty())++report.container_pool_files;
    }
    for(const auto& f:best->wire.files)report.manifest_bytes+=oa::file_record_bytes(f);
    for(const auto& g:best->wire.graphs)report.graph_bytes+=oa::graph_record_bytes(g);
    for(const auto& o:best->wire.objects){
        report.chunk_table_bytes+=oa::object_record_bytes(o);
        ++report.chunks_per_graph[o.graph];report.bytes_per_graph[o.graph]+=o.payload_size;
        // Physical graph costs are recorded above; logical coverage is charged by file slices below.
    }
    for(const auto& f:best->wire.files)for(auto s:f.slices){
        const auto& o=best->wire.objects.at(s.object);
        report.final_path_bytes[chain_description(best->wire.graphs[o.graph])]+=s.length;
    }
    for(uint32_t i=0;i<best->wire.graphs.size();++i)report.graph_names[i]=chain_description(best->wire.graphs[i]);
    report.index_bytes=4+4*best->wire.files.size();
    report.model_blocks=stats.model_blocks.load();report.model_fallbacks=stats.model_fallbacks.load();
    report.search_calls=stats.calls.load();report.search_layers=stats.layers.load();report.generated=stats.generated.load();
    report.accepted=stats.accepted.load();report.pruned=stats.pruned.load();report.mature_trials=stats.mature_trials.load();
    report.mature_wins=stats.mature_wins.load();report.search_full_trials=stats.search_full_trials.load();
    report.floor_encode_attempts=stats.floor_encode_attempts.load();report.floor_encode_success=stats.floor_encode_success.load();
    report.floor_reused_store=stats.floor_reused_store.load();report.floor_policy_skips=stats.floor_policy_skips.load();
    report.floor_encode_failed=stats.floor_encode_failed.load();report.special_full_completed=stats.special_full_completed.load();
    report.other_full_trials=stats.other_full_trials.load();report.search_probe_calls=stats.search_probe_calls.load();
    report.search_probe_input_bytes=stats.search_probe_input_bytes.load();report.floor_encode_us=stats.floor_encode_us.load();
    report.generic_full_us=stats.generic_full_us.load();
    report.component_costs=std::move(stats.component_costs);
    report.unified_cache_peak_bytes=cache.peak();
    report.elapsed_ms=micros(began)/1000.0;
    finished_=true;
    final.stage="done";emit_progress(final);
    return report;
}

bool ArchiveReader::load_unified_objects() {
    const auto p=path_from_utf8(archive_path_);
    std::ifstream in(p,std::ios::binary);
    if(!in)return false;
    std::array<char,8> magic{};in.read(magic.data(),magic.size());
    if(in.gcount()!=8||std::memcmp(magic.data(),"ACP9OBJ!",8)!=0)return false;
    object_reader_=std::make_shared<oa::Archive>(p);
    const auto& wire=object_reader_->plan();
    summary_.version=oa::kVersion;summary_.entry_count=oa::count(wire.files.size());summary_.chunk_count=oa::count(wire.objects.size());
    summary_.graph_count=oa::count(wire.graphs.size());summary_.archive_size=object_reader_->archive_size();summary_.data_size=object_reader_->payload_size();
    for(uint32_t i=0;i<wire.graphs.size();++i)summary_.graphs.push_back({i,wire.graphs[i]});
    for(const auto& o:wire.objects){
        ChunkInfo c;c.raw_size=oa::count(o.raw_size);c.compressed_size=oa::count(o.payload_size);c.data_offset=o.payload_offset;c.crc32c=o.crc;c.graph_id=o.graph;
        if(o.kind==oa::ObjectKind::Concat)c.flags=kChunkFlagContainerRecipe;
        else if(o.kind==oa::ObjectKind::Patch)c.flags=kChunkFlagPatch;
        for(auto d:o.dependencies)c.object_dependencies.push_back({d.object,d.offset,d.length});
        summary_.chunks.push_back(std::move(c));
    }
    for(const auto& f:wire.files){
        ArchiveEntry e;e.path=f.path;e.type=f.directory?EntryType::Directory:EntryType::File;e.size=f.size;e.mtime_ms=f.mtime_ms;
        if(!f.directory){++summary_.file_count;summary_.raw_bytes=oa::add(summary_.raw_bytes,f.size);}
        e.chunk_count=oa::count(f.slices.size());if(!f.slices.empty())e.first_chunk=f.slices.front().object;
        for(auto d:f.slices)e.object_slices.push_back({d.object,d.offset,d.length});
        if(f.slices.size()==1)e.solid_offset=f.slices.front().offset;
        summary_.entries.push_back(std::move(e));
    }
    return true;
}
void ArchiveReader::stream_entry(size_t index,const std::function<void(ByteView)>& sink){
    if(object_reader_)object_reader_->stream_entry(index,sink);
    else {auto data=read_entry(index);sink(data);}
}
} // namespace ac
