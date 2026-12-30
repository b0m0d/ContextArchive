#pragma once
// Shared archive layout candidate space, independent of filename, total size,
// number of input files or compression profile. A layout maps every source
// byte to an ordered, exact slice of a bounded materializable physical object.
// Optional discovery is budgeted; partial discovery remains a complete plan.
#include "ac/common.hpp"
#include "ac/platform.hpp"
#include "ac/compressor.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace ac::unified_layout {

struct Input {
    fs::path path;
    uint64_t size=0;
    bool directory=false;
};
struct SourceRange {
    uint32_t file=0;
    uint64_t offset=0;
    uint32_t length=0;
};
struct Slice {
    uint32_t object=0;
    uint64_t offset=0,length=0;
};
struct Object {
    std::vector<SourceRange> ranges;
    uint32_t raw_size=0;
};
struct Config {
    uint32_t object_bytes=32u<<20;
    uint32_t group_bytes=0; // optional caller-defined packing capacity
    uint64_t group_member_max=0; // optional explicit maximum packed member size
    uint64_t memory_bytes=0; // optional discovery metadata budget, 0 = default
    uint64_t access_bytes=512ull<<20; // maximum access allowance, never below the file's own length
    uint64_t access_floor_bytes=64ull<<20;
    double access_amplification=8.0;
    Deadline deadline=Deadline::max();
    Deadline discovery_deadline=Deadline::max();
    bool enable_sharing=true;
    bool enable_grouping=true;
    bool enable_container_boundaries=true;
};
struct Layout {
    std::string name;
    std::vector<Object> objects;
    std::vector<std::vector<Slice>> recipes;
    uint64_t raw_read_bytes=0;
    uint64_t shared_bytes=0;
    uint64_t worst_access_raw_bytes=0;
    double worst_read_amplification=0;
    uint64_t structural_overhead=0; // object and file-slice record contribution, not codec/graph/physical payload
    uint64_t source_ranges=0;
    uint64_t slice_count=0;
    uint64_t verified_matches=0;
    uint64_t recognized_containers=0;
    uint64_t sampled_ranges=0;
    uint64_t unexamined_ranges=0;
    bool feasible=true;
    std::string reason;
};
struct ResourceRefused {};
struct PlanSet {
    std::vector<Layout> layouts;
    std::vector<std::string> diagnostics;
};
inline bool expired(Deadline d) {
    return d!=Deadline::max()&&std::chrono::steady_clock::now()>=d;
}
inline uint64_t add(uint64_t a,uint64_t b) {
    if (a>UINT64_MAX-b) fail("unified layout size overflow");
    return a+b;
}
inline uint64_t mul(uint64_t a,uint64_t b) {
    if (b&&a>UINT64_MAX/b)return UINT64_MAX;
    return a*b;
}
inline uint32_t capacity(Config c) {
    if (!c.object_bytes)fail("unified layout object capacity is zero");
    return c.object_bytes;
}
inline uint64_t metadata_limit(const Config& c) {
    // Bound optional planning allocations as a share of total user memory.
    // The independent plan must fit or fail explicitly, never lose a file.
    return c.memory_bytes?std::max<uint64_t>(4096,c.memory_bytes/4):256ull<<20;
}
inline uint64_t meta_charge(const Layout& l) {
    uint64_t out=mul(l.recipes.size(),sizeof(std::vector<Slice>));
    out=add(out,mul(l.objects.size(),sizeof(Object)*2ull));
    out=add(out,mul(l.source_ranges,sizeof(SourceRange)*2ull));
    return add(out,mul(l.slice_count,sizeof(Slice)*2ull));
}
inline bool read_at(std::istream& in,uint64_t pos,MutByteView b) {
    if(pos>uint64_t(std::numeric_limits<std::streamoff>::max())||
       b.size()>size_t(std::numeric_limits<std::streamsize>::max()))return false;
    in.clear();
    in.seekg(std::streamoff(pos));
    if(!in)return false;
    if(b.empty())return true;
    return bool(in.read(reinterpret_cast<char*>(b.data()),std::streamsize(b.size())));
}
inline void read_exact(std::istream& in,uint64_t pos,MutByteView b){
    if(!read_at(in,pos,b))fail("unified layout source read failed");
}
inline void check_range(const SourceRange& r,const std::vector<Input>& files) {
    if(r.file>=files.size()||files[r.file].directory||r.offset>files[r.file].size||
       r.length>files[r.file].size-r.offset||!r.length)
        fail("unified layout source range out of bounds");
}
inline Bytes materialize(const Layout& plan,uint32_t object,const std::vector<Input>& files,
                         Deadline deadline=Deadline::max()) {
    if(object>=plan.objects.size())fail("unified layout object index");
    const auto& src=plan.objects[object];
    Bytes out(src.raw_size);
    uint32_t last=UINT32_MAX;
    std::ifstream in;
    size_t off=0;
    for(const auto& r:src.ranges){
        if(expired(deadline))fail("unified archive deadline exceeded during object read");
        check_range(r,files);
        if(r.length>out.size()-off)fail("unified layout object source lengths");
        if(last!=r.file){in.close();in.clear();in.open(files[r.file].path,std::ios::binary);last=r.file;}
        read_exact(in,r.offset,MutByteView(out).subspan(off,r.length));
        off+=r.length;
    }
    if(off!=out.size())fail("unified layout object size mismatch");
    return out;
}
inline uint32_t file_crc(const Input& file,Deadline deadline=Deadline::max()){
    if(file.directory||!file.size)return 0;
    std::ifstream in(file.path,std::ios::binary);
    Bytes b(size_t(std::min<uint64_t>(file.size,1u<<20)));
    uint64_t off=0;uint32_t crc=0;
    while(off<file.size){
        if(expired(deadline))fail("unified archive deadline exceeded during checksum");
        size_t n=size_t(std::min<uint64_t>(b.size(),file.size-off));
        if(!in.read(reinterpret_cast<char*>(b.data()),std::streamsize(n)))
            fail("unified layout source checksum read failed");
        crc=crc32c_update(crc,ByteView(b).first(n));off+=n;
    }
    char extra;
    if(in.get(extra))fail("unified layout source grew during checksum");
    return crc;
}

inline uint64_t access_limit(uint64_t raw,const Config& c) {
    // The absolute cap governs additional read work, not a refusal to restore
    // a valid large file whose own byte count exceeds that cap.
    const long double scaled=static_cast<long double>(raw)*std::max(1.0,c.access_amplification);
    uint64_t proportional=scaled>=UINT64_MAX?UINT64_MAX:uint64_t(scaled);
    uint64_t wanted=std::max(c.access_floor_bytes,proportional);
    if(c.access_bytes)wanted=std::min(wanted,c.access_bytes);
    return std::max(raw,wanted);
}
inline void finalize(Layout& l,const std::vector<Input>& files,const Config& c){
    if(l.recipes.size()!=files.size())fail("unified layout recipe count");
    l.raw_read_bytes=l.worst_access_raw_bytes=l.structural_overhead=0;
    l.worst_read_amplification=0;
    uint64_t source_total=0;
    for(const auto& obj:l.objects){
        if(!obj.raw_size||obj.raw_size>capacity(c))fail("unified layout object size");
        uint64_t n=0;
        for(const auto& r:obj.ranges){check_range(r,files);n=add(n,r.length);}
        if(n!=obj.raw_size)fail("unified layout object range total mismatch");
        l.raw_read_bytes=add(l.raw_read_bytes,n);
        // Literal object record, excluding variable graph metadata.
        l.structural_overhead=add(l.structural_overhead,41);
    }
    for(size_t i=0;i<files.size();++i){
        uint64_t file_total=0,physical=0;
        source_total=add(source_total,files[i].size);
        std::set<uint32_t> visited;
        for(const auto& r:l.recipes[i]){
            if(r.object>=l.objects.size()||!r.length||r.offset>l.objects[r.object].raw_size||
               r.length>l.objects[r.object].raw_size-r.offset)
                fail("unified layout invalid object slice");
            file_total=add(file_total,r.length);
            if(visited.insert(r.object).second)physical=add(physical,l.objects[r.object].raw_size);
            l.structural_overhead=add(l.structural_overhead,20);
        }
        if(file_total!=(files[i].directory?0:files[i].size))fail("unified layout missing bytes");
        l.worst_access_raw_bytes=std::max(l.worst_access_raw_bytes,physical);
        if(file_total)l.worst_read_amplification=std::max(l.worst_read_amplification,
            double(physical)/double(file_total));
        if(physical>access_limit(file_total,c)){l.feasible=false;l.reason="read amplification constraint";}
    }
    if(l.raw_read_bytes>source_total)fail("unified layout physical source overcount");
    l.shared_bytes=source_total-l.raw_read_bytes;
    if(meta_charge(l)>metadata_limit(c)){l.feasible=false;l.reason="layout metadata memory budget";}
}
class Builder {
public:
    Layout layout;
    const std::vector<Input>& inputs;
    const Config& cfg;
    std::optional<uint32_t> active;
    explicit Builder(std::string name,const std::vector<Input>& in,const Config& c)
        : inputs(in),cfg(c){layout.name=std::move(name);
        if(mul(in.size(),sizeof(std::vector<Slice>))>metadata_limit(c))throw ResourceRefused{};
        layout.recipes.resize(in.size());}
    uint32_t fresh() {
        if(layout.objects.size()>=UINT32_MAX)fail("unified layout too many physical objects");
        active=uint32_t(layout.objects.size());
        layout.objects.emplace_back();
        guard_memory();return *active;
    }
    void guard_memory() const {
        if(meta_charge(layout)>metadata_limit(cfg))throw ResourceRefused{};
    }
    Slice add_range(SourceRange r,bool pack) {
        check_range(r,inputs);
        if(r.length>capacity(cfg))fail("unified layout source span exceeds physical budget");
        if(!pack||!active||r.length>capacity(cfg)-layout.objects[*active].raw_size)fresh();
        const uint32_t id=*active;
        auto& o=layout.objects[id];
        Slice s{id,o.raw_size,r.length};
        if(!o.ranges.empty()&&o.ranges.back().file==r.file&&
           o.ranges.back().offset+o.ranges.back().length==r.offset){
            o.ranges.back().length+=r.length;
        }else{o.ranges.push_back(r);++layout.source_ranges;}
        o.raw_size+=r.length;
        if(!pack||o.raw_size==capacity(cfg))active.reset();
        guard_memory();
        return s;
    }
    void recipe(uint32_t file,Slice s){
        auto& seq=layout.recipes[file];
        if(!seq.empty()&&seq.back().object==s.object&&seq.back().offset+seq.back().length==s.offset)
            seq.back().length+=s.length;
        else{seq.push_back(s);++layout.slice_count;}
        guard_memory();
    }
    void append(uint32_t file,uint64_t begin,uint64_t length,bool pack) {
        while(length){
            uint32_t room=capacity(cfg);
            if(pack&&active)room-=layout.objects[*active].raw_size;
            if(!room){active.reset();continue;}
            uint32_t n=uint32_t(std::min<uint64_t>(length,room));
            recipe(file,add_range({file,begin,n},pack));
            begin+=n;length-=n;
        }
    }
    Layout finish(){finalize(layout,inputs,cfg);return std::move(layout);}
};

inline Layout plain(const std::vector<Input>& files,const Config& c,
                    std::vector<uint32_t> order,bool pack,std::string name){
    Config grouped=c;
    if(pack&&c.group_bytes)grouped.object_bytes=std::min(grouped.object_bytes,c.group_bytes);
    Builder b(std::move(name),files,grouped);
    for(uint32_t i:order){
        if(expired(c.deadline))fail("unified archive deadline exceeded during layout planning");
        if(files[i].directory||!files[i].size)continue;
        const bool join=pack&&(!c.group_member_max||files[i].size<=c.group_member_max);
        if(!join)b.active.reset();
        b.append(i,0,files[i].size,join);
    }
    return b.finish();
}

// A content-only sketch. Independent windows produce a deterministic
// locality ordering, not a format or source-name rule.
struct Sketch {uint64_t key=0;uint32_t diversity=0;uint64_t size=0;};
inline Sketch sketch(const Input& f){
    std::ifstream in(f.path,std::ios::binary);
    Bytes b(size_t(std::min<uint64_t>(f.size,4096)));
    if(!b.empty())read_exact(in,0,b);
    std::array<unsigned,256> counts{};
    uint64_t minhash=UINT64_MAX;
    for(size_t i=0;i<b.size();++i)++counts[b[i]];
    for(size_t i=0;i+8<=b.size();i+=4){
        uint64_t h=1469598103934665603ull;
        for(size_t j=0;j<8;++j){h^=b[i+j];h*=1099511628211ull;}
        minhash=std::min(minhash,h);
    }
    uint32_t diversity=0;
    for(auto n:counts)diversity+=n!=0;
    return {minhash,diversity,f.size};
}

inline std::vector<uint32_t> similarity_order(const std::vector<Input>& files,
        const std::vector<uint32_t>& source,const Config& c,uint64_t& sampled){
    std::vector<std::pair<Sketch,uint32_t>> values;
    values.reserve(source.size());
    for(auto i:source){
        if(!files[i].directory&&files[i].size&&!expired(c.discovery_deadline)){
            values.push_back({sketch(files[i]),i});++sampled;
        }else values.push_back({{UINT64_MAX,0,files[i].size},i});
    }
    std::stable_sort(values.begin(),values.end(),[](const auto&a,const auto&b){
        return std::tie(a.first.key,a.first.diversity,a.first.size)<
               std::tie(b.first.key,b.first.diversity,b.first.size);
    });
    std::vector<uint32_t> result;
    result.reserve(source.size());for(const auto& x:values)result.push_back(x.second);
    return result;
}

struct Boundary {uint64_t offset=0,length=0;bool member=false;};
// Complete classic-ZIP central/local boundaries; no inflate, no change to any
// byte. Unsupported or invalid containers remain ordinary source ranges.
inline uint16_t le16(ByteView b,size_t p){return uint16_t(b[p])|(uint16_t(b[p+1])<<8);}
inline uint32_t le32(ByteView b,size_t p){return uint32_t(le16(b,p))|(uint32_t(le16(b,p+2))<<16);}
struct ZipMember {
    uint32_t local=0,packed=0,raw=0,crc=0;
    uint16_t flags=0,method=0;
    uint64_t name_pos=0;
    uint16_t name_size=0;
};
inline bool zip_boundaries(const Input& f,std::vector<Boundary>& spans,const Config& c){
    const auto deadline=c.discovery_deadline;
    if(f.size<22||expired(deadline))return false;
    std::ifstream in(f.path,std::ios::binary);
    std::array<uint8_t,4> sig{};
    if(!in||!read_at(in,0,sig)||le32(sig,0)!=0x04034b50)return false;
    Bytes tail(size_t(std::min<uint64_t>(f.size,65557)));
    if(!read_at(in,f.size-tail.size(),tail))return false;
    size_t eocd=SIZE_MAX;
    for(size_t i=tail.size()-22;;--i){
        if(le32(tail,i)==0x06054b50u&&le16(tail,i+20)==tail.size()-i-22){
            if(eocd!=SIZE_MAX)return false;
            eocd=i;
        }
        if(!i)break;
    }
    if(eocd==SIZE_MAX||le16(tail,eocd+4)||le16(tail,eocd+6)||
       le16(tail,eocd+8)!=le16(tail,eocd+10))return false;
    const uint16_t count=le16(tail,eocd+10);
    const uint64_t off=le32(tail,eocd+16),size=le32(tail,eocd+12);
    const uint64_t stop=f.size-tail.size()+eocd;
    if(!count||count==UINT16_MAX||off==UINT32_MAX||size==UINT32_MAX||
       off+size!=stop||size<46ull*count)return false;
    // Classic ZIP field limits are wire constraints, not archive-level gates.
    // Stream central records; memory is proportional to member descriptors
    // and two boundary records per entry, not compressed container size.
    if(mul(count,sizeof(ZipMember)*2ull+sizeof(Boundary)*4ull)>metadata_limit(c)/2)
        return false;
    std::vector<ZipMember> members;members.reserve(count);
    uint64_t p=off;
    for(uint32_t i=0;i<count;++i){
        if(expired(deadline)||p>stop||stop-p<46)return false;
        std::array<uint8_t,46> cd{};
        if(!read_at(in,p,cd)||le32(cd,0)!=0x02014b50u)return false;
        const uint16_t n=le16(cd,28),e=le16(cd,30),comment=le16(cd,32);
        const uint64_t next=p+46ull+n+e+comment;
        const uint16_t flags=le16(cd,8);
        if(!n||next>stop||le16(cd,34)!=0||(flags&0x2041u))return false;
        ZipMember m{le32(cd,42),le32(cd,20),le32(cd,24),le32(cd,16),
                    flags,le16(cd,10),p+46,n};
        if(m.local>=off||m.packed==UINT32_MAX||m.raw==UINT32_MAX||
           m.packed>off-m.local)return false;
        members.push_back(m);p=next;
    }
    if(p!=stop)return false;
    std::sort(members.begin(),members.end(),[](const auto& a,const auto& b){return a.local<b.local;});
    uint64_t past=0;
    for(const auto& a:members){
        if(expired(deadline))return false;
        std::array<uint8_t,30> local{};
        if(a.local<past||uint64_t(a.local)+local.size()>off||
           !read_at(in,a.local,local)||le32(local,0)!=0x04034b50u||
           le16(local,6)!=a.flags||le16(local,8)!=a.method)return false;
        const uint16_t n=le16(local,26),e=le16(local,28);
        const uint64_t begin=uint64_t(a.local)+30+n+e;
        if(n!=a.name_size||begin>off||a.packed>off-begin)return false;
        Bytes name(n),central_name(n);
        if(!read_at(in,uint64_t(a.local)+30,name)||
           !read_at(in,a.name_pos,central_name)||name!=central_name)return false;
        if(!(a.flags&8u)&&(le32(local,14)!=a.crc||
            le32(local,18)!=a.packed||le32(local,22)!=a.raw))return false;
        if(begin>past)spans.push_back({past,begin-past,false});
        if(a.packed)spans.push_back({begin,a.packed,true});
        past=begin+a.packed;
    }
    if(past<f.size)spans.push_back({past,f.size-past,false});
    return !spans.empty();
}
struct Fingerprint {
    uint32_t length=0,crc=0;
    uint64_t detail=0;
    bool operator<(const Fingerprint& b)const{
        return std::tie(length,crc,detail)<std::tie(b.length,b.crc,b.detail);
    }
};
// A sampled fingerprint is an index key only, never evidence of equality.
// Full byte comparison follows every potential duplicate before the recipe is
// shared. Comparison uses bounded buffers and stops on a mismatching byte.
inline Fingerprint signature(std::istream& in,SourceRange r) {
    Bytes b(size_t(std::min<uint32_t>(r.length,256)));
    uint32_t crc=0;uint64_t detail=1469598103934665603ull;
    auto window=[&](uint64_t p){
        read_exact(in,r.offset+p,b);crc=crc32c_update(crc,b);
        for(auto x:b){detail^=x;detail*=1099511628211ull;}
    };
    window(0);
    if(r.length>b.size()){
        window((r.length-b.size())/2);
        window(r.length-b.size());
    }
    return {r.length,crc,detail};
}
inline bool exact(std::istream& current,SourceRange a,SourceRange b,
                  const std::vector<Input>& files,Deadline deadline){
    if(a.length!=b.length)return false;
    std::ifstream prior(files[b.file].path,std::ios::binary);
    const size_t cap=std::min<uint32_t>(a.length,64u<<10);
    Bytes x(cap),y(cap);
    for(uint64_t off=0;off<a.length;off+=cap){
        if(expired(deadline))return false;
        const size_t n=size_t(std::min<uint64_t>(cap,a.length-off));
        read_exact(current,a.offset+off,MutByteView(x).first(n));
        read_exact(prior,b.offset+off,MutByteView(y).first(n));
        if(!std::equal(x.begin(),x.begin()+n,y.begin()))return false;
    }
    return true;
}
struct Seen {SourceRange range;Slice slice;};
inline Layout shared(const std::vector<Input>& files,const Config& c,
        const std::vector<uint32_t>& order,bool structural,bool pack=true){
    std::map<Fingerprint,std::vector<Seen>> index;
    uint64_t index_records=0;
    // Use a physical object budget which also limits access fanout of packed
    // small members. This is a candidate size, never a dataset gate. A
    // high-capacity candidate is independently available through plain/solid.
    Config packed_cfg=c;
    if(pack)packed_cfg.object_bytes=std::min<uint32_t>(capacity(c),
        uint32_t(std::max<uint64_t>(1,std::min<uint64_t>(
        c.access_floor_bytes?std::max<uint64_t>(1,c.access_floor_bytes/32):capacity(c),
        UINT32_MAX))));
    if(pack&&c.group_bytes)packed_cfg.object_bytes=std::min(packed_cfg.object_bytes,c.group_bytes);
    // Builder references the local config through this function's lifetime.
    Builder packed(structural?"shared-structured":pack?"shared":"shared-isolated",files,packed_cfg);
    auto& dst=packed;
    auto can_index=[&]{
        const uint64_t estimated=mul(index_records,160);
        return estimated<metadata_limit(c)/2&&meta_charge(dst.layout)<metadata_limit(c);
    };
    for(uint32_t i:order){
        if(expired(c.deadline))fail("unified archive deadline exceeded during shared layout");
        const auto& f=files[i];if(f.directory||!f.size)continue;
        std::vector<Boundary> spans;
        bool exploring=!expired(c.discovery_deadline)&&can_index();
        if(structural&&exploring&&zip_boundaries(f,spans,c))
            ++dst.layout.recognized_containers;
        else {spans.clear();spans.push_back({0,f.size,true});}
        std::ifstream in;
        if(exploring)in.open(f.path,std::ios::binary);
        for(const auto& span:spans){
            uint64_t begin=span.offset,left=span.length;
            while(left){
                uint32_t n=uint32_t(std::min<uint64_t>(capacity(packed_cfg),left));
                SourceRange range{i,begin,n};
                std::optional<Slice> found;
                // Even tiny ranges are eligible. Constraint exhaustion leaves
                // a literal with the same recipe rather than dropping data.
                exploring=exploring&&!expired(c.discovery_deadline)&&can_index();
                if(exploring&&span.member){
                    ++dst.layout.sampled_ranges;
                    auto key=signature(in,range);
                    auto it=index.find(key);
                    if(it!=index.end()){
                        for(const auto& old:it->second){
                            if(expired(c.discovery_deadline))break;
                            if(exact(in,range,old.range,files,c.discovery_deadline)){
                                found=old.slice;++dst.layout.verified_matches;break;
                            }
                        }
                    }
                    // If no exact match (or discovery exhausted) retain literal.
                    if(!found){
                        auto s=dst.add_range(range,pack&&(!c.group_member_max||f.size<=c.group_member_max)&&(structural||n<capacity(packed_cfg)));
                        if(can_index()&&!expired(c.discovery_deadline)){
                            index[key].push_back({range,s});++index_records;
                        }
                        found=s;
                    }
                }else{
                    ++dst.layout.unexamined_ranges;
                    // Opaque structural gaps preserve exact bytes and are
                    // packed, but not treated as member evidence.
                    found=dst.add_range(range,pack&&(!c.group_member_max||f.size<=c.group_member_max)&&(structural||n<capacity(packed_cfg)));
                }
                dst.recipe(i,*found);begin+=n;left-=n;
            }
        }
    }
    auto result=dst.finish();
    return result;
}

inline bool equivalent(const Layout& a,const Layout& b){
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
        if(a.recipes[i].size()!=b.recipes[i].size())return false;
        for(size_t j=0;j<a.recipes[i].size();++j){
            const auto& p=a.recipes[i][j];const auto& q=b.recipes[i][j];
            if(p.object!=q.object||p.offset!=q.offset||p.length!=q.length)return false;
        }
    }
    return true;
}
inline PlanSet enumerate(const std::vector<Input>& files,Config c){
    if(files.size()>UINT32_MAX)fail("unified layout source index overflow");
    if(c.discovery_deadline==Deadline::max())c.discovery_deadline=c.deadline;
    if(c.deadline<c.discovery_deadline)c.discovery_deadline=c.deadline;
    PlanSet out;
    std::vector<uint32_t> order(files.size());std::iota(order.begin(),order.end(),0u);
    auto accept=[&](Layout l){
        auto name=l.name;
        if(l.feasible){
            uint64_t held=0;
            for(const auto& old:out.layouts){
                if(equivalent(old,l)){
                    out.diagnostics.push_back(name+": equivalent state "+old.name);return;
                }
                held=add(held,meta_charge(old));
            }
            if(meta_charge(l)>metadata_limit(c)-std::min(held,metadata_limit(c))){
                out.diagnostics.push_back(name+": retained plan metadata memory exhausted");return;
            }
            out.diagnostics.push_back(name+": feasible");out.layouts.push_back(std::move(l));
        }
        else out.diagnostics.push_back(name+": "+l.reason);
    };
    Layout independent;
    try{independent=plain(files,c,order,false,"independent");}
    catch(const ResourceRefused&){fail("unified fallback metadata memory budget");}
    if(!independent.feasible)fail("unified fallback infeasible: "+independent.reason);
    accept(std::move(independent));
    // Check actual retained metadata before allocating another whole layout.
    // No dependence on archive size or file count except memory calculation.
    auto optional_room=[&]{
        uint64_t held=0;
        for(const auto& l:out.layouts)held=add(held,meta_charge(l));
        return held<metadata_limit(c)/2;
    };
    // Split discovery time before spending any candidate family's allowance.
    unsigned pending_families=5;
    auto optional_candidate=[&](const char* name,const std::function<Layout(const Config&)>& make,bool enabled){
        const unsigned count=pending_families--;
        if(!enabled){out.diagnostics.push_back(std::string(name)+": explicit control disabled");return;}
        if(expired(c.discovery_deadline)||!optional_room()){
            out.diagnostics.push_back(std::string(name)+": discovery time or metadata budget exhausted");return;
        }
        Config local=c;
        if(c.discovery_deadline!=Deadline::max()){
            const auto now=std::chrono::steady_clock::now();
            local.discovery_deadline=now+(c.discovery_deadline-now)/std::max(1u,count);
        }
        try{accept(make(local));}
        catch(const ResourceRefused&){out.diagnostics.push_back(std::string(name)+": candidate metadata memory exhausted");}
    };
    optional_candidate("solid",[&](const Config& q){return plain(files,q,order,true,"solid");},c.enable_grouping);
    optional_candidate("similarity",[&](const Config& q){
        uint64_t n=0;
        auto reordered=similarity_order(files,order,q,n);
        auto l=plain(files,q,std::move(reordered),true,"similarity");
        l.sampled_ranges=n;return l;
    },c.enable_grouping);
    // Both isolated and packed exact sharing preserve the same source bytes.
    // One may expose more structure while the other amortizes metadata.
    optional_candidate("shared-isolated",[&](const Config& q){return shared(files,q,order,false,false);},c.enable_sharing);
    optional_candidate("shared-structured",[&](const Config& q){return shared(files,q,order,true);},
        c.enable_sharing&&c.enable_container_boundaries&&c.enable_grouping);
    optional_candidate("shared",[&](const Config& q){return shared(files,q,order,false);},c.enable_sharing&&c.enable_grouping);
    return out;
}
} // namespace ac::unified_layout


