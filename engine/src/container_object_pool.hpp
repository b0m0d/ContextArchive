#pragma once
// Bounded ZIP/OOXML member discovery and exact raw-byte pooling. No inflation:
// only compressed member payload spans are recognized; the remaining bytes
// (headers, descriptors, gaps, central directory, comments) remain opaque.
#include "ac/common.hpp"
#include "ac/archive.hpp"
#include "ac/patch.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <limits>

namespace ac::container_pool {
constexpr uint64_t max_file=128ull<<20;
constexpr uint64_t max_cohort=8ull<<30;
constexpr uint32_t max_parts=16384, max_members=8192, max_frames=32768;
constexpr uint32_t pool_frame=4u<<20;
constexpr uint64_t max_recipes=1000000;
// Selected entry decode visits each distinct backing frame at most once.
// Bound the resulting raw work even for a maliciously tiny slice recipe.
inline uint64_t recipe_decode_limit(uint64_t logical){
    return std::min<uint64_t>(512ull<<20,std::max<uint64_t>(64ull<<20,logical*8));
}
struct Key {
    uint32_t crc, compressed, raw;
    uint16_t method;
    bool operator<(const Key& b) const {
        return std::tie(crc,compressed,raw,method)<std::tie(b.crc,b.compressed,b.raw,b.method);
    }
};
struct Member {
    Key key;
    uint32_t local, begin=0, end=0;
    uint16_t flags;
    std::string name;
    unsigned kind=2; // 1 XML, 2 small opaque, 3 independent large raw object
};
inline uint16_t u16(ByteView b,size_t i){return uint16_t(b[i]) | (uint16_t(b[i+1])<<8);}
inline uint32_t u32(ByteView b,size_t i){return uint32_t(u16(b,i)) | (uint32_t(u16(b,i+2))<<16);}
inline bool has(ByteView b,size_t i,size_t n){return i<=b.size() && n<=b.size()-i;}
inline bool ends(std::string_view x,std::string_view y){return x.size()>=y.size() && x.substr(x.size()-y.size())==y;}
struct Directory {uint32_t offset=0, size=0, count=0;};
inline bool eocd(ByteView tail,uint64_t total,Directory& d) {
    if(tail.size()<22 || tail.size()>total)return false;
    size_t found=SIZE_MAX;
    for(size_t i=tail.size()-22;;--i){
        if(u32(tail,i)==0x06054b50 && u16(tail,i+20)==tail.size()-i-22) {
            if(found!=SIZE_MAX)return false;
            found=i;
        }
        if(!i)break;
    }
    if(found==SIZE_MAX)return false;
    const size_t p=found;
    if(u16(tail,p+4)||u16(tail,p+6)||u16(tail,p+8)!=u16(tail,p+10))return false;
    d={u32(tail,p+16),u32(tail,p+12),u16(tail,p+10)};
    const uint64_t end=total-tail.size()+p;
    // Strict classic ZIP: reject ZIP64/split/spanned, prepended-offset variants,
    // optional digital signature and ambiguous EOCD; normal writer handles them.
    return d.count && d.count<=max_members && d.size<=16u<<20 &&
           uint64_t(d.offset)+d.size==end && d.size>=46ull*d.count;
}
inline bool central(ByteView cd,const Directory& d,std::vector<Member>& members) {
    size_t p=0;
    for(uint32_t i=0;i<d.count;++i){
        if(!has(cd,p,46)||u32(cd,p)!=0x02014b50)return false;
        const uint16_t n=u16(cd,p+28),e=u16(cd,p+30),c=u16(cd,p+32),f=u16(cd,p+8),m=u16(cd,p+10);
        const size_t step=46u+n+e+c;
        if(!n||!has(cd,p,step)||u16(cd,p+34)|| (f&0x2041u))return false;
        Member a;
        a.key={u32(cd,p+16),u32(cd,p+20),u32(cd,p+24),m};
        a.local=u32(cd,p+42);a.flags=f;
        if(a.local>=d.offset || a.key.compressed==UINT32_MAX || a.key.raw==UINT32_MAX ||
           a.key.compressed>d.offset-a.local)return false;
        a.name.assign(reinterpret_cast<const char*>(cd.data()+p+46),n);
        std::string lower=a.name;
        for(auto& c:lower)if(c>='A'&&c<='Z')c=char(c-'A'+'a');
        a.kind=(ends(lower,".xml")||ends(lower,".rels")||ends(lower,".vml")) && a.key.compressed<pool_frame
            ? 1 : a.key.compressed<(64u<<10)?2:3;
        members.push_back(std::move(a));
        p+=step;
    }
    if(p!=cd.size())return false;
    std::sort(members.begin(),members.end(),[](const auto& a,const auto& b){return a.local<b.local;});
    return std::adjacent_find(members.begin(),members.end(),[](const auto& a,const auto& b){return a.local==b.local;})==members.end();
}
inline bool read_at(std::istream& in,uint64_t pos,MutByteView dest) {
    in.clear();in.seekg(std::streamoff(pos));
    return bool(in.read(reinterpret_cast<char*>(dest.data()),std::streamsize(dest.size())));
}
inline bool scan(const fs::path& path,uint64_t size,std::vector<Member>& members) {
    if(size<65536||size>max_file)return false;
    std::ifstream in(path,std::ios::binary);
    std::array<uint8_t,4> sig{};
    if(!in||!read_at(in,0,sig)||u32(sig,0)!=0x04034b50)return false;
    Bytes tail(size_t(std::min<uint64_t>(size,65557)));
    Directory d;
    if(!read_at(in,size-tail.size(),tail)||!eocd(tail,size,d))return false;
    Bytes cd(d.size);
    return read_at(in,d.offset,cd)&&central(cd,d,members);
}
inline bool parse(ByteView raw,std::vector<Member>& members) {
    if(raw.size()<22||raw.size()>max_file||u32(raw,0)!=0x04034b50)return false;
    Directory d;
    if(!eocd(raw.last(std::min<size_t>(raw.size(),65557)),raw.size(),d)||
        !central(raw.subspan(d.offset,d.size),d,members))return false;
    size_t past=0;
    for(auto& a:members){
        const size_t p=a.local;
        if(p<past||d.offset-p<30||!has(raw,p,30)||u32(raw,p)!=0x04034b50||
           u16(raw,p+6)!=a.flags||u16(raw,p+8)!=a.key.method)return false;
        const size_t n=u16(raw,p+26),e=u16(raw,p+28),begin=p+30+n+e;
        if(begin>d.offset||n!=a.name.size()||
            std::memcmp(raw.data()+p+30,a.name.data(),n)!=0||
            a.key.compressed>d.offset-begin)return false;
        if(!(a.flags&8u) && (u32(raw,p+14)!=a.key.crc||
            u32(raw,p+18)!=a.key.compressed||u32(raw,p+22)!=a.key.raw))return false;
        a.begin=uint32_t(begin);a.end=uint32_t(begin+a.key.compressed);
        past=a.end;
        // Descriptor bytes, padding and central directory remain in gaps. No
        // semantic interpretation needed to reconstruct the exact original.
    }
    return true;
}
struct Source {size_t entry; fs::path path; uint64_t size;};
struct Ref {uint32_t frame,offset,size;};
struct Recipe {size_t entry; uint32_t size,crc; std::vector<Ref> refs;};
struct Frame {uint64_t wire=0;uint32_t raw=0, compressed=0, crc=0;bool zstd=false;};
struct Refused {}; // bounded candidate exhaustion, not an archive failure
struct Audit {
    std::string reason="admitted";
    std::map<std::string,uint64_t> values;
};
struct Result {
    uint64_t raw=0, duplicates=0, duplicate_count=0, baseline=0, charge=0, payload=0;
    std::vector<Frame> frames;
    std::vector<Recipe> recipes;
};
inline bool ample(Deadline deadline,uint64_t work){
    if(deadline==Deadline::max())return true;
    // Conservative, fixed lower estimate, admission only. Writer continues
    // to check actual wall deadline at every file/encoding stage.
    const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline-std::chrono::steady_clock::now()).count();
    return remaining>6000 && uint64_t(remaining-6000)*40*1024>work;
}
}
#ifdef AC_WITH_ZSTD
#include <zstd.h>
#include <optional>
#include <memory>

namespace ac::container_pool {
// An independent staged candidate; no output/entry changes until the EXACT
// physical candidate price has beaten a measured direct-encoding control.
// It may refuse unrecognized/oversized structures, resource bounds, low
// duplicate evidence, or a deadline. The ordinary writer then runs unchanged.
template<class Check>
std::optional<Result> build(const std::vector<Source>& all, const fs::path& staged,
                            uint64_t archive_raw, Deadline deadline, Check check, Audit& audit) {
    auto refuse=[&](const char* reason)->std::optional<Result>{
        audit.reason=reason;
        return {};
    };
    std::vector<Source> candidates;
    std::map<Key,std::pair<size_t,unsigned>> hints; // previous file index; no same-file evidence
    uint64_t potential=0, scanned=0,small_pressure=0;
    for(auto& src:all){
        check();
        if(src.size<65536||src.size>max_file||src.size>max_cohort-scanned)continue;
        std::vector<Member> m;
        if(!scan(src.path,src.size,m))continue;
        if(hints.size()+m.size()>max_recipes||candidates.size()>=4096)return refuse("preflight-index-limit");
        const size_t id=candidates.size();
        scanned+=src.size;candidates.push_back(src);
        // Upper bound on unshared small-pool bytes from metadata only:
        // non-payload bytes plus candidate members assigned to small lanes.
        // If malformed sizes overlap, use the entire file as the bound.
        uint64_t payload_total=0,small=0;
        for(auto& member:m){
            payload_total+=member.key.compressed;
            if(member.kind<3)small+=member.key.compressed;
        }
        small_pressure+=payload_total<=src.size?src.size-payload_total+small:src.size;
        for(auto& a:m)if(a.key.compressed>=128){
            auto [it,added]=hints.try_emplace(a.key,std::make_pair(id,1u));
            if(!added && it->second.first!=id){
                it->second.first=id;
                ++it->second.second;
                potential+=a.key.compressed;
            }
        }
    }
    // Estimate must be substantial before paying another read or encode. A
    // CRC+size hint is never accepted as an equality match.
    audit.values["candidate_files"]=candidates.size();
    audit.values["candidate_raw"]=scanned;
    audit.values["potential_duplicate_bytes"]=potential;
    audit.values["distinct_hint_keys"]=hints.size();
    audit.values["preflight_budget_work"]=archive_raw+scanned*2;
    audit.values["small_pool_pressure_upper"]=small_pressure;
    if(candidates.size()<2)return refuse("preflight-fewer-than-two");
    if(potential<65536||potential<scanned/16)return refuse("preflight-low-repeat");
    if(!ample(deadline,archive_raw+scanned*2))return refuse("preflight-budget");
    // A large small-object cohort can create expensive random-access
    // fanout if each tiny member pulls 4 MiB. When estimated small-lane
    // aggregate exceeds half our minimum recipe decode limit, use 1 MiB
    // physical frames. Smaller cohorts retain the compression/context
    // benefit of 4 MiB; exact post-build independent work limit still
    // determines admissibility for every recipe.
    const uint32_t active_frame=small_pressure>(32ull<<20)?1u<<20:pool_frame;
    audit.values["small_pool_frame_bytes"]=active_frame;
    std::error_code ec;
    auto space=fs::space(staged.parent_path(),ec);
    audit.values["staging_available"]=space.available;
    if(ec||space.available<archive_raw+scanned+(32u<<20))return refuse("staging-space");
    std::fstream stream(staged,std::ios::binary|std::ios::in|std::ios::out|std::ios::trunc);
    if(!stream)return refuse("staging-open");
    Result result;
    uint64_t refs_total=0, clock=0;
    struct Active {uint32_t id=kNoChunk;Bytes bytes;};
    std::array<Active,3> pools;
    struct Cached {Bytes bytes;uint64_t hit;};
    std::map<uint32_t,Cached> cache;
    size_t cache_bytes=0;
    constexpr size_t mem_cap=64u<<20;
    auto remember=[&](uint32_t id,Bytes bytes) {
        if(bytes.size()>mem_cap)return;
        while(!cache.empty()&&(cache_bytes+bytes.size()>mem_cap||cache.size()>=128)){
            auto old=std::min_element(cache.begin(),cache.end(),[](const auto& a,const auto& b){return a.second.hit<b.second.hit;});
            cache_bytes-=old->second.bytes.size();cache.erase(old);
        }
        cache_bytes+=bytes.size();
        cache.emplace(id,Cached{std::move(bytes),++clock});
    };
    struct Cctx {ZSTD_CCtx* p=ZSTD_createCCtx();~Cctx(){ZSTD_freeCCtx(p);}} cctx;
    if(!cctx.p)return refuse("zstd-context");
    Bytes scratch;
    auto zip=[&](ByteView raw,int level)->size_t{
        scratch.resize(ZSTD_compressBound(raw.size()));
        auto n=ZSTD_compressCCtx(cctx.p,scratch.data(),scratch.size(),raw.data(),raw.size(),level);
        if(ZSTD_isError(n))fail("container pool zstd encode refused");
        return n;
    };
    auto new_frame=[&](){
        if(result.frames.size()>=max_frames)throw Refused{};
        result.frames.emplace_back();
        return uint32_t(result.frames.size()-1);
    };
    auto encode=[&](uint32_t id,ByteView raw,bool sample){
        check();
        auto& f=result.frames.at(id);
        f.raw=uint32_t(raw.size());f.crc=crc32c(raw);f.wire=result.payload;
        bool attempt=true;
        if(sample&&raw.size()>=262144){
            size_t s=0;
            for(size_t off:{size_t(0),(raw.size()-16384)/2,raw.size()-16384})
                s+=zip(raw.subspan(off,16384),1);
            attempt=s*1000<49152*997;
        }
        size_t n=attempt?zip(raw,3):raw.size();
        f.zstd=attempt&&n<raw.size();f.compressed=uint32_t(f.zstd?n:raw.size());
        stream.clear();stream.seekp(std::streamoff(result.payload));
        stream.write(reinterpret_cast<const char*>(f.zstd?scratch.data():raw.data()),f.compressed);
        if(!stream)fail("container pool staging write failed");
        result.payload+=f.compressed;
    };
    auto flush=[&](Active& a){
        if(a.id==kNoChunk)return;
        encode(a.id,a.bytes,false);
        remember(a.id,std::move(a.bytes));
        a.id=kNoChunk;a.bytes=Bytes{};
    };
    auto append_ref=[](std::vector<Ref>& refs,Ref x){
        // Coalesce adjacent slices; raw order remains byte-exact.
        if(!refs.empty() && refs.back().frame==x.frame &&
           uint64_t(refs.back().offset)+refs.back().size==x.offset)refs.back().size+=x.size;
        else refs.push_back(x);
    };
    auto save=[&](ByteView raw,unsigned kind){
        std::vector<Ref> refs;
        while(!raw.empty()){
            check();
            if(kind>=3){
                const size_t n=std::min<size_t>(raw.size(),32u<<20);
                const auto id=new_frame();
                encode(id,raw.first(n),true);
                // Keep only bounded recent bytes; duplicate hits after eviction
                // read back and decode the actual staged encoded frame.
                remember(id,Bytes(raw.begin(),raw.begin()+n));
                refs.push_back({id,0,uint32_t(n)});raw=raw.subspan(n);
            }else{
                auto& a=pools[kind];
                if(a.id==kNoChunk){a.id=new_frame();a.bytes.reserve(active_frame);}
                if(raw.size()<=active_frame&&raw.size()>active_frame-a.bytes.size()){
                    flush(a);a.id=new_frame();a.bytes.reserve(active_frame);
                }
                const size_t n=std::min<size_t>(raw.size(),active_frame-a.bytes.size());
                refs.push_back({a.id,uint32_t(a.bytes.size()),uint32_t(n)});
                a.bytes.insert(a.bytes.end(),raw.begin(),raw.begin()+n);raw=raw.subspan(n);
                if(a.bytes.size()==active_frame)flush(a);
            }
        }
        return refs;
    };
    auto frame_bytes=[&](uint32_t id)->ByteView{
        for(auto& a:pools)if(a.id==id)return a.bytes;
        if(auto it=cache.find(id);it!=cache.end()){it->second.hit=++clock;return it->second.bytes;}
        const auto& f=result.frames.at(id);
        Bytes wire(f.compressed);
        if(!read_at(stream,f.wire,wire))fail("container pool stage read failed");
        Bytes decoded;
        if(f.zstd){
            decoded.resize(f.raw);
            auto n=ZSTD_decompress(decoded.data(),decoded.size(),wire.data(),wire.size());
            if(ZSTD_isError(n)||n!=f.raw)fail("container pool staging inverse refused");
        }else decoded=std::move(wire);
        if(decoded.size()!=f.raw||crc32c(decoded)!=f.crc)fail("container pool staged bytes changed");
        remember(id,std::move(decoded));
        return cache.at(id).bytes;
    };
    struct Canonical{size_t source;std::vector<Ref> refs;};
    std::map<Key,std::vector<Canonical>> index;
    auto exact=[&](const std::vector<Ref>& refs,ByteView raw){
        for(auto ref:refs){
            auto bytes=frame_bytes(ref.frame);
            if(!has(bytes,ref.offset,ref.size)||raw.size()<ref.size||
                std::memcmp(bytes.data()+ref.offset,raw.data(),ref.size))return false;
            raw=raw.subspan(ref.size);
        }
        return raw.empty();
    };
    struct WholeAnchor{Bytes raw;ReuseSignature signature;};
    std::deque<WholeAnchor> whole_anchors;
    size_t whole_retained=0;
    uint64_t patch_charged=0;
    for(auto& src:candidates){
        check();
        // Reserve enough time for ordinary fallback work, not just this pilot.
        if(!ample(deadline,archive_raw+std::min<uint64_t>(src.size*3,scanned))){
            audit.values["partial_recipe_files"]=result.recipes.size();
            audit.values["partial_recipe_raw"]=result.raw;
            return refuse("candidate-remaining-budget");
        }
        std::ifstream in(src.path,std::ios::binary);
        Bytes raw(size_t(src.size));
        if(!in||!read_at(in,0,raw)||in.peek()!=EOF)fail("container pool source changed after scan");
        std::vector<Member> members;
        if(!parse(raw,members)){++audit.values["strict_parse_refused"];continue;} // unsupported/malformed ZIP remains ordinary bytes
        // Price the same bytes using actual ordinary Zstd3/Store frames. Both
        // costs include serialized chunk records, metadata and graph charges.
        uint64_t direct_charge=0;
        for(size_t p=0;p<raw.size();){
            size_t n=std::min<size_t>(32u<<20,raw.size()-p);
            direct_charge+=std::min(n,zip(ByteView(raw).subspan(p,n),3))+44;
            p+=n;
        }
        // Old whole-file history can already recover near-identical templates.
        // Price a bounded actual patch (not just similarity) and debit that
        // stronger floor instead of charging an unrealistic direct candidate.
        // This doesn't reproduce every old graph, so retain the 5% margin.
        ReuseSignature signature{};
        if(raw.size()<=(2u<<20) && raw.size()>=(64u<<10)){
            signature=reuse_signature(raw);
            const WholeAnchor* best=nullptr;unsigned score=0;
            for(const auto& a:whole_anchors){
                if(a.raw.size()>raw.size()+raw.size()/4 || raw.size()>a.raw.size()+a.raw.size()/4)continue;
                const auto s=shared_fragments(a.signature,signature);
                if(s>score){score=s;best=&a;}
            }
            if(best && score>=32 && patch_charged+raw.size()<=64ull<<20){
                patch_charged+=raw.size();
                if(best->raw==raw)direct_charge=std::min<uint64_t>(direct_charge,44);
                else {
                    auto patch=make_patch(best->raw,raw);
                    if(apply_patch(best->raw,patch,raw.size())!=raw)fail("container history comparison failed inverse");
                    direct_charge=std::min<uint64_t>(direct_charge,std::min(patch.size(),zip(patch,3))+44);
                }
            }
        }
        result.baseline+=direct_charge;
        Recipe recipe{src.entry,uint32_t(raw.size()),crc32c(raw),{}};
        size_t past=0;
        auto emit=[&](const std::vector<Ref>& rr){
            for(auto r:rr)append_ref(recipe.refs,r);
        };
        for(auto& a:members){
            if(a.begin>past)emit(save(ByteView(raw).subspan(past,a.begin-past),0));
            auto member=ByteView(raw).subspan(a.begin,a.end-a.begin);
            if(!member.empty()){
                auto hint=hints.find(a.key);
                bool matched=false;
                if(hint!=hints.end()&&hint->second.second>1){
                    auto& items=index[a.key];
                    for(auto& old:items)if(exact(old.refs,member)){
                        emit(old.refs);matched=true;
                        if(old.source!=src.entry){result.duplicates+=member.size();++result.duplicate_count;}
                        break;
                    }
                    if(!matched){
                        auto rr=save(member,(a.kind==1 && member.size()>=active_frame)?3:a.kind);emit(rr);
                        // Deliberately bounded collision chains. Profitability
                        // can be lost to collisions; correctness cannot.
                        if(items.size()<4)items.push_back({src.entry,std::move(rr)});
                    }
                }else emit(save(member,(a.kind==1 && member.size()>=active_frame)?3:a.kind));
            }
            past=a.end;
        }
        if(past<raw.size())emit(save(ByteView(raw).subspan(past),0));
        if(recipe.refs.size()>max_parts || recipe.refs.size()>max_recipes-refs_total)return refuse("recipe-part-limit");
        refs_total+=recipe.refs.size();result.raw+=recipe.size;result.recipes.push_back(std::move(recipe));
        if(raw.size()<=(2u<<20) && raw.size()>=(64u<<10)){
            while(!whole_anchors.empty()&&(whole_retained+raw.size()>(32u<<20)||whole_anchors.size()>=16)){
                whole_retained-=whole_anchors.front().raw.size();whole_anchors.pop_front();
            }
            whole_retained+=raw.size();whole_anchors.push_back({std::move(raw),signature});
        }
    }
    for(auto& a:pools)flush(a);
    audit.values["built_recipe_files"]=result.recipes.size();
    audit.values["built_recipe_raw"]=result.raw;
    audit.values["verified_duplicate_bytes"]=result.duplicates;
    audit.values["verified_duplicate_count"]=result.duplicate_count;
    audit.values["built_frames"]=result.frames.size();
    audit.values["built_payload_bytes"]=result.payload;
    audit.values["recipe_parts"]=refs_total;
    audit.values["direct_history_charge"]=result.baseline+128;
    audit.values["history_patch_probe_raw"]=patch_charged;
    // Refuse the complete staged proposal before manifest mutation if a
    // selected-file recipe would amplify independent decode beyond the wire
    // contract. (Ordinary archive path remains available.)
    for(const auto& recipe:result.recipes){
        std::set<uint32_t> unique;
        uint64_t physical=0;
        for(auto part:recipe.refs)
            if(unique.insert(part.frame).second)physical+=result.frames.at(part.frame).raw;
        audit.values["max_recipe_physical"]=std::max(audit.values["max_recipe_physical"],physical);
        if(physical>recipe_decode_limit(recipe.size)){
            audit.values["refused_recipe_logical"]=recipe.size;
            audit.values["refused_recipe_physical"]=physical;
            audit.values["refused_recipe_limit"]=recipe_decode_limit(recipe.size);
            return refuse("recipe-decode-volume");
        }
    }
    stream.flush();
    if(!stream)fail("container pool staging flush failed");
    result.charge=result.payload+44ull*result.frames.size()+40ull*result.recipes.size()+12ull*refs_total+128;
    result.baseline+=128;
    audit.values["candidate_wire_charge"]=result.charge;
    audit.values["required_margin"]=std::max<uint64_t>(32768,result.raw/20);
    // Strict actual candidate wire charge compared with measured direct floor.
    // 5% raw reserve for stronger ordinary graph/layout choices (not a claim
    // of provable superiority over an unmeasured expensive complete baseline).
    if(result.recipes.size()<2)return refuse("exact-fewer-than-two");
    if(result.duplicates<65536||result.duplicates<result.raw/16)return refuse("exact-low-repeat");
    if(result.charge>=result.baseline)return refuse("cost-no-win");
    if(result.baseline-result.charge<std::max<uint64_t>(32768,result.raw/20))return refuse("cost-margin");
    audit.reason="candidate-wins";
    return result;
}
}
#endif
