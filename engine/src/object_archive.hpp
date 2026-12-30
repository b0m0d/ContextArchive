#pragma once
// Unified development wire format: one object DAG, one file slice table.
// No legacy decoding or special container recipes.
#include "ac/archive.hpp"
#include "ac/patch.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <numeric>
#include <set>
#include <system_error>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace ac::object_archive {
constexpr std::uint32_t kVersion=9;
constexpr std::uint32_t kNoGraph=UINT32_MAX;
constexpr std::uint64_t kHeaderBytes=128;
constexpr std::uint64_t kDefaultMemory=512ull<<20;
constexpr std::uint64_t kWireCount=UINT32_MAX;
enum class ObjectKind : std::uint8_t { Literal=0, Concat=1, Patch=2 };
struct Slice { std::uint32_t object=0; std::uint64_t offset=0,length=0; };
struct File {
    std::string path;
    bool directory=false;
    std::uint64_t size=0,mtime_ms=0;
    std::uint32_t crc=0;
    std::vector<Slice> slices;
};
struct Object {
    std::uint64_t raw_size=0;
    std::uint32_t crc=0,graph=kNoGraph;
    std::uint64_t payload_offset=0,payload_size=0;
    std::vector<Bytes> metadata;
    std::vector<Slice> dependencies;
    ObjectKind kind=ObjectKind::Literal;
};
struct Plan {
    std::vector<File> files;
    std::vector<Object> objects;
    std::vector<GraphChain> graphs;
};
inline std::uint64_t add(std::uint64_t a,std::uint64_t b) {
    if(b>UINT64_MAX-a)fail("object archive size overflow");
    return a+b;
}
inline std::uint64_t mul(std::uint64_t a,std::uint64_t b) {
    if(a&&b>UINT64_MAX/a)fail("object archive size overflow");
    return a*b;
}
inline std::uint32_t count(std::uint64_t n) {
    if(n>kWireCount)fail("object archive wire count overflow");
    return static_cast<std::uint32_t>(n);
}
inline std::size_t native_size(std::uint64_t n) {
    if(n>SIZE_MAX)fail("object archive native size overflow");
    return static_cast<std::size_t>(n);
}
inline std::uint64_t file_record_bytes(const File& f) {
    count(f.path.size()); count(f.slices.size());
    return add(29+f.path.size(),mul(20,f.slices.size()));
}
inline std::uint64_t object_record_bytes(const Object& o) {
    count(o.metadata.size());count(o.dependencies.size());
    std::uint64_t n=add(41,mul(20,o.dependencies.size()));
    for(const auto& m:o.metadata){ count(m.size());n=add(n,4+m.size()); }
    return n;
}
inline std::uint64_t graph_record_bytes(const GraphChain& g) {
    count(g.size());std::uint64_t n=4;
    for(const auto& node:g){
        count(node.codec.size());count(node.params.values().size());
        n=add(n,8+node.codec.size());
        for(const auto& [k,v]:node.params.values()){
            count(k.size());count(v.size());n=add(n,add(8+k.size(),v.size()));
        }
    }
    return n;
}
inline std::uint64_t archive_bytes(const Plan& p,std::uint64_t payload_size) {
    count(p.files.size());count(p.objects.size());count(p.graphs.size());
    // header + payload + four u32 table counts + index entries + checksum
    std::uint64_t n=add(add(kHeaderBytes+20,payload_size),mul(4,p.files.size()));
    for(const auto& f:p.files)n=add(n,file_record_bytes(f));
    for(const auto& o:p.objects)n=add(n,object_record_bytes(o));
    for(const auto& g:p.graphs)n=add(n,graph_record_bytes(g));
    return n;
}
inline void put_text(Bytes& b,const std::string& s) {
    put_u32(b,count(s.size()));b.insert(b.end(),s.begin(),s.end());
}
inline std::string get_text(Reader& r) {
    auto s=r.bytes(r.u32());return std::string(reinterpret_cast<const char*>(s.data()),s.size());
}
inline void put_slice(Bytes& b,const Slice& s) {
    put_u32(b,s.object);put_u64(b,s.offset);put_u64(b,s.length);
}
inline Slice get_slice(Reader& r) { return Slice{r.u32(),r.u64(),r.u64()}; }
inline std::vector<Slice> read_slices(Reader& r) {
    auto n=r.u32();if(n>r.remaining()/20)fail("truncated object slices");
    std::vector<Slice> slices;slices.reserve(n);
    while(n--)slices.push_back(get_slice(r));
    return slices;
}
inline std::vector<std::uint32_t> path_index(const Plan& p) {
    std::vector<std::uint32_t> ids(p.files.size());std::iota(ids.begin(),ids.end(),0u);
    std::sort(ids.begin(),ids.end(),[&](auto a,auto b){return p.files[a].path<p.files[b].path;});
    return ids;
}
inline std::uint64_t slice_length(const Plan& p,const std::vector<Slice>& slices,std::size_t limit) {
    std::uint64_t n=0;
    for(const auto& s:slices){
        if(s.object>=limit||s.object>=p.objects.size()||!s.length)fail("invalid or forward object reference");
        const auto raw=p.objects[s.object].raw_size;
        if(s.offset>raw||s.length>raw-s.offset)fail("object slice out of range");
        n=add(n,s.length);
    }
    return n;
}
inline void validate_paths(const Plan& p) {
#ifdef _WIN32
    struct Ordinal {
        bool operator()(const std::wstring& a,const std::wstring& b)const {
            return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_LESS_THAN;
        }
    };
    std::map<std::wstring,bool,Ordinal> paths;
    const auto same=[](const std::wstring& a,const std::wstring& b){
        return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;
    };
#else
    std::map<std::string,bool> paths;
#endif
    for(const auto& f:p.files){
        const auto rel=safe_relative_path(f.path);
        const auto s=rel.generic_u8string();
        if(std::string(s.begin(),s.end())!=f.path)fail("noncanonical archive path");
#ifdef _WIN32
        for(const auto& component:rel) {
            const auto n=component.native();
            if(n.empty()||n.back()==L'.'||n.back()==L' '||
              n.find_first_of(L"<>:\"/\\|?*")!=std::wstring::npos||
              std::any_of(n.begin(),n.end(),[](wchar_t ch){return ch<32;}))fail("Windows path alias");
            auto stem=n.substr(0,n.find(L'.'));
            while(!stem.empty()&&stem.back()==L' ')stem.pop_back();
            for(auto dev:{L"CON",L"PRN",L"AUX",L"NUL",L"CONIN$",L"CONOUT$"})
                if(same(stem,dev))fail("Windows device path");
            if(stem.size()==4&&(same(stem.substr(0,3),L"COM")||same(stem.substr(0,3),L"LPT"))&&
               ((stem.back()>=L'0'&&stem.back()<=L'9')||stem.back()==0xb9||stem.back()==0xb2||stem.back()==0xb3))
                fail("Windows device path");
        }
#endif
        if(!paths.emplace(rel.native(),f.directory).second)fail("duplicate archive path");
    }
    for(const auto& f:p.files)for(auto parent=safe_relative_path(f.path).parent_path();!parent.empty();parent=parent.parent_path()){
        auto it=paths.find(parent.native());
        if(it!=paths.end()&&!it->second)fail("file used as parent directory");
    }
}
inline void validate(const Plan& p,std::uint64_t payload_size,std::uint64_t memory_limit=kDefaultMemory) {
    count(p.files.size());count(p.objects.size());count(p.graphs.size());
    validate_paths(p);
    for(const auto& g:p.graphs)validate_chain(g);
    std::uint64_t cursor=0;
    std::vector<std::uint32_t> depth(p.objects.size(),1);
    for(std::size_t i=0;i<p.objects.size();++i){
        const auto& o=p.objects[i];
        if(o.payload_offset!=cursor||o.payload_size>payload_size-cursor)fail("noncontiguous object payload");
        cursor=add(cursor,o.payload_size);
        const auto deps=slice_length(p,o.dependencies,i);
        if(add(add(o.raw_size,o.payload_size),deps)>memory_limit/2)fail("object memory constraint exceeded");
        for(const auto& ref:o.dependencies)depth[i]=std::max(depth[i],depth[ref.object]+1);
        if(depth[i]>64)fail("object dependency depth constraint exceeded");
        switch(o.kind){
            case ObjectKind::Literal:
                if(!o.dependencies.empty())fail("literal object has dependencies");
                break;
            case ObjectKind::Concat:
                if(o.graph!=kNoGraph||o.payload_size||!o.metadata.empty()||deps!=o.raw_size)
                    fail("invalid concatenation object");
                continue;
            case ObjectKind::Patch:
                if(o.dependencies.empty())fail("patch object missing base");
                break;
            default:fail("unknown object kind");
        }
        if(o.graph>=p.graphs.size()||o.metadata.size()!=p.graphs[o.graph].size())
            fail("invalid object graph or metadata");
    }
    if(cursor!=payload_size)fail("unreferenced payload bytes");
    for(const auto& f:p.files){
        if(f.directory&&(f.size||f.crc||!f.slices.empty()))fail("directory has payload");
        if(slice_length(p,f.slices,p.objects.size())!=f.size)fail("file slice length mismatch");
    }
}
inline Bytes serialize_tables(const Plan& p) {
    Bytes b;
    put_u32(b,count(p.files.size()));
    for(const auto& f:p.files){
        put_text(b,f.path);put_u8(b,f.directory?1:0);put_u64(b,f.size);put_u64(b,f.mtime_ms);
        put_u32(b,f.crc);put_u32(b,count(f.slices.size()));
        for(const auto& s:f.slices)put_slice(b,s);
    }
    put_u32(b,count(p.objects.size()));
    for(const auto& o:p.objects){
        put_u8(b,static_cast<std::uint8_t>(o.kind));put_u64(b,o.raw_size);put_u32(b,o.crc);
        put_u32(b,o.graph);put_u64(b,o.payload_offset);put_u64(b,o.payload_size);
        put_u32(b,count(o.metadata.size()));for(const auto& meta:o.metadata)put_bytes32(b,meta);
        put_u32(b,count(o.dependencies.size()));for(const auto& dep:o.dependencies)put_slice(b,dep);
    }
    put_u32(b,count(p.graphs.size()));
    for(const auto& g:p.graphs){
        put_u32(b,count(g.size()));
        for(const auto& node:g){
            put_text(b,node.codec);put_u32(b,count(node.params.values().size()));
            for(const auto& [k,v]:node.params.values()){put_text(b,k);put_text(b,v);}
        }
    }
    const auto index=path_index(p);put_u32(b,count(index.size()));
    for(auto id:index)put_u32(b,id);
    return b;
}
inline Plan read_tables(ByteView data,std::uint64_t memory_limit) {
    Reader r(data);Plan p;
    // Charge both the input table and copied strings/blobs conservatively, then
    // each native vector/map allocation before reserve. No count is trusted.
    std::uint64_t charged=mul(2,data.size());
    const auto charge=[&](std::uint64_t n){
        charged=add(charged,n);if(charged>memory_limit/2)fail("native archive table memory limit exceeded");
    };
    charge(0);
    const auto reserve_check=[&](std::uint32_t n,std::size_t min_wire,std::size_t native){
        if(n>r.remaining()/min_wire)fail("table count exceeds bounds");
        charge(mul(n,native));
    };
    const auto slices=[&](){
        const auto n=r.u32();reserve_check(n,20,sizeof(Slice));
        std::vector<Slice> result;result.reserve(n);
        for(std::uint32_t i=0;i<n;++i)result.push_back(get_slice(r));
        return result;
    };
    auto n=r.u32();reserve_check(n,29,sizeof(File));p.files.reserve(n);
    while(n--){
        File f;f.path=get_text(r);const auto kind=r.u8();if(kind>1)fail("unknown file kind");f.directory=kind!=0;
        f.size=r.u64();f.mtime_ms=r.u64();f.crc=r.u32();f.slices=slices();p.files.push_back(std::move(f));
    }
    n=r.u32();reserve_check(n,41,sizeof(Object));p.objects.reserve(n);
    while(n--){
        Object o;o.kind=static_cast<ObjectKind>(r.u8());o.raw_size=r.u64();o.crc=r.u32();o.graph=r.u32();
        o.payload_offset=r.u64();o.payload_size=r.u64();
        auto m=r.u32();reserve_check(m,4,sizeof(Bytes));o.metadata.reserve(m);
        while(m--){auto s=r.bytes(r.u32());o.metadata.emplace_back(s.begin(),s.end());}
        o.dependencies=slices();p.objects.push_back(std::move(o));
    }
    n=r.u32();reserve_check(n,4,sizeof(GraphChain));p.graphs.reserve(n);
    while(n--){
        GraphChain g;auto m=r.u32();reserve_check(m,8,sizeof(GraphNode));g.reserve(m);
        while(m--){
            auto codec=get_text(r);auto k=r.u32();reserve_check(k,8,sizeof(std::pair<std::string,std::string>)+64);
            std::map<std::string,std::string> params;
            while(k--){auto key=get_text(r);auto value=get_text(r);if(!params.emplace(std::move(key),std::move(value)).second)fail("duplicate codec parameter");}
            g.emplace_back(std::move(codec),CodecParams(std::move(params)));
        }
        p.graphs.push_back(std::move(g));
    }
    charge(mul(4,p.files.size()));const auto index=path_index(p);n=r.u32();
    if(n!=index.size()||n>r.remaining()/4)fail("archive index count mismatch");
    for(auto id:index)if(r.u32()!=id)fail("archive index mismatch");
    r.expect_end();return p;
}
inline void write_bytes(std::ostream& out,ByteView b) {
    if(!b.empty())out.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));
    if(!out)fail("object archive write failed");
}
inline Bytes read_bytes(std::istream& in,std::uint64_t n) {
    Bytes b(native_size(n));
    if(n)in.read(reinterpret_cast<char*>(b.data()),static_cast<std::streamsize>(b.size()));
    if(!in)fail("object archive read failed");
    return b;
}
inline void seek(std::istream& in,std::uint64_t offset) {
    if(offset>static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max()))fail("archive offset too large");
    in.clear();in.seekg(static_cast<std::streamoff>(offset));if(!in)fail("archive seek failed");
}
inline constexpr std::array<std::uint8_t,8> kMagic={'A','C','P','9','O','B','J','!'};
inline fs::path temporary_sibling(const fs::path& path) {
    auto candidate=path;
    candidate+=path_from_utf8(".object-part-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if(fs::exists(candidate))fail("archive temporary path exists");
    return candidate;
}
struct PreparedWire {
    Bytes header,tables;
    std::uint64_t size=0;
};
inline PreparedWire prepare_wire(const Plan& p,std::uint64_t payload,std::uint64_t memory_limit) {
    validate(p,payload,memory_limit);
    const auto size=archive_bytes(p,payload);
    const auto table_size=size-payload-kHeaderBytes-4;
    std::uint64_t charged=mul(2,table_size);
    charged=add(charged,mul(p.files.size(),sizeof(File)+4));
    charged=add(charged,mul(p.objects.size(),sizeof(Object)));
    charged=add(charged,mul(p.graphs.size(),sizeof(GraphChain)));
    for(const auto& f:p.files)charged=add(charged,mul(f.slices.size(),sizeof(Slice)));
    for(const auto& o:p.objects){
        charged=add(charged,mul(o.dependencies.size(),sizeof(Slice)));
        charged=add(charged,mul(o.metadata.size(),sizeof(Bytes)));
    }
    for(const auto& g:p.graphs){
        charged=add(charged,mul(g.size(),sizeof(GraphNode)));
        for(const auto& node:g)charged=add(charged,mul(node.params.values().size(),sizeof(std::pair<std::string,std::string>)+64));
    }
    if(charged>memory_limit/2)fail("archive metadata exceeds memory limit");
    auto tables=serialize_tables(p);
    if(add(add(kHeaderBytes,payload),add(tables.size(),4))!=size)fail("archive exact cost mismatch");
    Bytes h(kMagic.begin(),kMagic.end());put_u32(h,kVersion);put_u32(h,0);
    put_u64(h,payload);put_u64(h,tables.size());put_u64(h,size);put_u32(h,crc32c(tables));
    h.resize(kHeaderBytes-4);put_u32(h,crc32c(h));
    return {std::move(h),std::move(tables),size};
}
inline void write(const fs::path& output,const fs::path& staged_payload,const Plan& p,
                  bool overwrite=false,Deadline deadline=Deadline::max(),std::uint64_t memory_limit=kDefaultMemory) {
    if(!overwrite&&fs::exists(output))fail("archive already exists");
    const auto payload=fs::file_size(staged_payload);
    const auto wire=prepare_wire(p,payload,memory_limit);
    const auto& h=wire.header;const auto& tables=wire.tables;
    const auto tmp=temporary_sibling(output);
    try {
        std::ifstream in(staged_payload,std::ios::binary);std::ofstream out(tmp,std::ios::binary|std::ios::trunc);
        if(!in||!out)fail("archive staging open failed");
        write_bytes(out,h);auto checksum=crc32c(h);
        std::uint64_t remaining=payload;
        while(remaining){
            if(std::chrono::steady_clock::now()>=deadline)fail("archive deadline exceeded");
            auto b=read_bytes(in,std::min<std::uint64_t>(remaining,1u<<20));
            write_bytes(out,b);checksum=crc32c_update(checksum,b);remaining-=b.size();
        }
        if(in.peek()!=EOF)fail("payload staging changed");
        write_bytes(out,tables);checksum=crc32c_update(checksum,tables);
        Bytes footer;put_u32(footer,checksum);write_bytes(out,footer);
        out.flush();if(!out)fail("archive flush failed");out.close();if(!out)fail("archive close failed");
        if(std::chrono::steady_clock::now()>=deadline)fail("archive deadline exceeded");
        publish_file(tmp,output,overwrite);
    }catch(...){std::error_code ec;fs::remove(tmp,ec);throw;}
}
// The only caller of extents is the verified encoder/optimizer: source paths
// are never deserialized from an archive or treated as a filesystem reference
// in the published format. CRC binds the exact previously verified payload.
struct PayloadExtent {
    fs::path source;
    std::uint64_t offset=0,length=0;
    std::uint32_t crc=0;
};
inline void write_extents(const fs::path& output,const std::vector<PayloadExtent>& extents,const Plan& p,
                          bool overwrite=false,Deadline deadline=Deadline::max(),
                          std::uint64_t memory_limit=kDefaultMemory) {
    if(!overwrite&&fs::exists(output))fail("archive already exists");
    if(extents.size()!=p.objects.size())fail("object payload extent count mismatch");
    const auto time_check=[&](){
        if(std::chrono::steady_clock::now()>=deadline)fail("archive deadline exceeded");
    };
    struct Source {
        struct Range {std::uint64_t start,end;};
        std::uint64_t size=0,tick=0;
        std::vector<Range> ranges;
        std::ifstream stream;
        fs::path canonical;
    };
    std::map<fs::path,Source> sources;
    std::vector<Source*> resolved;
    const auto max_index=memory_limit/8;
    std::uint64_t index_charge=mul(extents.size(),sizeof(Source*)+sizeof(Source::Range));
    if(index_charge>max_index)fail("payload extent index memory limit exceeded");
    resolved.reserve(extents.size());
    std::uint64_t payload=0;
    for(std::size_t i=0;i<extents.size();++i){
        time_check();
        const auto& e=extents[i];const auto& o=p.objects[i];
        if(e.length!=o.payload_size||o.payload_offset!=payload)fail("object payload extent length/offset mismatch");
        payload=add(payload,e.length);
        if(!e.length){
            if(e.crc!=0)fail("empty payload extent checksum mismatch");
            resolved.push_back(nullptr);continue;
        }
        if(e.source.empty()||!fs::is_regular_file(fs::symlink_status(e.source)))
            fail("payload extent source is not a regular verified file");
#ifdef _WIN32
        const auto attrs=GetFileAttributesW(e.source.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES||(attrs&FILE_ATTRIBUTE_REPARSE_POINT))
            fail("payload extent source is a reparse point or unavailable");
#endif
        // Canonicalize to one source key for overlap checks and opening.
        const auto canonical=fs::canonical(e.source);
        auto found=sources.find(canonical);
        if(found==sources.end()){
            index_charge=add(index_charge,sizeof(Source)+128+mul(canonical.native().size(),sizeof(fs::path::value_type)*2));
            if(index_charge>max_index)fail("payload source index memory limit exceeded");
            auto [it,inserted]=sources.try_emplace(canonical);
            (void)inserted;found=it;
            found->second.canonical=canonical;found->second.size=fs::file_size(canonical);
        }
        auto& src=found->second;
        if(e.offset>src.size||e.length>src.size-e.offset)
            fail("payload extent source range out of bounds");
        src.ranges.push_back({e.offset,add(e.offset,e.length)});
        resolved.push_back(&src);
    }
    for(auto& [path,src]:sources){
        (void)path;
        std::sort(src.ranges.begin(),src.ranges.end(),[](const auto& a,const auto& b){return a.start<b.start;});
        std::uint64_t prior=0;
        for(const auto& r:src.ranges){
            if(r.start<prior)fail("overlapping payload extents in source");
            prior=r.end;
        }
    }
    const auto wire=prepare_wire(p,payload,memory_limit);
    const auto tmp=temporary_sibling(output);
    try{
        std::ofstream out(tmp,std::ios::binary|std::ios::trunc);
        if(!out)fail("archive extent staging open failed");
        write_bytes(out,wire.header);auto checksum=crc32c(wire.header);
        std::uint64_t tick=0;std::vector<Source*> opened;
        constexpr std::size_t kMaxSourceHandles=8;
        auto get_source=[&](Source& src)->std::ifstream&{
            src.tick=++tick;
            if(src.stream.is_open())return src.stream;
            if(opened.size()>=kMaxSourceHandles){
                auto victim=std::min_element(opened.begin(),opened.end(),[](const Source* a,const Source* b){return a->tick<b->tick;});
                (*victim)->stream.close();opened.erase(victim);
            }
            // Re-check source size on reopening. Same-size changes are
            // detected by each exact, encoder-provided expected CRC.
            if(!fs::is_regular_file(fs::symlink_status(src.canonical))||
               fs::file_size(src.canonical)!=src.size)fail("payload extent source changed");
            src.stream.clear();src.stream.open(src.canonical,std::ios::binary);
            if(!src.stream)fail("payload extent source open failed");
            opened.push_back(&src);return src.stream;
        };
        const auto buffer_limit=std::max<std::uint64_t>(1,std::min<std::uint64_t>(1u<<20,memory_limit/16));
        for(std::size_t i=0;i<extents.size();++i){
            time_check();
            const auto& e=extents[i];if(!e.length)continue;
            auto& in=get_source(*resolved[i]);seek(in,e.offset);
            std::uint64_t remaining=e.length;std::uint32_t extent_crc=0;
            while(remaining){
                time_check();
                auto b=read_bytes(in,std::min(remaining,buffer_limit));
                extent_crc=crc32c_update(extent_crc,b);
                write_bytes(out,b);checksum=crc32c_update(checksum,b);remaining-=b.size();
            }
            if(extent_crc!=e.crc)fail("verified payload extent CRC mismatch");
        }
        for(auto* src:opened)src->stream.close();
        write_bytes(out,wire.tables);checksum=crc32c_update(checksum,wire.tables);
        Bytes footer;put_u32(footer,checksum);write_bytes(out,footer);
        out.flush();if(!out)fail("archive extent flush failed");
        out.close();if(!out)fail("archive extent close failed");
        // Verify the actual finished temporary wire before publication. This
        // is a read-only checksum pass; no duplicate payload staging occurs.
        // The encoder separately guarantees the decoded object's raw CRC.
        if(fs::file_size(tmp)!=wire.size)fail("archive extent wire size mismatch");
        {
            std::ifstream check(tmp,std::ios::binary);if(!check)fail("archive extent readback open failed");
            std::uint64_t remaining=wire.size-4;std::uint32_t readback_crc=0;
            while(remaining){
                time_check();auto b=read_bytes(check,std::min(remaining,buffer_limit));
                readback_crc=crc32c_update(readback_crc,b);remaining-=b.size();
            }
            const auto expected=read_bytes(check,4);Reader r(expected);
            if(r.u32()!=checksum||readback_crc!=checksum||check.peek()!=EOF)
                fail("archive extent readback checksum mismatch");
        }
        time_check();
        publish_file(tmp,output,overwrite);
    }catch(...){
        // Old archive may itself be an extent source. It was never opened for
        // writing, and is not replaced until all checks above have passed.
        std::error_code ec;fs::remove(tmp,ec);throw;
    }
}
inline void reject_links(const fs::path& root,const fs::path& rel) {
    auto p=root;
    for(const auto& c:rel){
        p/=c;
#ifdef _WIN32
        const auto attrs=GetFileAttributesW(p.c_str());
        if(attrs!=INVALID_FILE_ATTRIBUTES&&(attrs&FILE_ATTRIBUTE_REPARSE_POINT))fail("archive refuses reparse point");
#else
        std::error_code ec;if(fs::is_symlink(fs::symlink_status(p,ec)))fail("archive refuses symlink");
#endif
    }
}
class Archive {
public:
    explicit Archive(fs::path path,std::uint64_t memory_limit=kDefaultMemory)
      :path_(std::move(path)),memory_limit_(memory_limit),in_(path_,std::ios::binary) {
        if(!in_||!memory_limit_)fail("archive open failed");
        size_=fs::file_size(path_);
        if(size_<kHeaderBytes+4)fail("truncated object archive");
        auto header=read_bytes(in_,kHeaderBytes);Reader r(header);
        const auto magic=r.bytes(kMagic.size());
        if(!std::equal(magic.begin(),magic.end(),kMagic.begin()))fail("unsupported archive format; unified object archive required");
        if(r.u32()!=kVersion||r.u32()!=0)fail("unsupported object archive version/flags");
        payload_=r.u64();const auto table_size=r.u64();const auto declared=r.u64();const auto table_crc=r.u32();
        r.skip(kHeaderBytes-4-r.pos());if(r.u32()!=crc32c(ByteView(header).first(kHeaderBytes-4)))fail("archive header checksum");
        if(declared!=size_||add(add(kHeaderBytes,payload_),add(table_size,4))!=size_)fail("object archive length mismatch");
        if(table_size>memory_limit_/2)fail("object archive table memory limit exceeded");
        seek(in_,kHeaderBytes+payload_);auto tables=read_bytes(in_,table_size);
        if(crc32c(tables)!=table_crc)fail("archive table checksum");
        plan_=read_tables(tables,memory_limit_);validate(plan_,payload_,memory_limit_);
        if(archive_bytes(plan_,payload_)!=size_)fail("object archive wire cost mismatch");
    }
    const Plan& plan()const{return plan_;}
    std::uint64_t archive_size()const{return size_;}
    std::uint64_t payload_size()const{return payload_;}
    Bytes decode_object(std::uint32_t id){return *decode(id,0);}
    void stream_entry(std::size_t index,const std::function<void(ByteView)>& sink){
        if(index>=plan_.files.size())fail("file index out of range");
        const auto& f=plan_.files[index];std::uint32_t crc=0;
        for(const auto& s:f.slices){
            auto object=decode(s.object,0);
            auto bytes=ByteView(*object).subspan(native_size(s.offset),native_size(s.length));
            crc=crc32c_update(crc,bytes);sink(bytes);
        }
        if(crc!=f.crc)fail("file checksum mismatch: "+f.path);
    }
    Bytes read_entry(std::size_t index){
        if(index>=plan_.files.size()||plan_.files[index].size>memory_limit_/2)fail("file memory limit exceeded; use streaming extract");
        Bytes data;data.reserve(native_size(plan_.files[index].size));
        stream_entry(index,[&](ByteView b){data.insert(data.end(),b.begin(),b.end());});return data;
    }
    bool verify_archive_checksum(){
        seek(in_,0);std::uint64_t remain=size_-4;std::uint32_t crc=0;
        while(remain){auto b=read_bytes(in_,std::min<std::uint64_t>(remain,1u<<20));crc=crc32c_update(crc,b);remain-=b.size();}
        const auto footer=read_bytes(in_,4);Reader r(footer);return r.u32()==crc;
    }
    void verify(){
        if(!verify_archive_checksum())fail("archive checksum mismatch");
        for(std::size_t i=0;i<plan_.objects.size();++i)(void)decode(count(i),0);
        for(std::size_t i=0;i<plan_.files.size();++i)stream_entry(i,[](ByteView){});
    }
    void extract_entry(std::size_t index,const fs::path& root,bool overwrite=false){
        if(index>=plan_.files.size())fail("file index out of range");
        const auto& f=plan_.files[index];const auto rel=safe_relative_path(f.path);const auto target=root/rel;
        fs::create_directories(root);reject_links(root,rel);
        if(f.directory){fs::create_directories(target);return;}
        fs::create_directories(target.parent_path());reject_links(root,rel);
        if(!overwrite&&fs::exists(target))fail("extraction target exists");
        const auto tmp=temporary_sibling(target);
        try {
            std::ofstream out(tmp,std::ios::binary|std::ios::trunc);if(!out)fail("extraction open failed");
            stream_entry(index,[&](ByteView b){write_bytes(out,b);});
            out.flush();if(!out)fail("extraction flush failed");out.close();if(!out)fail("extraction close failed");
            reject_links(root,rel);publish_file(tmp,target,overwrite);
        }catch(...){std::error_code ec;fs::remove(tmp,ec);throw;}
    }
    struct ExtractionStats {
        std::uint64_t objects=0;       // primary object traversal
        std::uint64_t decode_calls=0;  // actual uncached calls, including dependency misses
        std::uint64_t redecode_calls=0;
        std::uint64_t dispatched_slices=0,dispatched_bytes=0;
        std::size_t peak_open_files=0;
    };
    const ExtractionStats& extraction_stats() const{return extraction_stats_;}

    // Full-archive object-first reconstruction. File slice order determines
    // output offsets, not decode order. Every primary object is visited once,
    // and one decoded buffer is scattered to all of its file consumers.
    // A bounded dependency cache handles backward DAG edges. If an adversarial
    // dependency lifetime exceeds the memory budget, an evicted base can be
    // re-decoded; never retain an unbounded raw spill file or hide that work.
    void extract_all(const fs::path& root,bool overwrite=false,int threads=1){
        (void)threads; // one ordered dispatcher; codecs/parallelism are separate
        // Detect non-overwriting collisions and corrupted archive footer before
        // staging. The private staging tree contains only numeric file IDs.
        if(!verify_archive_checksum())fail("archive checksum mismatch");
        fs::create_directories(root);
        for(const auto& f:plan_.files){
            const auto rel=safe_relative_path(f.path);const auto target=root/rel;
            reject_links(root,rel);
            if(fs::exists(target)){
                if(f.directory){if(!fs::is_directory(target))fail("directory target is not a directory");}
                else if(!overwrite||!fs::is_regular_file(target))fail("extraction target exists");
            }
        }
        const auto stage=temporary_sibling(root/".ac-object-extract");
        if(!fs::create_directory(stage))fail("extraction staging directory already exists");
        struct StagingCleanup {
            fs::path path;
            ~StagingCleanup(){std::error_code ec;fs::remove_all(path,ec);}
        } cleanup{stage};
        const auto staging_path=[&](std::size_t id){return stage/path_from_utf8("f-"+std::to_string(id));};
        // At most a small bounded number of OS file handles, regardless of the
        // member count. A file of any size may receive out-of-order writes.
        struct Opened {std::fstream io;std::uint64_t tick=0;};
        std::map<std::size_t,Opened> opened;
        constexpr std::size_t kOpenLimit=32;
        std::uint64_t file_tick=0;
        extraction_stats_={};
        auto close_one=[&](auto it){
            it->second.io.flush();if(!it->second.io)fail("extraction staging flush failed");
            it->second.io.close();if(!it->second.io)fail("extraction staging close failed");
            opened.erase(it);
        };
        auto open_file=[&](std::size_t id)->std::fstream& {
            auto it=opened.find(id);
            if(it!=opened.end()){it->second.tick=++file_tick;return it->second.io;}
            if(opened.size()>=kOpenLimit){
                auto victim=std::min_element(opened.begin(),opened.end(),[](const auto& a,const auto& b){return a.second.tick<b.second.tick;});
                close_one(victim);
            }
            const auto path=staging_path(id);
            if(!fs::exists(path)){
                std::ofstream fresh(path,std::ios::binary|std::ios::trunc);
                if(!fresh)fail("extraction staging create failed");
                fresh.close();if(!fresh)fail("extraction staging close failed");
            }
            auto& slot=opened[id];
            slot.io.open(path,std::ios::binary|std::ios::in|std::ios::out);
            if(!slot.io)fail("extraction staging open failed");
            slot.tick=++file_tick;
            extraction_stats_.peak_open_files=std::max(extraction_stats_.peak_open_files,opened.size());
            return slot.io;
        };
        struct Use {std::uint32_t object,file;std::uint64_t source,length,destination;};
        const auto n=plan_.objects.size();
        // Additional reverse-index working memory is bounded independently.
        // If all uses do not fit in memory, process consecutive object ranges.
        // Each range scans metadata, not file payload. A single huge fanout can
        // be dispatched during one direct metadata scan with no Use buffer.
        std::uint64_t index_cap=memory_limit_/8;
        const auto per_object_index=sizeof(std::uint64_t)+sizeof(std::uint32_t)+sizeof(std::uint8_t);
        const auto minimal=mul(n,per_object_index);
        const bool indexed=minimal<=index_cap;
        std::vector<std::uint64_t> counts;
        if(indexed){counts.resize(n);index_cap-=minimal;}
        scatter_last_use_.clear();scatter_seen_.clear();
        if(indexed){
            scatter_last_use_.resize(n);
            scatter_seen_.resize(n);
            for(std::size_t i=0;i<n;++i)
                for(const auto& s:plan_.objects[i].dependencies)
                    scatter_last_use_[s.object]=std::max(scatter_last_use_[s.object],count(i+1));
        }
        struct ScatterCleanup {
            Archive* self;
            ~ScatterCleanup(){self->scatter_active_=false;self->scatter_last_use_.clear();self->scatter_seen_.clear();self->cache_.clear();self->cache_bytes_=0;}
        } scatter_cleanup{this};
        cache_.clear();cache_bytes_=0;scatter_active_=true;
        // Build the reverse index in bounded batches. The file table remains
        // authoritative; destination offsets are derived from its slice order.
        auto scan=[&](auto collect){
            for(std::size_t i=0;i<plan_.files.size();++i){
                std::uint64_t offset=0;
                for(const auto& s:plan_.files[i].slices){
                    collect(Use{s.object,count(i),s.offset,s.length,offset});
                    offset=add(offset,s.length);
                }
            }
        };
        if(indexed)scan([&](const Use& u){counts[u.object]=add(counts[u.object],1);});
        auto scatter=[&](ByteView object,const Use& u){
            auto& io=open_file(u.file);
            if(u.destination>static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max()))fail("file output offset too large");
            io.clear();io.seekp(static_cast<std::streamoff>(u.destination));
            if(!io)fail("extraction staging seek failed");
            write_bytes(io,object.subspan(native_size(u.source),native_size(u.length)));
            ++extraction_stats_.dispatched_slices;
            extraction_stats_.dispatched_bytes=add(extraction_stats_.dispatched_bytes,u.length);
        };
        auto primary=[&](std::size_t i){
            scatter_current_=count(i);++extraction_stats_.objects;
            // Remove dependency buffers after their final consumer, but keep
            // live future dependencies within the bounded cache.
            if(indexed){
                for(auto it=cache_.begin();it!=cache_.end();){
                    if(scatter_last_use_[it->first]<=i){
                        cache_bytes_-=it->second.data->size();it=cache_.erase(it);
                    } else ++it;
                }
            }
            return decode(count(i),0);
        };
        if(indexed){
            std::size_t begin=0;
            while(begin<n){
                std::size_t end=begin;std::uint64_t uses=0;
                const auto max_uses=index_cap/sizeof(Use);
                while(end<n&&counts[end]<=max_uses-uses){uses+=counts[end];++end;}
                if(end==begin){
                    auto object=primary(begin);
                    scan([&](const Use& u){if(u.object==begin)scatter(*object,u);});
                    ++begin;continue;
                }
                std::vector<Use> batch;batch.reserve(native_size(uses));
                scan([&](const Use& u){if(u.object>=begin&&u.object<end)batch.push_back(u);});
                std::sort(batch.begin(),batch.end(),[](const Use& a,const Use& b){
                    if(a.object!=b.object)return a.object<b.object;
                    if(a.file!=b.file)return a.file<b.file;
                    return a.destination<b.destination;
                });
                auto next=batch.begin();
                for(std::size_t i=begin;i<end;++i){
                    auto object=primary(i);
                    while(next!=batch.end()&&next->object==i){scatter(*object,*next);++next;}
                }
                begin=end;
            }
        }else{
            // Very tight memory budget: no reverse-index allocation. Still
            // visit each object once and locate all consumers in the table.
            for(std::size_t i=0;i<n;++i){
                auto object=primary(i);
                scan([&](const Use& u){if(u.object==i)scatter(*object,u);});
            }
        }
        while(!opened.empty())close_one(opened.begin());
        // Every primary object is necessarily first reachable at its own
        // topological ID; uncached calls beyond that count are dependency
        // re-decodes, even when the tight-memory index has no seen vector.
        extraction_stats_.redecode_calls=extraction_stats_.decode_calls-extraction_stats_.objects;
        // Verify the actual staged output. This consumes one sequential pass,
        // not another decode; no second raw copy is written to disk.
        for(std::size_t i=0;i<plan_.files.size();++i){
            const auto& f=plan_.files[i];if(f.directory)continue;
            const auto path=staging_path(i);
            if(!f.size&&!fs::exists(path)){std::ofstream empty(path,std::ios::binary);if(!empty)fail("empty extraction create failed");}
            if(!fs::exists(path)||fs::file_size(path)!=f.size)fail("extracted file size mismatch: "+f.path);
            std::ifstream in(path,std::ios::binary);if(!in)fail("extracted file verification open failed");
            std::uint64_t remain=f.size;std::uint32_t crc=0;
            while(remain){
                auto b=read_bytes(in,std::min<std::uint64_t>(remain,1u<<20));
                crc=crc32c_update(crc,b);remain-=b.size();
            }
            if(crc!=f.crc)fail("extracted file checksum mismatch: "+f.path);
        }
        // All content verified before the first file is published. Each file
        // is atomically moved; an external I/O error during publishing can
        // leave already published valid files, never an unverified partial.
        for(std::size_t i=0;i<plan_.files.size();++i){
            const auto& f=plan_.files[i];const auto rel=safe_relative_path(f.path);const auto target=root/rel;
            reject_links(root,rel);
            if(f.directory){fs::create_directories(target);continue;}
            fs::create_directories(target.parent_path());reject_links(root,rel);
            publish_file(staging_path(i),target,overwrite);
        }
    }
private:
    using Ptr=std::shared_ptr<const Bytes>;
    struct Cache {Ptr data;std::uint64_t tick;};
    fs::path path_;
    std::uint64_t memory_limit_,size_=0,payload_=0,cache_bytes_=0,tick_=0,active_bytes_=0;
    std::ifstream in_;
    Plan plan_;
    std::map<std::uint32_t,Cache> cache_;
    ExtractionStats extraction_stats_;
    bool scatter_active_=false;
    std::uint32_t scatter_current_=0;
    std::vector<std::uint32_t> scatter_last_use_;
    std::vector<std::uint8_t> scatter_seen_;
    void evict(std::uint64_t wanted) {
        const auto cap=memory_limit_/8;
        while(!cache_.empty()&&(wanted>cap||cache_bytes_>cap-wanted)){
            auto it=std::min_element(cache_.begin(),cache_.end(),[](const auto& a,const auto& b){return a.second.tick<b.second.tick;});
            cache_bytes_-=it->second.data->size();cache_.erase(it);
        }
    }
    Ptr decode(std::uint32_t id,std::size_t depth){
        if(id>=plan_.objects.size()||depth>=64)fail("object reference/depth exceeds bounds");
        if(auto it=cache_.find(id);it!=cache_.end()){it->second.tick=++tick_;return it->second.data;}
        if(scatter_active_){
            ++extraction_stats_.decode_calls;
            if(!scatter_seen_.empty()){
                if(scatter_seen_[id])++extraction_stats_.redecode_calls;
                scatter_seen_[id]=1;
            }
        }
        const auto& o=plan_.objects[id];
        const auto base_size=slice_length(plan_,o.dependencies,id);
        // Account conservative explicit buffers; codec internals must also be
        // covered by the process memory cap configured by the CLI.
        const auto active=add(add(o.raw_size,o.payload_size),base_size);
        if(active>memory_limit_/2||active_bytes_>memory_limit_/2-active)
            fail("object decode buffer constraint exceeded");
        struct Reservation {
            std::uint64_t& counter; std::uint64_t value;
            Reservation(std::uint64_t& c,std::uint64_t v):counter(c),value(v){counter+=value;}
            ~Reservation(){counter-=value;}
        } reservation(active_bytes_,active);
        Bytes base;
        if(!o.dependencies.empty()){
            base.reserve(native_size(base_size));
            for(const auto& s:o.dependencies){
                auto dep=decode(s.object,depth+1);
                const auto b=ByteView(*dep).subspan(native_size(s.offset),native_size(s.length));
                base.insert(base.end(),b.begin(),b.end());
            }
        }
        Bytes raw;
        if(o.kind==ObjectKind::Concat)raw=std::move(base);
        else{
            seek(in_,kHeaderBytes+o.payload_offset);auto packed=read_bytes(in_,o.payload_size);
            raw=decode_chain(plan_.graphs[o.graph],packed,o.metadata);
            if(o.kind==ObjectKind::Patch)raw=apply_patch(base,raw,native_size(o.raw_size));
        }
        if(raw.size()!=o.raw_size||crc32c(raw)!=o.crc)fail("object checksum/size mismatch");
        auto ptr=std::make_shared<const Bytes>(std::move(raw));
        const bool retain=!scatter_active_||scatter_last_use_.empty()||scatter_last_use_[id]>scatter_current_;
        if(retain)evict(ptr->size());
        if(retain&&ptr->size()<=memory_limit_/8){cache_bytes_+=ptr->size();cache_.emplace(id,Cache{ptr,++tick_});}
        return ptr;
    }
};
} // namespace ac::object_archive





