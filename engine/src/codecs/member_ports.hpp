#pragma once
#include "container_streams.hpp"
#include <array>

namespace ac::memberports {
// A solid frame stays a single referenceable unit. Only the encoder sees
// the writer's member offsets. The graph carries all lengths in lane 0.
using Boundaries=std::span<const std::pair<std::size_t,std::uint64_t>>;
inline constexpr std::size_t max_members=65536, cap=32u<<20, member_cap=1u<<20;
inline constexpr std::array<std::string_view,11> operations{
    "", "office","pdf","png","jpegscan1","webpriff1","isomedia1",
    "oggpages1","flacframes1","avipackets1","zipdir1"
};
inline unsigned identify(ByteView x) {
    if (x.size()<16) return 0;
    const std::string_view s(reinterpret_cast<const char*>(x.data()),x.size());
    if (s.starts_with("PK\003\004")) return 1;
    if (s.starts_with("%PDF-")) return 2;
    if (s.starts_with("\211PNG\r\n\032\n")) return 3;
    if (s.starts_with("\377\330\377")) return 4;
    if (s.starts_with("RIFF") && s.substr(8,4)=="WEBP") return 5;
    if (s.substr(4,4)=="ftyp" || s.substr(4,4)=="styp") return 6;
    if (s.starts_with("OggS")) return 7;
    if (s.starts_with("fLaC")) return 8;
    if (s.starts_with("RIFF") && s.substr(8,4)=="AVI ") return 9;
    return 0;
}
inline bool promising(ByteView raw,Boundaries members) {
    if (members.size()<2 || members.size()>max_members || raw.size()>cap || raw.size()<4096) return false;
    size_t bytes=0;
    for (size_t i=0;i<members.size();++i) {
        const auto start=members[i].second,end=i+1==members.size()?raw.size():members[i+1].second;
        if (start>=end || end>raw.size() || end-start>member_cap || (!i && start)) return false;
        if (identify(raw.subspan(start,end-start))) bytes+=end-start;
    }
    return bytes>=4096 && bytes*8>=raw.size();
}
inline std::vector<Bytes> split(ByteView raw,Boundaries members) {
    if (!promising(raw,members)) fail("memberports1: no eligible boundaries");
    std::vector<Bytes> v(4);
    auto& map=v[0];
    put_varint(map,raw.size());put_varint(map,members.size());
    size_t opened=0;
    for (size_t i=0;i<members.size();++i) {
        const auto start=members[i].second,end=i+1==members.size()?raw.size():members[i+1].second;
        auto x=raw.subspan(start,end-start);
        unsigned kind=identify(x);
        Bytes syntax,body;
        if (kind) {
            try {
                container::split(operations[kind],x,syntax,body);
            } catch (const Error&) {
                syntax.clear();body.clear();
                if (kind==1) {
                    try { container::split("zipdir1",x,syntax,body);kind=10; }
                    catch (const Error&) { kind=0; }
                } else kind=0;
            }
            if (syntax.size()+body.size()>x.size()+4096) kind=0;
        }
        map.push_back(uint8_t(kind));put_varint(map,x.size());
        if (!kind) {
            v[3].insert(v[3].end(),x.begin(),x.end());
            continue;
        }
        put_varint(map,syntax.size());put_varint(map,body.size());
        v[1].insert(v[1].end(),syntax.begin(),syntax.end());
        v[2].insert(v[2].end(),body.begin(),body.end());
        if (v[1].size()+v[2].size()>cap+(2u<<20)) fail("memberports1: expansion budget");
        ++opened;
    }
    if (!opened) fail("memberports1: no valid containers");
    return v;
}
inline Bytes restore(const std::vector<Bytes>& v) {
    if (v.size()!=4) fail("memberports1: width");
    Reader map(v[0]),syntax(v[1]),body(v[2]),literals(v[3]);
    auto size=map.varint(),count=map.varint();
    if (!size || size>cap || !count || count>max_members || count>map.remaining()/2)
        fail("memberports1: bad extent");
    Bytes out; out.reserve(size);
    for (size_t i=0;i<count;++i) {
        const auto kind=map.u8();
        const auto n=map.varint();
        if (kind>=operations.size() || !n || n>member_cap || n>size-out.size()) fail("memberports1: bad member");
        if (!kind) {
            auto x=literals.bytes(n);out.insert(out.end(),x.begin(),x.end());
        } else {
            const auto a=map.varint(),b=map.varint();
            if (a>n+4096 || b>n+4096-a) fail("memberports1: bad split sizes");
            auto x=container::restore(operations[kind],syntax.bytes(a),body.bytes(b));
            if (x.size()!=n) fail("memberports1: wrong member length");
            out.insert(out.end(),x.begin(),x.end());
        }
    }
    if (out.size()!=size) fail("memberports1: output length");
    map.expect_end();syntax.expect_end();body.expect_end();literals.expect_end();
    return out;
}
} // namespace ac::memberports
