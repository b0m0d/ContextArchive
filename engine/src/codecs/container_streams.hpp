#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <charconv>
#include "mux_packet_ports.hpp"
#include "media_packet_ports.hpp"
#include "webp_riff_ports.hpp"
#include "zip_directory_ports.hpp"
#include "jpeg_scan_ports.hpp"
#include "apng_sequence_ports.hpp"

// Reversible syntax/payload split. Never inflate, render or extract embedded
// members. Exact compressed bytes, offsets, checksums and padding survive.
namespace ac::container {
constexpr size_t limit=64u<<20;
inline bool node(std::string_view s) { return mux_packets::node(s) || media_packets::node(s) || s=="office" || s=="pdf" || s=="png" || s=="webpriff1" || s=="zipdir1" || s=="jpegscan1" || s=="apngseq1"; }
inline std::string detect(ByteView in) {
    if (in.empty()) return {};
    std::string_view s(reinterpret_cast<const char*>(in.data()),in.size());
    if (s.starts_with("PK\003\004")) return "office";
    if (s.starts_with("%PDF-")) return "pdf";
    if (s.starts_with("\211PNG\r\n\032\n")) return "png";
    return {};
}
// Extra parsers are opt-in until whole-archive evidence justifies planner budget.
inline bool matches(std::string_view op,ByteView input) {
    return mux_packets::node(op) ? mux_packets::signature(op,input) : media_packets::node(op) ? media_packets::signature(op,input) : op=="webpriff1" ? webp_ports::signature(input) : op=="jpegscan1" ? jpeg_ports::signature(input) : op=="apngseq1" ? apngseq::signature(input) : detect(input)==op;
}
struct Split {
    ByteView in;
    Bytes& syntax;
    Bytes& payload;
    size_t at=0;
    void span(size_t start,size_t n) {
        if (start<at || start>in.size() || n>in.size()-start) fail("结构流范围无效");
        put_varint(syntax,start-at);
        put_varint(syntax,n);
        syntax.insert(syntax.end(),in.begin()+at,in.begin()+start);
        payload.insert(payload.end(),in.begin()+start,in.begin()+start+n);
        at=start+n;
    }
    uint32_t le(size_t pos) const {
        if (pos>in.size() || in.size()-pos<4) fail("ZIP 字段截断");
        return Reader(in.subspan(pos)).u32();
    }
    uint32_t small(size_t pos) const { return le(pos)&65535; }

    void office(std::string_view s) {
        // Use the central directory, including files with data descriptors.
        // An EOCD signature inside the ZIP comment is data, not a directory.
        // First choose an end record whose declared comment closes at EOF.
        // Standard input only. Old archive recovery only replays lengths; no EOCD parsing.
        size_t e=s.npos;
        if(s.size()>=22) {
            const size_t lo=s.size()>65557 ? s.size()-65557 : 0;
            for(size_t q=s.size()-22;;--q) {
                if(s[q]=='P' && s.compare(q,4,"PK\005\006")==0 &&
                   size_t(in[q+20])+256u*in[q+21]==s.size()-22-q &&
                   le(q+4)==0 && small(q+8)>0 && small(q+8)==small(q+10) &&
                   size_t(le(q+16))<=q && size_t(le(q+12))==q-le(q+16) &&
                   le(q+12)>=46 && le(le(q+16))==0x02014b50) {e=q;break;}
                if(q==lo) break;
            }
        }
        if (e==s.npos || s.size()-e<22 || le(e+4)!=0 ||
            small(e+8)!=small(e+10)) fail("需要完整单卷 ZIP");
        const auto count=small(e+10);
        size_t p=le(e+16);
        if (p>e || le(e+12)!=e-p) fail("ZIP 目录不完整");
        std::vector<std::pair<size_t,size_t>> spans;
        for (unsigned i=0;i<count;++i) {
            if (p>e || e-p<46 || le(p)!=0x02014b50) fail("ZIP 目录项无效");
            const size_t local=le(p+42);
            if (local>e || e-local<30 || le(local)!=0x04034b50) fail("ZIP 本地头无效");
            const size_t start=local+30+small(local+26)+small(local+28);
            size_t size=le(p+20);
            if (start>le(e+16) || size>le(e+16)-start) fail("ZIP 成员越界");
            if (size) spans.emplace_back(start,size);
            p+=46+small(p+28)+small(p+30)+small(p+32);
        }
        if (p!=e) fail("ZIP 中央目录长度异常");
        std::sort(spans.begin(),spans.end());
        for (auto [start,n]:spans) span(start,n);
    }
    void png(std::string_view s) {
        size_t p=8;
        while (s.size()-p>=12) {
            size_t n=0;
            for (unsigned j=0;j<4;++j) n=256*n+in[p+j];
            if (n>s.size()-p-12) fail("PNG 块截断");
            const auto tag=s.substr(p+4,4);
            if (p==8 && (tag!="IHDR" || n!=13)) fail("PNG 文件头无效");
            if (tag=="IDAT" && n) span(p+8,n);
            if (tag=="IEND" && !n) return;
            p+=12+n;
        }
        fail("PNG 缺少结束块");
    }
    void pdf(std::string_view s) {
        size_t p=0;
        while ((p=s.find("stream",p))!=s.npos) {
            const size_t marker=p;
            p+=6;
            if (p==s.size() || (s[p]!='\r' && s[p]!='\n')) continue;
            if (s[p]=='\r') ++p;
            if (p<s.size() && s[p]=='\n') ++p;
            // Use direct /Length only. Keep unresolved references in syntax.
            const auto dict=s.substr(std::max(at,marker>4096 ? marker-4096 : size_t(0)),
                std::min<size_t>(4096,marker-at));
            auto key=dict.rfind("/Length");
            if (key==dict.npos) continue;
            key=dict.find_first_not_of(" \r\n\t",key+7);
            if (key==dict.npos) continue;
            size_t n=0;
            const auto res=std::from_chars(dict.data()+key,dict.data()+dict.size(),n);
            if (res.ec!=std::errc{} || !n || n>s.size()-p) continue;
            const auto end=s.find_first_not_of("\r\n",p+n);
            if (end==s.npos || !s.substr(end).starts_with("endstream")) continue;
            span(p,n);
            p=end+9;
        }
    }
};

inline void split(std::string_view op,ByteView input,Bytes& syntax,Bytes& payload) {
    if(op=="zipdir1"){zipdir_ports::split(input,syntax,payload);return;}
    if(op=="apngseq1"){if(input.size()>limit)fail("apngseq1: input too large");apngseq::split(input,syntax,payload);return;}
    if(op=="jpegscan1"){
        if(input.size()>limit||!jpeg_ports::signature(input))fail("jpegscan1: signature/limit");
        Split parser{input,syntax,payload};
        jpeg_ports::visit(input,[&](size_t at,size_t n){parser.span(at,n);});
        if(payload.empty())fail("jpegscan1: no scan payload");
        parser.span(input.size(),0);
        return;
    }
    if (input.size()>limit || !matches(op,input)) fail("容器签名不匹配或块过大");
    const std::string_view s(reinterpret_cast<const char*>(input.data()),input.size());
    Split parser{input,syntax,payload};
    if(mux_packets::node(op))mux_packets::visit(op,input,[&](size_t p,size_t n){parser.span(p,n);});
    else if(media_packets::node(op))media_packets::visit(op,input,[&](size_t p,size_t n){parser.span(p,n);});
    else if (op=="webpriff1") webp_ports::visit(input,[&](size_t p,size_t n){parser.span(p,n);});
    else if (op=="office") parser.office(s);
    else if (op=="png") parser.png(s);
    else parser.pdf(s);
    if (payload.empty()) fail("没有可拆分的载荷");
    parser.span(input.size(),0);
}

inline Bytes restore(std::string_view op,ByteView syntax,ByteView payload) {
    if(op=="zipdir1")return zipdir_ports::restore(syntax,payload);
    if(op=="apngseq1")return apngseq::restore(syntax,payload);
    Reader s(syntax), p(payload);
    Bytes out;
    for (;;) {
        const auto header=s.varint(), body=s.varint();
        if (header>limit-out.size() || body>limit-out.size()-header) fail("容器恢复长度超限");
        for (auto view:{s.bytes(size_t(header)),p.bytes(size_t(body))})
            out.insert(out.end(),view.begin(),view.end());
        if (!body) break;
    }
    s.expect_end();
    p.expect_end();
    if (!matches(op,out) || payload.empty()) fail("恢复后容器签名错误");
    return out;
}
} // namespace ac::container
