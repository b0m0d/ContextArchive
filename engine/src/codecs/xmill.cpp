// XMill-style XML container: tag-path grouped text columns + structure stream.
//
// This is a first, byte-exact XMill-style organization (not a full bytecode
// XMill): a small XML tokenizer walks the block, keeps all markup (tags,
// attributes, comments, declarations) in a structure stream with text
// placeholders, groups text runs by the full enclosing element path, and
// stores paths + (path id, length) control + columns.  The self-describing
// container is then compressed by WRT/LZMA2; the mature caller still compares
// whole-block bytes.  Attribute values remain inline in the structure stream
// in this version; text path grouping is the part being tested.
#include "ac/registry.hpp"
#include "open_structure.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kXmlLimit = std::size_t(128) << 20;
constexpr std::size_t kXmlOutputLimit = std::size_t(128) << 20;

std::size_t find_pat(ByteView s, std::size_t from, std::string_view pat) {
    if (pat.empty()) return from <= s.size() ? from : std::string_view::npos;
    if (from > s.size() || pat.size() > s.size() - from) return std::string_view::npos;
    const std::size_t last = s.size() - pat.size();
    for (std::size_t i = from; i <= last; ++i) {
        if (s[i] == static_cast<uint8_t>(pat[0]) &&
            (pat.size() == 1 || std::memcmp(s.data() + i, pat.data(), pat.size()) == 0))
            return i;
    }
    return std::string_view::npos;
}
std::size_t find_tag_end(ByteView s, std::size_t i, bool lexical_ports=false) {
    if(lexical_ports){
        // In new open-port nodes only: a quoted > is attribute content.
        uint8_t quote=0;
        for(size_t j=i+1;j<s.size();++j){
            if(quote){if(s[j]==quote)quote=0;}
            else if(s[j]==39||s[j]==34)quote=s[j];
            else if(s[j]=='>')return j+1;
        }
        return s.size();
    }
    bool quote = false;
    for (std::size_t j = i + 1; j < s.size(); ++j) {
        if (s[j] == '"') quote = !quote;
        else if (s[j] == '>' && !quote) return j + 1;
    }
    return s.size();
}
ByteView tag_name(ByteView tag) {
    std::size_t j = 1;
    if (j < tag.size() && tag[j] == '/') ++j;
    const std::size_t start = j;
    while (j < tag.size() && !(tag[j] == ' ' || tag[j] == '\t' || tag[j] == '\n' ||
                               tag[j] == '\r' || tag[j] == '/' || tag[j] == '>'))
        ++j;
    return tag.subspan(start, j - start);
}

class XmillCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "xmill.v1";
        d.name = "XML tag-path text columns (XMill-style)";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description =
            "按 XML 元素路径把正文分组为列，所有标签/属性/注释保留在结构流中，文本位置用转义标记；"
            "路径、控制与列组成自描述容器，随后 WRT/LZMA2。当前属性值仍留在结构流，属 XMill 式第一版。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        return parts(input,nullptr);
    }
    EncodeResult parts(ByteView input, openstruct::Cuts* cuts, std::vector<Bytes>* fields=nullptr) {

        if (input.empty() || input.size() > kXmlLimit) fail("xmill 输入大小无效");
        // A markup container over plain text with no tag has no structural
        // work to do; rejecting it prevents a header-only wrap from looking
        // like a real preprocessing win (same false-hit class as empty BCJ).
        if (std::find(input.begin(), input.end(), static_cast<uint8_t>('<')) == input.end() ||
            std::search(input.begin(), input.end(), "</", "</" + 2) == input.end())
            fail("xmill 输入不含成对标记");
        std::vector<std::string> paths;
        std::vector<Bytes> columns;
        std::unordered_map<std::string, std::uint32_t> path_ids;
        Bytes structure;
        Bytes control;
        structure.reserve(input.size() / 2 + 64);
        control.reserve(input.size() / 16 + 64);
        std::vector<ByteView> stack;
        std::uint64_t ntext = 0;
        size_t path_bytes=0;const bool bounded=cuts||fields;
        const std::size_t n = input.size();
        std::size_t i = 0;
        while (i < n) {
            if (input[i] != '<') {
                std::size_t j = i;
                while (j < n && input[j] != '<') ++j;
                const ByteView text = input.subspan(i, j - i);
                if (!text.empty()) {
                    std::string path;
                    for (std::size_t k = 0; k < stack.size(); ++k) {
                        if(bounded&&(stack[k].size()>4096-path.size()||path.size()+stack[k].size()+(k?1:0)>4096))fail("xml ports: path length");
                        if (k) path.push_back('/');
                        path.append(reinterpret_cast<const char*>(stack[k].data()), stack[k].size());
                    }
                    auto it = path_ids.find(path);
                    std::uint32_t pid = 0;
                    if (it == path_ids.end()) {
                        if (paths.size() >= 65536) fail("xmill 路径过多");
                        if(bounded){if(paths.size()>=openstruct::maxparts||path.size()>(32u<<20)-path_bytes)fail("xml ports: dictionary cap");path_bytes+=path.size();}
                        pid = static_cast<std::uint32_t>(paths.size());
                        path_ids.emplace(path, pid);
                        paths.push_back(path);
                        columns.emplace_back();
                    } else {
                        pid = it->second;
                    }
                    columns[pid].insert(columns[pid].end(), text.begin(), text.end());
                    put_varint(control, pid);
                    put_varint(control, text.size());
                    structure.push_back(0);
                    structure.push_back(1);
                    ++ntext;
                    if(bounded&&ntext>openstruct::maxitems)fail("xml ports: text cap");
                }
                i = j;
                continue;
            }
            // Markup token.
            ByteView tag;
            if (n - i >= 4 && input[i + 1] == '!' && input[i + 2] == '-' && input[i + 3] == '-') {
                const std::size_t e = find_pat(input, i + 4, "-->");
                tag = input.subspan(i, (e == std::string_view::npos ? n : e + 3) - i);
            } else if (n - i >= 9 && std::memcmp(input.data() + i, "<![CDATA[", 9) == 0) {
                const std::size_t e = find_pat(input, i + 9, "]]>");
                tag = input.subspan(i, (e == std::string_view::npos ? n : e + 3) - i);
            } else if (n - i >= 2 && input[i + 1] == '?') {
                const std::size_t e = find_pat(input, i + 2, "?>");
                tag = input.subspan(i, (e == std::string_view::npos ? n : e + 2) - i);
            } else if (n - i >= 2 && input[i + 1] == '!') {
                const std::size_t e = find_pat(input, i + 2, ">");
                tag = input.subspan(i, (e == std::string_view::npos ? n : e + 1) - i);
            } else {
                const std::size_t e = find_tag_end(input, i, cuts||fields);
                tag = input.subspan(i, e - i);
                const ByteView name = tag_name(tag);
                const bool closing = tag.size() >= 2 && tag[1] == '/';
                const bool self_closing = tag.size() >= 2 && tag[tag.size() - 2] == '/';
                if (closing) {
                    if (!stack.empty()) {
                        if (stack.back().size() == name.size() &&
                            std::memcmp(stack.back().data(), name.data(), name.size()) == 0) {
                            stack.pop_back();
                        } else {
                            for (std::size_t k = stack.size(); k > 0; --k) {
                                if (stack[k - 1].size() == name.size() &&
                                    std::memcmp(stack[k - 1].data(), name.data(), name.size()) == 0) {
                                    stack.resize(k - 1);
                                    break;
                                }
                            }
                        }
                    }
                } else if (!self_closing) {
                    if(bounded&&stack.size()>=128)fail("xml ports: nesting cap");
                    stack.push_back(name);
                }
            }
            for (const uint8_t c : tag) {
                if (c == 0) structure.push_back(0);
                structure.push_back(c);
            }
            i += tag.size();
            if (tag.empty()) break;
            if (structure.size() > kXmlOutputLimit) fail("xmill 结构流超过限制");
        }
        if((cuts||fields)&&ntext>openstruct::maxitems)fail("xml ports: item cap");
        if(fields){
            // Schema first, markup second, then path ids and lengths. Keep
            // the largest paths independent; sparse paths share the tail.
            auto& f=*fields;
            const size_t nports=f.size();
            if(nports<5||nports>8||!ntext||paths.size()>openstruct::maxparts)
                fail("xmlfields1: unsupported structure");
            auto& schema=f[0];put_varint(schema,input.size());put_varint(schema,paths.size());
            std::vector<size_t> order(paths.size()), lane(paths.size(),nports-1);
            for(size_t j=0;j<paths.size();++j)order[j]=j;
            std::stable_sort(order.begin(),order.end(),[&](auto a,auto b){return columns[a].size()>columns[b].size();});
            for(size_t j=0;j<std::min(nports-5,order.size());++j)lane[order[j]]=4+j;
            for(size_t i=0;i<paths.size();++i){
                put_varint(schema,paths[i].size());schema.insert(schema.end(),paths[i].begin(),paths[i].end());
                put_varint(schema,columns[i].size());schema.push_back(static_cast<uint8_t>(lane[i]));
                f[lane[i]].insert(f[lane[i]].end(),columns[i].begin(),columns[i].end());
            }
            put_varint(schema,ntext);f[1]=std::move(structure);Reader ctrl(control);
            for(size_t i=0;i<ntext;++i){put_varint(f[2],ctrl.varint());put_varint(f[3],ctrl.varint());}
            ctrl.expect_end();size_t total=0;
            for(const auto& port:f){if(port.size()>kXmlOutputLimit-total)fail("xmlfields1: size limit");total+=port.size();}
            return {};
        }
        // Container: paths; ntext; structure length+bytes; control; columns.
        Bytes out;
        put_varint(out, paths.size());
        for (const auto& p : paths) {
            put_varint(out, p.size());
            out.insert(out.end(), p.begin(), p.end());
        }
        put_varint(out, ntext);
        put_varint(out, structure.size());
        out.insert(out.end(), structure.begin(), structure.end());
        if(cuts) cuts->end(out.size(),openstruct::Role::Schema);
        out.insert(out.end(), control.begin(), control.end());
        if(cuts) cuts->end(out.size(),openstruct::Role::Order);
        for (const auto& col : columns) {
            out.insert(out.end(), col.begin(), col.end());
            if(cuts) cuts->end(out.size(),openstruct::Role::Value);
        }
        if (out.size() > kXmlOutputLimit) fail("xmill 输出超过限制");
        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {return unpack(input,0);}
    DecodeResult unpack(ByteView input,size_t expected) {
        Reader r(input);
        const auto npaths = r.varint();
        if (npaths > 65536) fail("xmill 路径数无效");
        if(expected&&npaths>openstruct::maxparts)fail("xml ports: path cap");
        std::vector<Bytes> paths;
        paths.reserve(static_cast<std::size_t>(npaths));
        for (std::uint64_t i = 0; i < npaths; ++i) {
            const auto len = r.varint();
            if (len > kXmlLimit) fail("xmill 路径过长");
            const auto v = r.bytes(static_cast<std::size_t>(len));
            paths.emplace_back(v.begin(), v.end());
        }
        const auto ntext = r.varint();
        if (ntext > kXmlLimit) fail("xmill 文本段数无效");
        const auto slen = r.varint();
        if (slen > kXmlOutputLimit) fail("xmill 结构流过长");
        const auto structure = r.bytes(static_cast<std::size_t>(slen));

        if(expected&&(ntext>openstruct::maxitems||ntext>expected||ntext>structure.size()/2||ntext>r.remaining()/2))fail("xml ports: control cap");
        struct Spec { std::uint32_t pid; std::uint64_t len; };
        std::vector<Spec> specs;
        specs.reserve(static_cast<std::size_t>(ntext));
        std::vector<std::uint64_t> col_total(static_cast<std::size_t>(npaths), 0);
        for (std::uint64_t i = 0; i < ntext; ++i) {
            const auto pid = r.varint();
            const auto len = r.varint();
            if (pid >= npaths || len > kXmlOutputLimit) fail("xmill 控制无效");
            if (col_total[static_cast<std::size_t>(pid)] > kXmlOutputLimit - len) fail("xmill 列过长");
            col_total[static_cast<std::size_t>(pid)] += len;
            specs.push_back({static_cast<std::uint32_t>(pid), len});
        }
        std::vector<ByteView> cols;
        cols.reserve(static_cast<std::size_t>(npaths));
        std::uint64_t total = 0;
        for (const auto& t : col_total) {
            if (t > kXmlOutputLimit || total + t > kXmlOutputLimit) fail("xmill 列总长无效");
            cols.push_back(r.bytes(static_cast<std::size_t>(t)));
            total += t;
        }
        r.expect_end();

        std::vector<std::uint64_t> off(static_cast<std::size_t>(npaths), 0);
        std::size_t spec_at = 0;
        Bytes out;
        out.reserve(expected?expected:input.size());
        std::size_t i = 0;
        while (i < structure.size()) {
            const std::uint8_t c = structure[i];
            if (c != 0) {
                if(expected&&out.size()>=expected)fail("xml ports: markup overflow");
                out.push_back(c);
                ++i;
                continue;
            }
            if (i + 1 >= structure.size()) fail("xmill 转义截断");
            const std::uint8_t t = structure[i + 1];
            if (t == 0) {
                if(expected&&out.size()>=expected)fail("xml ports: markup overflow");
                out.push_back(0);
                i += 2;
                continue;
            }
            if (t != 1) fail("xmill 转义标记无效");
            if (spec_at >= specs.size()) fail("xmill 文本段不足");
            const auto& spec = specs[spec_at++];
            const std::size_t pid = spec.pid;
            if (off[pid] + spec.len > cols[pid].size()) fail("xmill 列越界");
            if(expected&&spec.len>expected-out.size())fail("xml ports: text overflow");
            const auto v = cols[pid].subspan(static_cast<std::size_t>(off[pid]),
                                             static_cast<std::size_t>(spec.len));
            out.insert(out.end(), v.begin(), v.end());
            off[pid] += spec.len;
            i += 2;
            if (out.size() > kXmlOutputLimit) fail("xmill 解码输出超过限制");
        }
        if (spec_at != specs.size()) fail("xmill 文本段未用尽");
        for (std::size_t p = 0; p < cols.size(); ++p)
            if (off[p] != cols[p].size()) fail("xmill 列未用尽");
        if(expected&&out.size()!=expected)fail("xml ports: restored size");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

Bytes openstruct::xml_payload(ByteView in,Cuts& cuts){return XmillCodec{}.parts(in,&cuts).data;}
Bytes openstruct::xml_inverse(ByteView in,size_t expected){return XmillCodec{}.unpack(in,expected).data;}

std::vector<Bytes> openstruct::xml_field_split(ByteView in,size_t width){
    if(width<5||width>8)fail("xmlfields1: invalid arity");
    std::vector<Bytes> ports(width);XmillCodec{}.parts(in,nullptr,&ports);return ports;
}
// Derive the exact field view from the already-tokenized parser payload.
// The compact legacy payload retains path dictionary, structure, controls
// and individual path lengths; no XML lexing, path stack or string hashing.
// Only called on an in-process freshly encoded payload, but still bounds
// every span. Never used as an archive decoder.
std::vector<Bytes> openstruct::xml_fields_from_payload(ByteView packed,size_t raw,size_t width){
    if(width<5||width>8)fail("xml field cache: arity");
    Reader r(packed);auto np=r.varint();
    if(!np||np>maxparts||np>r.remaining())fail("xml field cache: paths");
    std::vector<ByteView> paths;std::vector<size_t> totals(size_t(np),0);
    for(size_t i=0;i<np;++i){
        const auto n=r.varint();if(n>r.remaining())fail("xml field cache: path");
        paths.push_back(r.bytes(size_t(n)));
    }
    const auto count=r.varint(),slen=r.varint();
    if(!count||count>maxitems||slen>r.remaining())fail("xml field cache: structure");
    const auto markup=r.bytes(size_t(slen));std::vector<Bytes> f(width);
    f[1].assign(markup.begin(),markup.end());
    for(size_t i=0;i<count;++i){
        const auto id=r.varint(),len=r.varint();
        if(id>=np||len>limit-totals[size_t(id)])fail("xml field cache: token");
        totals[size_t(id)]+=size_t(len);put_varint(f[2],id);put_varint(f[3],len);
    }
    std::vector<size_t> order(size_t(np),0),lane(size_t(np),width-1);
    for(size_t i=0;i<np;++i)order[i]=i;
    std::stable_sort(order.begin(),order.end(),[&](size_t a,size_t b){return totals[a]>totals[b];});
    for(size_t i=0;i<std::min(width-5,order.size());++i)lane[order[i]]=4+i;
    auto& schema=f[0];put_varint(schema,raw);put_varint(schema,np);
    for(size_t i=0;i<np;++i){
        auto path=paths[i];put_varint(schema,path.size());schema.insert(schema.end(),path.begin(),path.end());
        put_varint(schema,totals[i]);schema.push_back(uint8_t(lane[i]));
        if(totals[i]>r.remaining())fail("xml field cache: column");
        auto col=r.bytes(totals[i]);f[lane[i]].insert(f[lane[i]].end(),col.begin(),col.end());
    }
    put_varint(schema,count);r.expect_end();size_t total=0;
    for(auto& port:f){if(port.size()>limit-total)fail("xml field cache: port cap");total+=port.size();}
    return f;
}
Bytes openstruct::xml_field_restore(const std::vector<Bytes>& f){
    if(f.size()<5||f.size()>8)fail("xmlfields1: invalid arity");
    size_t aggregate=0;
    for(const auto& p:f){if(p.size()>limit-aggregate)fail("xmlfields1: total size");aggregate+=p.size();}
    Reader meta(f[0]),ids(f[2]),lens(f[3]);const auto raw_n=meta.varint(),np=meta.varint();
    if(!raw_n||raw_n>limit||!np||np>maxparts||np>meta.remaining()/3)fail("xmlfields1: invalid schema");
    struct Col{size_t lane,n;};std::vector<Col> cols;std::vector<size_t> consumed(f.size()),tally(size_t(np),0);
    Bytes packed;put_varint(packed,np);
    for(size_t i=0;i<np;++i){
        const auto len=meta.varint();if(len>meta.remaining())fail("xmlfields1: path length");
        const auto path=meta.bytes(size_t(len));put_varint(packed,len);packed.insert(packed.end(),path.begin(),path.end());
        const auto size=meta.varint();const auto lane=meta.u8();
        if(lane<4||lane>=f.size()||size>f[lane].size()-consumed[lane])fail("xmlfields1: column bounds");
        consumed[lane]+=size_t(size);cols.push_back({lane,size_t(size)});
    }
    for(size_t i=4;i<f.size();++i)if(consumed[i]!=f[i].size())fail("xmlfields1: trailing column bytes");
    const auto count=meta.varint();meta.expect_end();
    if(!count||count>maxitems||count>ids.remaining()||count>lens.remaining()||count>f[1].size()/2||count>raw_n)fail("xmlfields1: control size");
    put_varint(packed,count);put_varint(packed,f[1].size());packed.insert(packed.end(),f[1].begin(),f[1].end());
    for(size_t i=0;i<count;++i){
        const auto id=ids.varint(),len=lens.varint();
        if(id>=np||!len||len>cols[size_t(id)].n-tally[size_t(id)])fail("xmlfields1: invalid path token");
        tally[size_t(id)]+=size_t(len);put_varint(packed,id);put_varint(packed,len);
    }
    ids.expect_end();lens.expect_end();std::fill(consumed.begin(),consumed.end(),0);
    for(size_t i=0;i<cols.size();++i){
        auto c=cols[i];if(tally[i]!=c.n)fail("xmlfields1: path total");
        auto start=f[c.lane].begin()+consumed[c.lane];packed.insert(packed.end(),start,start+c.n);consumed[c.lane]+=c.n;
    }
    if(packed.size()>limit)fail("xmlfields1: packed limit");
    auto raw=xml_inverse(packed,size_t(raw_n));if(raw.size()!=raw_n)fail("xmlfields1: restored length");return raw;
}

// Attribute values remain byte-exact, including entities and original
// quote style. Keep an offset/length stream and a pooled lexical value
// stream; unchanged markup and ordinary path columns can share or choose
// separate terminal frames in the enclosing DAG. No XML schema required.
std::vector<Bytes> openstruct::xml_attr_split(ByteView raw,size_t n){
    if(n<7||n>8)fail("xmlattrs1: arity");
    return xml_attrs_from_fields(xml_field_split(raw,n-2),n);
}
std::vector<Bytes> openstruct::xml_attrs_from_fields(std::vector<Bytes> p,size_t n){
    if(n<7||n>8||p.size()!=n-2)fail("xmlattrs1: arity");
    const auto markup=std::move(p[1]);p.resize(n);
    auto& skeleton=p[1];auto& values=p[n-2];auto& order=p[n-1];
    size_t last=0,count=0,i=0;
    while(i<markup.size()){
        if(markup[i]!='<'||i+1>=markup.size()||markup[i+1]=='/') {++i;continue;}
        if(markup[i+1]=='!'||markup[i+1]=='?'){
            std::string_view m=markup[i+1]=='?'?"?>":">";
            if(markup.size()-i>=4&&std::memcmp(markup.data()+i,"<!--",4)==0)m="-->";
            if(markup.size()-i>=9&&std::memcmp(markup.data()+i,"<![CDATA[",9)==0)m="]]>";
            auto k=find_pat(markup,i+2,m);i=k==m.npos?markup.size():k+m.size();continue;
        }
        const auto end=find_tag_end(markup,i,true);
        if(end<=i+1){++i;continue;}
        size_t j=i+1;
        while(j<end){
            if(markup[j++]!='=')continue;
            while(j<end&&(markup[j]==' '||markup[j]=='\t'||markup[j]=='\r'||markup[j]=='\n'))++j;
            if(j==end||(markup[j]!=39&&markup[j]!=34))continue;
            const auto quote=markup[j++];const size_t p0=j;
            while(j<end&&markup[j]!=quote)++j;
            if(j==end)break;
            if(j>p0){
                if(++count>limit/4)fail("xmlattrs1: attribute cap");
                put_varint(order,p0-last);put_varint(order,j-p0);
                skeleton.insert(skeleton.end(),markup.begin()+last,markup.begin()+p0);
                values.insert(values.end(),markup.begin()+p0,markup.begin()+j);last=j;
            }
            ++j;
        }
        i=end;
    }
    if(!count)fail("xmlattrs1: no lexical attribute values");
    skeleton.insert(skeleton.end(),markup.begin()+last,markup.end());
    if(order.size()>limit-markup.size())fail("xmlattrs1: order cap");
    size_t sum=0;for(auto& port:p){if(port.size()>limit-sum)fail("xmlattrs1: total cap");sum+=port.size();}
    return p;
}
Bytes openstruct::xml_attr_restore(const std::vector<Bytes>& p){
    if(p.size()<7||p.size()>8)fail("xmlattrs1: arity");
    size_t sum=0;for(auto& port:p){if(port.size()>limit-sum)fail("xmlattrs1: total cap");sum+=port.size();}
    Reader skeleton(p[1]),values(p[p.size()-2]),order(p.back());
    if(order.eof())fail("xmlattrs1: empty order");
    std::vector<Bytes> base(p.begin(),p.end()-2);auto& markup=base[1];markup.clear();
    while(!order.eof()){
        const auto before=order.varint(),size=order.varint();
        if(before>skeleton.remaining()||!size||size>values.remaining())fail("xmlattrs1: span bounds");
        auto a=skeleton.bytes(size_t(before)),b=values.bytes(size_t(size));
        markup.insert(markup.end(),a.begin(),a.end());markup.insert(markup.end(),b.begin(),b.end());
    }
    values.expect_end();auto tail=skeleton.bytes(skeleton.remaining());markup.insert(markup.end(),tail.begin(),tail.end());
    return xml_field_restore(base);
}
void register_xmill_codec() {
    CodecRegistry::instance().add(std::make_unique<XmillCodec>());
}

} // namespace ac
