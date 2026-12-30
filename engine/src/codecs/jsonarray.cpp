// Structural adapter: single JSON array of objects -> raw object lines.
//
// A large class of public structured datasets is one JSON array of flat
// records: `[{"a":1,"b":2},{"a":3,"b":4},...]` (compact or pretty one-object-
// per-line).  The existing record/column transforms operate on line-oriented
// records, so such an array reaches only WRT/CM as an opaque blob.  This
// adapter validates one top-level JSON array whose elements are single-line
// JSON objects, stores the exact outer prefix / element separator / suffix in
// metadata, and emits each raw element as one line.  Downstream `recordcols`,
// `jsonorder` or a plain backend can then see real record structure; decode
// reassembles the exact original bytes.  No format/extension/key vocabulary is
// consulted; non-object arrays, multi-line elements, varying separators or
// malformed JSON fail so other candidates remain untouched.
#include "ac/registry.hpp"

#include <cstdint>
#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kArrayLimit = std::size_t(128) << 20;
constexpr std::size_t kArrayOutputLimit = std::size_t(128) << 20;
constexpr std::size_t kArrayMaxRows = 10'000'000;
constexpr std::size_t kMaxSeparatorBytes = 4096;
constexpr unsigned kMaxDepth = 96;
// Raw JSON control bytes 0x1D/0x1E cannot occur unescaped inside valid JSON
// text (strings reject <0x20; outside whitespace only space/tab/CR/LF), so
// they are lossless sentinels for CR/LF inside a pretty-printed object line.
constexpr std::uint8_t kEscCR = 0x1D;
constexpr std::uint8_t kEscLF = 0x1E;

void skip_ws(ByteView s, std::size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

bool scan_string(ByteView s, std::size_t& i) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        const std::uint8_t c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            const std::uint8_t e = s[i++];
            if (e == 'u') {
                if (s.size() - i < 4) return false;
                for (unsigned k = 0; k < 4; ++k) {
                    const std::uint8_t h = s[i + k];
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                          (h >= 'A' && h <= 'F')))
                        return false;
                }
                i += 4;
            } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' &&
                       e != 'n' && e != 'r' && e != 't') {
                return false;
            }
        } else if (c < 0x20) {
            return false;
        }
    }
    return false;
}

bool scan_number(ByteView s, std::size_t& i) {
    if (i >= s.size()) return false;
    if (s[i] == '-') ++i;
    if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    if (i < s.size() && s[i] == '.') {
        ++i;
        if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
        if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    }
    return true;
}

bool scan_value(ByteView s, std::size_t& i, unsigned depth) {
    if (depth > kMaxDepth || i >= s.size()) return false;
    const std::uint8_t c = s[i];
    if (c == '"') return scan_string(s, i);
    if (c == '{') {
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == '}') { ++i; return true; }
        for (;;) {
            if (i >= s.size() || s[i] != '"' || !scan_string(s, i)) return false;
            skip_ws(s, i);
            if (i >= s.size() || s[i] != ':') return false;
            ++i;
            skip_ws(s, i);
            if (!scan_value(s, i, depth + 1)) return false;
            skip_ws(s, i);
            if (i >= s.size()) return false;
            if (s[i] == ',') { ++i; skip_ws(s, i); continue; }
            if (s[i] == '}') { ++i; return true; }
            return false;
        }
    }
    if (c == '[') {
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == ']') { ++i; return true; }
        for (;;) {
            if (!scan_value(s, i, depth + 1)) return false;
            skip_ws(s, i);
            if (i >= s.size()) return false;
            if (s[i] == ',') { ++i; skip_ws(s, i); continue; }
            if (s[i] == ']') { ++i; return true; }
            return false;
        }
    }
    if (c == 't' && s.size() - i >= 4 && std::memcmp(s.data() + i, "true", 4) == 0) { i += 4; return true; }
    if (c == 'f' && s.size() - i >= 5 && std::memcmp(s.data() + i, "false", 5) == 0) { i += 5; return true; }
    if (c == 'n' && s.size() - i >= 4 && std::memcmp(s.data() + i, "null", 4) == 0) { i += 4; return true; }
    if (c == '-' || (c >= '0' && c <= '9')) return scan_number(s, i);
    return false;
}

bool valid_prefix(ByteView p) {
    std::size_t i = 0;
    skip_ws(p, i);
    if (i >= p.size() || p[i] != '[') return false;
    ++i;
    skip_ws(p, i);
    return i == p.size();
}

bool valid_inner(ByteView p) {
    std::size_t i = 0;
    skip_ws(p, i);
    if (i >= p.size() || p[i] != ',') return false;
    ++i;
    skip_ws(p, i);
    return i == p.size();
}

bool valid_suffix(ByteView p) {
    std::size_t i = 0;
    skip_ws(p, i);
    if (i >= p.size() || p[i] != ']') return false;
    ++i;
    skip_ws(p, i);
    return i == p.size();
}

bool same_bytes(ByteView a, ByteView b) {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

bool read_blob(Reader& m, ByteView& out) {
    const std::size_t len = m.varint();
    if (len > kMaxSeparatorBytes) return false;
    out = m.bytes(len);
    return true;
}

class JsonArrayCodec final : public ICodec {
public:
    explicit JsonArrayCodec(bool escape_newlines) : escape_newlines_(escape_newlines) {}

    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = escape_newlines_ ? "jsonarray.v2" : "jsonarray.v1";
        d.name = escape_newlines_
            ? "Pretty JSON object-array unpacking with lossless control-byte line escaping"
            : "JSON object-array unpacking to one raw object per line";
        d.kind = CodecKind::Transform;
        d.version = escape_newlines_ ? 2 : 1;
        d.invertible = true;
        d.params = {};
        d.description = escape_newlines_
            ? "把单个 JSON 对象数组（元素可多行、分隔格式统一）无损拆为每行一个原始对象："
              "元素内部原始 CR/LF 以 0x1D/0x1E 哨兵行内转义，recordcols 处理后再逐字节还原；"
              "保存原始前缀/元素间分隔/后缀。"
            : "把单个 JSON 对象数组（元素须为单行对象、分隔格式统一）无损拆为每行一个原始对象，"
              "供 recordcols/jsonorder 等行结构组件处理；保存原始前缀/元素间分隔/后缀以逐字节还原。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() < 4 || input.size() > kArrayLimit) fail("jsonarray 输入大小无效");
        std::size_t i = 0;
        skip_ws(input, i);
        if (i >= input.size() || input[i] != '[') fail("jsonarray 需要顶层 JSON 数组");
        ++i;
        skip_ws(input, i);
        if (i >= input.size() || input[i] != '{') fail("jsonarray 数组元素需要 JSON 对象");
        const ByteView prefix = input.subspan(0, i);
        if (!valid_prefix(prefix) || prefix.size() > kMaxSeparatorBytes)
            fail("jsonarray 前缀无效或过长");

        std::vector<ByteView> elements;
        ByteView inner{};
        bool have_inner = false;
        ByteView suffix{};
        while (true) {
            if (i >= input.size() || input[i] != '{') fail("jsonarray 数组元素需要 JSON 对象");
            const std::size_t elem_start = i;
            if (!scan_value(input, i, 0)) fail("jsonarray 元素 JSON 无效");
            const ByteView raw = input.subspan(elem_start, i - elem_start);
            if (raw.empty() || raw.front() != '{' || raw.back() != '}')
                fail("jsonarray 元素不是单行 JSON 对象");
            for (std::uint8_t c : raw) {
                if (c == '\n' || c == '\r') {
                    if (!escape_newlines_) fail("jsonarray 元素必须为单行对象");
                }
            }
            elements.push_back(raw);
            if (elements.size() > kArrayMaxRows) fail("jsonarray 行数过多");
            const std::size_t sep_start = i;
            skip_ws(input, i);
            if (i >= input.size()) fail("jsonarray 数组未闭合");
            if (input[i] == ']') {
                suffix = input.subspan(sep_start, input.size() - sep_start);
                if (!valid_suffix(suffix) || suffix.size() > kMaxSeparatorBytes)
                    fail("jsonarray 后缀无效或过长");
                break;
            }
            if (input[i] == ',') {
                ++i;
                skip_ws(input, i);
                const ByteView sep = input.subspan(sep_start, i - sep_start);
                if (!valid_inner(sep) || sep.size() > kMaxSeparatorBytes)
                    fail("jsonarray 元素分隔符无效");
                if (!have_inner) {
                    inner = sep;
                    have_inner = true;
                } else if (!same_bytes(inner, sep)) {
                    fail("jsonarray 元素分隔格式不一致");
                }
                continue;
            }
            fail("jsonarray 数组语法无效");
        }
        if (elements.size() < 2) fail("jsonarray 需要至少两个对象元素");
        if (!have_inner) fail("jsonarray 缺少元素分隔符");

        std::size_t out_bytes = 0;
        for (ByteView e : elements) out_bytes += e.size() + 1;
        if (out_bytes > kArrayOutputLimit) fail("jsonarray 输出超过限制");
        Bytes out;
        out.reserve(out_bytes);
        for (ByteView e : elements) {
            if (escape_newlines_) {
                for (std::uint8_t c : e) {
                    if (c == '\n') out.push_back(kEscLF);
                    else if (c == '\r') out.push_back(kEscCR);
                    else out.push_back(c);
                }
            } else {
                out.insert(out.end(), e.begin(), e.end());
            }
            out.push_back('\n');
        }
        Bytes metadata;
        put_u32(metadata, static_cast<std::uint32_t>(elements.size()));
        for (ByteView v : {prefix, inner, suffix}) {
            put_varint(metadata, v.size());
            metadata.insert(metadata.end(), v.begin(), v.end());
        }
        EncodeResult result;
        result.data = std::move(out);
        result.metadata = std::move(metadata);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader m(metadata);
        const std::uint32_t rows = m.u32();
        if (rows < 2 || rows > kArrayMaxRows) fail("jsonarray 元数据行数无效");
        ByteView prefix{}, inner{}, suffix{};
        if (!read_blob(m, prefix) || !read_blob(m, inner) || !read_blob(m, suffix))
            fail("jsonarray 分隔元数据无效");
        m.expect_end();
        if (!valid_prefix(prefix) || !valid_inner(inner) || !valid_suffix(suffix))
            fail("jsonarray 分隔元数据语法无效");

        Bytes out;
        const std::uint64_t extra = std::uint64_t(inner.size()) * (rows - 1) +
                                    prefix.size() + suffix.size();
        if (extra > kArrayOutputLimit) fail("jsonarray 解码输出超过限制");
        out.reserve(static_cast<std::size_t>(input.size() + extra));
        out.insert(out.end(), prefix.begin(), prefix.end());
        std::size_t pos = 0;
        for (std::uint32_t r = 0; r < rows; ++r) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl >= input.size()) fail("jsonarray 规范行缺少换行");
            const ByteView raw = input.subspan(pos, nl - pos);
            if (raw.size() < 2 || raw.front() != '{' || raw.back() != '}')
                fail("jsonarray 规范元素无效");
            if (r != 0) out.insert(out.end(), inner.begin(), inner.end());
            if (escape_newlines_) {
                for (std::uint8_t c : raw) {
                    if (c == kEscLF) out.push_back('\n');
                    else if (c == kEscCR) out.push_back('\r');
                    else if (c == '\r' || c == '\n') fail("jsonarray 规范元素含非法换行");
                    else out.push_back(c);
                }
            } else {
                for (std::uint8_t c : raw)
                    if (c == '\r') fail("jsonarray 规范元素含非法回车");
                out.insert(out.end(), raw.begin(), raw.end());
            }
            pos = nl + 1;
            if (out.size() > kArrayOutputLimit) fail("jsonarray 解码输出超过限制");
        }
        if (pos != input.size()) fail("jsonarray 规范行有多余字节");
        out.insert(out.end(), suffix.begin(), suffix.end());
        if (out.size() > kArrayOutputLimit) fail("jsonarray 解码输出超过限制");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }

private:
    bool escape_newlines_ = false;
};

} // namespace


// Versioned open JSON representation. Scan values, not lines: quoted punctuation
// and nested braces remain inside their original element. Four lexical classes
// predict a same-class shared prefix; the model is never needed for decode.
namespace openstruct {
namespace {
constexpr size_t jcap=16u<<20,jrows=1u<<20,jblobs=64,jspan=4096;
unsigned klass(uint8_t c){return c=='{'?2:(c=='['?3:(c=='"'?1:0));}
void jblob(Bytes& out,ByteView s){put_varint(out,s.size());out.insert(out.end(),s.begin(),s.end());}
ByteView jread(Reader& in){auto n=in.varint();if(n>jspan)fail("jsonarrayports1: separator too long");return in.bytes(n);}
}
std::vector<Bytes> json_array_split(ByteView b,size_t width){
    if(width!=5||b.empty()||b.size()>jcap)fail("jsonarrayports1: input");
    size_t i=0;skip_ws(b,i);if(i==b.size()||b[i++]!='[')fail("jsonarrayports1: not array");
    skip_ws(b,i);auto prefix=b.first(i);if(prefix.size()>jspan)fail("jsonarrayports1: prefix cap");
    std::vector<Bytes> v(5);std::vector<ByteView> separators;
    std::array<ByteView,4> previous{};ByteView suffix{};unsigned rows=0,sep=0;
    for(;;){
        size_t start=i;
        if(i>=b.size()||!scan_value(b,i,0)||i==start||++rows>jrows)fail("jsonarrayports1: value");
        auto val=b.subspan(start,i-start);unsigned cls=klass(val[0]);auto prev=previous[cls];
        const size_t cap=std::min<size_t>({prev.size(),val.size(),1024});size_t lcp=0;
        while(lcp<cap&&prev[lcp]==val[lcp])++lcp;
        put_varint(v[1],lcp);put_varint(v[1],val.size()-lcp);
        v[2].push_back(uint8_t((sep<<2)|cls));
        auto& parts=v[cls?4:3];parts.insert(parts.end(),val.begin()+lcp,val.end());previous[cls]=val;
        start=i;skip_ws(b,i);
        if(i<b.size()&&b[i]==']'){++i;skip_ws(b,i);if(i!=b.size())fail("jsonarrayports1: trailing bytes");suffix=b.subspan(start);break;}
        if(i>=b.size()||b[i++]!=',')fail("jsonarrayports1: delimiter");
        skip_ws(b,i);auto tag=b.subspan(start,i-start);if(tag.size()>jspan)fail("jsonarrayports1: delimiter cap");
        for(sep=0;sep<separators.size();++sep)if(same_bytes(tag,separators[sep]))break;
        if(sep==separators.size()){if(sep>=jblobs)fail("jsonarrayports1: delimiter variety");separators.push_back(tag);}
    }
    if(rows<2||suffix.size()>jspan)fail("jsonarrayports1: too few elements or suffix limit");
    auto& m=v[0];put_varint(m,b.size());put_varint(m,rows);jblob(m,prefix);jblob(m,suffix);
    put_varint(m,separators.size());for(auto s:separators)jblob(m,s);return v;
}
Bytes json_array_restore(const std::vector<Bytes>& v){
    if(v.size()!=5)fail("jsonarrayports1: arity");Reader m(v[0]),lens(v[1]);auto n=m.varint(),rows=m.varint();
    if(n<4||n>jcap||rows<2||rows>jrows||rows>n||rows!=v[2].size()||rows>lens.remaining()/2)fail("jsonarrayports1: header");
    auto pre=jread(m),tail=jread(m);if(!valid_prefix(pre)||!valid_suffix(tail))fail("jsonarrayports1: enclosure");
    auto count=m.varint();if(!count||count>jblobs)fail("jsonarrayports1: delimiter count");
    std::vector<ByteView> sep;for(size_t j=0;j<count;++j){auto s=jread(m);if(!valid_inner(s))fail("jsonarrayports1: delimiter");sep.push_back(s);}
    m.expect_end();if(pre.size()+tail.size()>n)fail("jsonarrayports1: expansion cap");
    Bytes out(n);std::copy(pre.begin(),pre.end(),out.begin());size_t at=pre.size(),max=n-tail.size();
    std::array<size_t,4> prev{},length{};std::array<size_t,5> pos{};
    for(size_t r=0;r<rows;++r){
        auto op=v[2][r];unsigned cls=op&3,k=op>>2,lane=cls?4:3;
        if(k>=count||(!r&&k))fail("jsonarrayports1: control");
        if(r){auto s=sep[k];if(s.size()>max-at)fail("jsonarrayports1: delimiter extent");std::copy(s.begin(),s.end(),out.begin()+at);at+=s.size();}
        auto p=lens.varint(),l=lens.varint();
        if(p>1024||p>length[cls]||p>max-at||l>max-at-p||l>v[lane].size()-pos[lane]||p+l==0)fail("jsonarrayports1: residual extent");
        size_t start=at;std::copy_n(out.begin()+prev[cls],p,out.begin()+at);at+=p;
        std::copy_n(v[lane].begin()+pos[lane],l,out.begin()+at);pos[lane]+=l;at+=l;prev[cls]=start;length[cls]=p+l;
        if(klass(out[start])!=cls)fail("jsonarrayports1: lexical class");
    }
    lens.expect_end();if(at!=max||pos[3]!=v[3].size()||pos[4]!=v[4].size())fail("jsonarrayports1: total extent");
    std::copy(tail.begin(),tail.end(),out.begin()+at);return out;
}
} // namespace openstruct

void register_jsonarray_codec() {
    CodecRegistry::instance().add(std::make_unique<JsonArrayCodec>(false));
    CodecRegistry::instance().add(std::make_unique<JsonArrayCodec>(true));
}

} // namespace ac
