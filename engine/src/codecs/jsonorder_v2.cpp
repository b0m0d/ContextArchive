// Key-order canonicalization for general JSON-object lines.
//
// v1 (jsonorder.v1) deliberately handled only compact flat scalar records.
// Natural JSONL produced by tools commonly has standard whitespace and nested
// values in its top-level fields (arrays/objects for per-round payloads).  This
// v2 keeps the same pivot -- canonical lexicographic top-level key order plus
// the original per-row permutation carried as an ordinary numeric column --
// but parses full JSON values, preserves their raw bytes verbatim, and
// preserves one uniform top-level whitespace style so extraction is byte-exact.
// Nested object key order is not changed; only top-level record fields move.
// Non-uniform top-level whitespace, differing key sets, duplicate keys,
// malformed JSON, and >15 top-level fields fail the candidate and leave the
// scheduler's other graphs untouched.
#include "ac/registry.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kOrderLimit = std::size_t(128) << 20;
constexpr std::size_t kOrderOutputLimit = std::size_t(128) << 20;
// F^F must fit in uint64: 15^15 = 4.38e17 < 2^64, 16^16 = 2^64.
constexpr std::size_t kOrderMaxFields = 15;
constexpr std::size_t kOrderMinFields = 2;
constexpr std::size_t kOrderMaxRows = 10'000'000;
constexpr std::size_t kMaxStyleBytes = 64;
constexpr unsigned kMaxDepth = 96;

struct Field {
    ByteView key;   // raw JSON string token including quotes
    ByteView value; // raw value bytes (nested whitespace preserved)
};

struct Style {
    std::string pre;
    std::string colon_before;
    std::string colon_after;
    std::string comma_before;
    std::string comma_after;
    std::string post;

    bool empty() const {
        return pre.empty() && colon_before.empty() && colon_after.empty() &&
               comma_before.empty() && comma_after.empty() && post.empty();
    }
};

bool same_bytes(ByteView a, ByteView b) {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

void skip_ws(ByteView s, std::size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

// Validate one JSON string token; raw bytes are kept by the caller.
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
            return false; // raw control bytes are not valid JSON strings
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
        if (i < s.size() && s[i] == '}') {
            ++i;
            return true;
        }
        for (;;) {
            if (i >= s.size() || s[i] != '"' || !scan_string(s, i)) return false;
            skip_ws(s, i);
            if (i >= s.size() || s[i] != ':') return false;
            ++i;
            skip_ws(s, i);
            if (!scan_value(s, i, depth + 1)) return false;
            skip_ws(s, i);
            if (i >= s.size()) return false;
            if (s[i] == ',') {
                ++i;
                skip_ws(s, i);
                continue;
            }
            if (s[i] == '}') {
                ++i;
                return true;
            }
            return false;
        }
    }
    if (c == '[') {
        ++i;
        skip_ws(s, i);
        if (i < s.size() && s[i] == ']') {
            ++i;
            return true;
        }
        for (;;) {
            if (!scan_value(s, i, depth + 1)) return false;
            skip_ws(s, i);
            if (i >= s.size()) return false;
            if (s[i] == ',') {
                ++i;
                skip_ws(s, i);
                continue;
            }
            if (s[i] == ']') {
                ++i;
                return true;
            }
            return false;
        }
    }
    if (c == 't' && s.size() - i >= 4 && std::memcmp(s.data() + i, "true", 4) == 0) {
        i += 4;
        return true;
    }
    if (c == 'f' && s.size() - i >= 5 && std::memcmp(s.data() + i, "false", 5) == 0) {
        i += 5;
        return true;
    }
    if (c == 'n' && s.size() - i >= 4 && std::memcmp(s.data() + i, "null", 4) == 0) {
        i += 4;
        return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) return scan_number(s, i);
    return false;
}

bool parse_row(ByteView line, std::vector<Field>& fields, Style& style) {
    fields.clear();
    if (line.size() < 4 || line.front() != '{' || line.back() != '}') return false;
    std::size_t i = 1;
    std::size_t ws_start = i;
    skip_ws(line, i);
    const ByteView pre = line.subspan(ws_start, i - ws_start);
    bool first = true;
    for (;;) {
        if (i >= line.size() - 1 || line[i] != '"') return false;
        const std::size_t key_start = i;
        if (!scan_string(line, i)) return false;
        const ByteView key = line.subspan(key_start, i - key_start);
        ws_start = i;
        skip_ws(line, i);
        const ByteView colon_before = line.subspan(ws_start, i - ws_start);
        if (i >= line.size() || line[i] != ':') return false;
        ++i;
        ws_start = i;
        skip_ws(line, i);
        const ByteView colon_after = line.subspan(ws_start, i - ws_start);
        const std::size_t value_start = i;
        if (!scan_value(line, i, 0)) return false;
        const ByteView value = line.subspan(value_start, i - value_start);
        if (value.empty()) return false;
        fields.push_back({key, value});
        if (fields.size() > kOrderMaxFields) return false;

        if (first) {
            style.pre.assign(pre.begin(), pre.end());
            style.colon_before.assign(colon_before.begin(), colon_before.end());
            style.colon_after.assign(colon_after.begin(), colon_after.end());
            first = false;
        } else {
            if (style.colon_before.size() != colon_before.size() ||
                std::memcmp(style.colon_before.data(), colon_before.data(), colon_before.size()) != 0 ||
                style.colon_after.size() != colon_after.size() ||
                std::memcmp(style.colon_after.data(), colon_after.data(), colon_after.size()) != 0)
                return false;
        }
        if (style.pre.size() > kMaxStyleBytes || style.colon_before.size() > kMaxStyleBytes ||
            style.colon_after.size() > kMaxStyleBytes)
            return false;

        ws_start = i;
        skip_ws(line, i);
        const ByteView after_value = line.subspan(ws_start, i - ws_start);
        if (i >= line.size()) return false;
        if (line[i] == ',') {
            ++i;
            ws_start = i;
            skip_ws(line, i);
            const ByteView after_comma = line.subspan(ws_start, i - ws_start);
            if (fields.size() == 1) {
                style.comma_before.assign(after_value.begin(), after_value.end());
                style.comma_after.assign(after_comma.begin(), after_comma.end());
            } else if (style.comma_before.size() != after_value.size() ||
                       std::memcmp(style.comma_before.data(), after_value.data(), after_value.size()) != 0 ||
                       style.comma_after.size() != after_comma.size() ||
                       std::memcmp(style.comma_after.data(), after_comma.data(), after_comma.size()) != 0) {
                return false;
            }
            if (style.comma_before.size() > kMaxStyleBytes || style.comma_after.size() > kMaxStyleBytes)
                return false;
            continue;
        }
        if (line[i] == '}') {
            style.post.assign(after_value.begin(), after_value.end());
            ++i;
            if (i != line.size() || style.post.size() > kMaxStyleBytes) return false;
            break;
        }
        return false;
    }
    if (fields.size() < kOrderMinFields) return false;
    for (std::size_t a = 0; a < fields.size(); ++a)
        for (std::size_t b = a + 1; b < fields.size(); ++b)
            if (same_bytes(fields[a].key, fields[b].key)) return false; // duplicate top-level key
    return true;
}

bool read_style_string(Reader& m, std::string& out) {
    const std::size_t len = m.varint();
    if (len > kMaxStyleBytes) return false;
    const ByteView v = m.bytes(len);
    out.assign(v.begin(), v.end());
    return true;
}

class JsonOrderV2Codec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "jsonorder.v2";
        d.name = "Key-order canonicalization for general JSON object lines";
        d.kind = CodecKind::Transform;
        d.version = 2;
        d.invertible = true;
        d.params = {};
        d.description =
            "把逐行顶层 key 顺序变化的 JSON 对象（可含嵌套值/标准空白）按 key 字典序规范化，"
            "保留嵌套值原始字节与统一顶层空白风格，并把每行原始字段置换作为附加数值列写回；"
            "仅顶层字段重排，完整可逆，否则失败回退。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() < 2 || input.size() > kOrderLimit) fail("jsonorder.v2 输入大小无效");
        struct Row {
            std::vector<Field> fields;
            std::vector<std::uint8_t> order;
        };
        const bool trailing_newline = input.back() == '\n';
        std::vector<Row> rows;
        Style style;
        bool have_style = false;
        bool have_line_ending = false;
        bool crlf = false;
        std::size_t pos = 0;
        while (pos < input.size()) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            std::size_t line_end = nl;
            if (nl < input.size()) {
                // LF-terminated row: remember whether this file uses CRLF or LF
                // line endings, and keep that choice out of the canonical rows.
                const bool this_crlf = nl > pos && input[nl - 1] == '\r';
                if (this_crlf) --line_end;
                if (!have_line_ending) {
                    crlf = this_crlf;
                    have_line_ending = true;
                } else if (crlf != this_crlf) {
                    fail("jsonorder.v2 行结束符风格不一致");
                }
            }
            if (line_end == pos) fail("jsonorder.v2 不允许空行");
            const ByteView line = input.subspan(pos, line_end - pos);
            Row row;
            Style row_style;
            if (!parse_row(line, row.fields, row_style)) fail("jsonorder.v2 需要合法 JSON 对象行且顶层空白风格统一");
            if (!have_style) {
                style = row_style;
                have_style = true;
            } else if (style.pre != row_style.pre || style.colon_before != row_style.colon_before ||
                       style.colon_after != row_style.colon_after ||
                       style.comma_before != row_style.comma_before ||
                       style.comma_after != row_style.comma_after || style.post != row_style.post) {
                fail("jsonorder.v2 顶层空白风格不一致");
            }
            rows.push_back(std::move(row));
            if (rows.size() > kOrderMaxRows) fail("jsonorder.v2 行数过多");
            if (nl == input.size()) break;
            pos = nl + 1;
        }
        if (rows.size() < 2) fail("jsonorder.v2 需要至少两行记录");

        const std::size_t fields = rows.front().fields.size();
        if (fields < kOrderMinFields || fields > kOrderMaxFields) fail("jsonorder.v2 字段数越界");
        std::vector<ByteView> canon;
        canon.reserve(fields);
        for (const auto& f : rows.front().fields) canon.push_back(f.key);
        std::sort(canon.begin(), canon.end(), [](ByteView a, ByteView b) {
            return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
        });
        for (std::size_t a = 0; a < canon.size(); ++a)
            for (std::size_t b = a + 1; b < canon.size(); ++b)
                if (same_bytes(canon[a], canon[b])) fail("jsonorder.v2 key 重复");

        std::string order_key_raw = "\"_o\"";
        auto key_exists = [&](std::string_view raw) {
            for (ByteView k : canon)
                if (k.size() == raw.size() && std::memcmp(k.data(), raw.data(), raw.size()) == 0)
                    return true;
            return false;
        };
        while (key_exists(order_key_raw)) order_key_raw.insert(2, "_");
        if (order_key_raw.size() > kMaxStyleBytes) fail("jsonorder.v2 顺序列名过长");

        Bytes out;
        out.reserve(input.size() + rows.size() * 10 + 64);
        Bytes metadata;
        put_u32(metadata, static_cast<std::uint32_t>(rows.size()));
        put_u8(metadata, trailing_newline ? 1 : 0);
        put_u8(metadata, crlf ? 1 : 0);
        put_u8(metadata, static_cast<std::uint8_t>(fields));
        put_varint(metadata, order_key_raw.size());
        metadata.insert(metadata.end(), order_key_raw.begin(), order_key_raw.end());
        for (ByteView k : canon) {
            put_varint(metadata, k.size());
            metadata.insert(metadata.end(), k.begin(), k.end());
        }
        for (const std::string* s : {&style.pre, &style.colon_before, &style.colon_after,
                                     &style.comma_before, &style.comma_after, &style.post}) {
            put_varint(metadata, s->size());
            metadata.insert(metadata.end(), s->begin(), s->end());
        }

        for (std::size_t r = 0; r < rows.size(); ++r) {
            Row& row = rows[r];
            if (row.fields.size() != fields) fail("jsonorder.v2 各行字段数不一致");
            std::vector<ByteView> values(fields);
            std::vector<bool> seen(fields, false);
            row.order.resize(fields);
            for (std::size_t j = 0; j < fields; ++j) {
                std::size_t found = fields;
                for (std::size_t c = 0; c < fields; ++c) {
                    if (same_bytes(row.fields[j].key, canon[c])) {
                        found = c;
                        break;
                    }
                }
                if (found == fields || seen[found]) fail("jsonorder.v2 各行 key 集合不一致");
                seen[found] = true;
                row.order[j] = static_cast<std::uint8_t>(found);
                values[found] = row.fields[j].value;
            }
            std::uint64_t rank = 0;
            for (std::size_t j = 0; j < fields; ++j)
                rank = rank * fields + row.order[j];

            out.push_back('{');
            for (std::size_t c = 0; c < fields; ++c) {
                if (c) out.push_back(',');
                out.insert(out.end(), canon[c].begin(), canon[c].end());
                out.push_back(':');
                out.insert(out.end(), values[c].begin(), values[c].end());
            }
            out.push_back(',');
            out.insert(out.end(), order_key_raw.begin(), order_key_raw.end());
            out.push_back(':');
            const std::string rank_text = std::to_string(rank);
            out.insert(out.end(), rank_text.begin(), rank_text.end());
            out.push_back('}');
            if (r + 1 < rows.size() || trailing_newline) out.push_back('\n');
            if (out.size() > kOrderOutputLimit) fail("jsonorder.v2 输出超过限制");
        }
        EncodeResult result;
        result.data = std::move(out);
        result.metadata = std::move(metadata);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader m(metadata);
        const std::uint32_t rows = m.u32();
        const bool trailing_newline = m.u8() != 0;
        const bool crlf = m.u8() != 0;
        const std::uint32_t fields = m.u8();
        if (rows < 2 || rows > kOrderMaxRows || fields < kOrderMinFields || fields > kOrderMaxFields)
            fail("jsonorder.v2 元数据无效");
        const std::size_t order_key_len = m.varint();
        if (order_key_len < 2 || order_key_len > kMaxStyleBytes) fail("jsonorder.v2 顺序列名无效");
        const ByteView order_key = m.bytes(order_key_len);
        std::vector<ByteView> canon;
        canon.reserve(fields);
        for (std::uint32_t c = 0; c < fields; ++c) {
            const std::size_t len = m.varint();
            if (len > kOrderLimit || len < 2) fail("jsonorder.v2 key 无效");
            canon.push_back(m.bytes(len));
        }
        Style style;
        if (!read_style_string(m, style.pre) || !read_style_string(m, style.colon_before) ||
            !read_style_string(m, style.colon_after) || !read_style_string(m, style.comma_before) ||
            !read_style_string(m, style.comma_after) || !read_style_string(m, style.post))
            fail("jsonorder.v2 空白风格元数据无效");
        m.expect_end();

        Bytes out;
        out.reserve(input.size() + rows * 8 + 64);
        std::size_t pos = 0;
        for (std::uint32_t r = 0; r < rows; ++r) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl == pos) fail("jsonorder.v2 规范行缺失");
            std::vector<Field> got;
            Style got_style;
            if (!parse_row(input.subspan(pos, nl - pos), got, got_style) || !got_style.empty())
                fail("jsonorder.v2 规范行解析失败");
            if (got.size() != fields + 1) fail("jsonorder.v2 规范行列数不符");
            for (std::uint32_t c = 0; c < fields; ++c)
                if (!same_bytes(got[c].key, canon[c])) fail("jsonorder.v2 规范行 key 顺序不符");
            if (!same_bytes(got[fields].key, order_key)) fail("jsonorder.v2 顺序列缺失");

            const ByteView rank_token = got[fields].value;
            if (rank_token.empty() || rank_token.size() > 20) fail("jsonorder.v2 置换字段无效");
            std::uint64_t rank = 0;
            for (std::uint8_t ch : rank_token) {
                if (ch < '0' || ch > '9') fail("jsonorder.v2 置换字段非数字");
                const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
                if (rank > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
                    fail("jsonorder.v2 置换秩溢出");
                rank = rank * 10 + digit;
            }
            std::vector<std::uint8_t> order(fields);
            for (std::uint32_t j = fields; j-- > 0;) {
                order[j] = static_cast<std::uint8_t>(rank % fields);
                rank /= fields;
            }
            if (rank != 0) fail("jsonorder.v2 置换秩溢出");
            std::vector<bool> seen(fields, false);
            for (auto idx : order) {
                if (idx >= fields || seen[idx]) fail("jsonorder.v2 置换非双射");
                seen[idx] = true;
            }

            out.push_back('{');
            for (std::uint32_t j = 0; j < fields; ++j) {
                if (j == 0) {
                    out.insert(out.end(), style.pre.begin(), style.pre.end());
                } else {
                    out.insert(out.end(), style.comma_before.begin(), style.comma_before.end());
                    out.push_back(',');
                    out.insert(out.end(), style.comma_after.begin(), style.comma_after.end());
                }
                const std::size_t c = order[j];
                out.insert(out.end(), canon[c].begin(), canon[c].end());
                out.insert(out.end(), style.colon_before.begin(), style.colon_before.end());
                out.push_back(':');
                out.insert(out.end(), style.colon_after.begin(), style.colon_after.end());
                const ByteView value = got[c].value;
                out.insert(out.end(), value.begin(), value.end());
            }
            out.insert(out.end(), style.post.begin(), style.post.end());
            out.push_back('}');
            if (r + 1 < rows || trailing_newline) {
                if (crlf) out.push_back('\r');
                out.push_back('\n');
            }
            if (out.size() > kOrderOutputLimit) fail("jsonorder.v2 解码输出超过限制");
            if (nl == input.size()) {
                if (r + 1 != rows) fail("jsonorder.v2 规范行不足");
                pos = nl;
            } else {
                pos = nl + 1;
            }
        }
        if (pos != input.size()) fail("jsonorder.v2 规范行有多余字节");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_jsonorder_v2_codec() {
    CodecRegistry::instance().add(std::make_unique<JsonOrderV2Codec>());
}

} // namespace ac
