// Key-order + schema-drift canonicalization for JSON-object lines.
//
// v2 handles rows with one fixed top-level key set.  Natural benchmark logs
// frequently mix two or three row schemas (e.g. trial rows vs block rows, or
// writer-only vs candidate rows): every individual row has a modest number of
// fields (<=15), but the union of keys is larger and fields are absent on some
// rows.  v3 canonicalizes such rows onto the union schema:
//
//   * present values keep their exact raw bytes; absent fields are a "null"
//     placeholder in the canonical payload;
//   * two ordinary numeric columns are appended: _m = presence bitmask and
//     _o = permutation rank of the row's PRESENT keys (base popcount(_m));
//   * decode reads _m/_o, drops placeholders, restores the row's original key
//     order and exact top-level whitespace/line-ending style.
//
// Scope: 2..15 present fields per row, union <=32 keys, same top-level
// whitespace style and LF/CRLF line ending on all rows, same generic JSON-value
// support as v2.  Nested object key order is untouched.  Anything else fails
// cleanly so the scheduler keeps its other candidates.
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
constexpr std::size_t kOrderMaxFields = 15;   // present fields per row
constexpr std::size_t kOrderMinFields = 2;    // present fields per row
constexpr std::size_t kUnionMaxFields = 32;   // union keys / presence bits
constexpr std::size_t kOrderMaxRows = 10'000'000;
constexpr std::size_t kMaxStyleBytes = 64;
constexpr unsigned kMaxDepth = 96;

struct Field {
    ByteView key;
    ByteView value;
};

struct Style {
    std::string pre, colon_before, colon_after, comma_before, comma_after, post;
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

bool parse_row(ByteView line, std::vector<Field>& fields, Style& style) {
    fields.clear();
    if (line.size() < 4 || line.front() != '{' || line.back() != '}') return false;
    std::size_t i = 1;
    std::size_t ws_start = i;
    skip_ws(line, i);
    const ByteView pre = line.subspan(ws_start, i - ws_start);
    bool first = true;
    bool have_comma = false;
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
        if (fields.size() > kUnionMaxFields) return false;
        if (first) {
            style.pre.assign(pre.begin(), pre.end());
            style.colon_before.assign(colon_before.begin(), colon_before.end());
            style.colon_after.assign(colon_after.begin(), colon_after.end());
            first = false;
        } else {
            if (style.colon_before != std::string(colon_before.begin(), colon_before.end()) ||
                style.colon_after != std::string(colon_after.begin(), colon_after.end()))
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
            if (!have_comma) {
                style.comma_before.assign(after_value.begin(), after_value.end());
                style.comma_after.assign(after_comma.begin(), after_comma.end());
                have_comma = true;
            } else if (style.comma_before != std::string(after_value.begin(), after_value.end()) ||
                       style.comma_after != std::string(after_comma.begin(), after_comma.end())) {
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
    if (fields.size() < 2) return false;
    for (std::size_t a = 0; a < fields.size(); ++a)
        for (std::size_t b = a + 1; b < fields.size(); ++b)
            if (same_bytes(fields[a].key, fields[b].key)) return false;
    return true;
}

bool read_style_string(Reader& m, std::string& out) {
    const std::size_t len = m.varint();
    if (len > kMaxStyleBytes) return false;
    const ByteView v = m.bytes(len);
    out.assign(v.begin(), v.end());
    return true;
}

bool parse_u64_digits(ByteView token, std::uint64_t& out) {
    if (token.empty() || token.size() > 20) return false;
    std::uint64_t v = 0;
    for (std::uint8_t ch : token) {
        if (ch < '0' || ch > '9') return false;
        const std::uint64_t d = static_cast<std::uint64_t>(ch - '0');
        if (v > (std::numeric_limits<std::uint64_t>::max() - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

class JsonOrderV3Codec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "jsonorder.v3";
        d.name = "Key-order and schema-drift canonicalization for JSON lines";
        d.kind = CodecKind::Transform;
        d.version = 3;
        d.invertible = true;
        d.params = {};
        d.description =
            "把含缺失字段/schema 漂移的 JSON 对象行投影到 key 并集模板，保留原始值字节与统一顶层空白/"
            "换行；缺失字段用占位符，_m 存存在位掩码、_o 存本行存在字段的置换秩。支持 2..15 个存在字段、"
            "并集<=32 key；否则失败回退。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() < 2 || input.size() > kOrderLimit) fail("jsonorder.v3 输入大小无效");
        const bool trailing_newline = input.back() == '\n';
        struct Row {
            std::vector<Field> fields;
        };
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
                const bool this_crlf = nl > pos && input[nl - 1] == '\r';
                if (this_crlf) --line_end;
                if (!have_line_ending) {
                    crlf = this_crlf;
                    have_line_ending = true;
                } else if (crlf != this_crlf) {
                    fail("jsonorder.v3 行结束符风格不一致");
                }
            }
            if (line_end == pos) fail("jsonorder.v3 不允许空行");
            Row row;
            Style row_style;
            if (!parse_row(input.subspan(pos, line_end - pos), row.fields, row_style))
                fail("jsonorder.v3 需要合法 JSON 对象行且顶层空白风格统一");
            if (row.fields.size() < kOrderMinFields || row.fields.size() > kOrderMaxFields)
                fail("jsonorder.v3 每行存在字段数需在 2..15");
            if (!have_style) {
                style = row_style;
                have_style = true;
            } else if (style.pre != row_style.pre || style.colon_before != row_style.colon_before ||
                       style.colon_after != row_style.colon_after ||
                       style.comma_before != row_style.comma_before ||
                       style.comma_after != row_style.comma_after || style.post != row_style.post) {
                fail("jsonorder.v3 顶层空白风格不一致");
            }
            rows.push_back(std::move(row));
            if (rows.size() > kOrderMaxRows) fail("jsonorder.v3 行数过多");
            if (nl == input.size()) break;
            pos = nl + 1;
        }
        if (rows.size() < 2) fail("jsonorder.v3 需要至少两行记录");

        std::vector<ByteView> union_keys;
        for (const auto& row : rows)
            for (const auto& f : row.fields) union_keys.push_back(f.key);
        std::sort(union_keys.begin(), union_keys.end(), [](ByteView a, ByteView b) {
            return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
        });
        union_keys.erase(std::unique(union_keys.begin(), union_keys.end(), same_bytes), union_keys.end());
        const std::size_t union_count = union_keys.size();
        if (union_count < kOrderMinFields || union_count > kUnionMaxFields)
            fail("jsonorder.v3 key 并集大小越界");

        auto key_exists = [&](std::string_view raw) {
            for (ByteView k : union_keys)
                if (k.size() == raw.size() && std::memcmp(k.data(), raw.data(), raw.size()) == 0)
                    return true;
            return false;
        };
        std::string order_key_raw = "\"_o\"";
        while (key_exists(order_key_raw)) order_key_raw.insert(2, "_");
        if (order_key_raw.size() > kMaxStyleBytes) fail("jsonorder.v3 顺序列名过长");
        std::string mask_key_raw = "\"_m\"";
        while (key_exists(mask_key_raw) || mask_key_raw == order_key_raw)
            mask_key_raw.insert(2, "_");
        if (mask_key_raw.size() > kMaxStyleBytes) fail("jsonorder.v3 掩码列名过长");

        Bytes out;
        out.reserve(input.size() + rows.size() * (union_count * 2 + 24) + 64);
        Bytes metadata;
        put_u32(metadata, static_cast<std::uint32_t>(rows.size()));
        put_u8(metadata, trailing_newline ? 1 : 0);
        put_u8(metadata, crlf ? 1 : 0);
        put_u8(metadata, static_cast<std::uint8_t>(union_count));
        put_varint(metadata, order_key_raw.size());
        metadata.insert(metadata.end(), order_key_raw.begin(), order_key_raw.end());
        put_varint(metadata, mask_key_raw.size());
        metadata.insert(metadata.end(), mask_key_raw.begin(), mask_key_raw.end());
        for (ByteView k : union_keys) {
            put_varint(metadata, k.size());
            metadata.insert(metadata.end(), k.begin(), k.end());
        }
        for (const std::string* s : {&style.pre, &style.colon_before, &style.colon_after,
                                     &style.comma_before, &style.comma_after, &style.post}) {
            put_varint(metadata, s->size());
            metadata.insert(metadata.end(), s->begin(), s->end());
        }

        for (std::size_t r = 0; r < rows.size(); ++r) {
            const Row& row = rows[r];
            const std::size_t P = row.fields.size();
            std::vector<ByteView> values(union_count);
            std::vector<bool> present(union_count, false);
            std::vector<std::uint8_t> orig_pos(union_count, 0);
            for (std::size_t j = 0; j < P; ++j) {
                std::size_t c = union_count;
                for (std::size_t k = 0; k < union_count; ++k)
                    if (same_bytes(row.fields[j].key, union_keys[k])) { c = k; break; }
                if (c == union_count || present[c]) fail("jsonorder.v3 key 映射失败");
                present[c] = true;
                values[c] = row.fields[j].value;
                orig_pos[c] = static_cast<std::uint8_t>(j);
            }
            std::uint64_t mask = 0;
            for (std::size_t c = 0; c < union_count; ++c)
                if (present[c]) mask |= (std::uint64_t(1) << c);

            std::vector<std::uint8_t> present_index(union_count, 255);
            std::size_t pi = 0;
            for (std::size_t c = 0; c < union_count; ++c)
                if (present[c]) present_index[c] = static_cast<std::uint8_t>(pi++);
            if (pi != P) fail("jsonorder.v3 存在位计数不符");
            std::uint64_t rank = 0;
            for (std::size_t j = 0; j < P; ++j) {
                // original position j -> its key -> index among present keys in union order
                std::size_t c = union_count;
                for (std::size_t k = 0; k < union_count; ++k)
                    if (present[k] && orig_pos[k] == j) { c = k; break; }
                if (c == union_count) fail("jsonorder.v3 置换映射失败");
                rank = rank * P + present_index[c];
            }

            out.push_back('{');
            for (std::size_t c = 0; c < union_count; ++c) {
                if (c) out.push_back(',');
                out.insert(out.end(), union_keys[c].begin(), union_keys[c].end());
                out.push_back(':');
                if (present[c]) out.insert(out.end(), values[c].begin(), values[c].end());
                else out.insert(out.end(), {'n', 'u', 'l', 'l'});
            }
            out.push_back(',');
            out.insert(out.end(), mask_key_raw.begin(), mask_key_raw.end());
            out.push_back(':');
            const std::string mask_text = std::to_string(mask);
            out.insert(out.end(), mask_text.begin(), mask_text.end());
            out.push_back(',');
            out.insert(out.end(), order_key_raw.begin(), order_key_raw.end());
            out.push_back(':');
            const std::string rank_text = std::to_string(rank);
            out.insert(out.end(), rank_text.begin(), rank_text.end());
            out.push_back('}');
            if (r + 1 < rows.size() || trailing_newline) out.push_back('\n');
            if (out.size() > kOrderOutputLimit) fail("jsonorder.v3 输出超过限制");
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
        const std::uint32_t union_count = m.u8();
        if (rows < 2 || rows > kOrderMaxRows || union_count < kOrderMinFields ||
            union_count > kUnionMaxFields)
            fail("jsonorder.v3 元数据无效");
        const std::size_t order_key_len = m.varint();
        if (order_key_len < 2 || order_key_len > kMaxStyleBytes) fail("jsonorder.v3 顺序列名无效");
        const ByteView order_key = m.bytes(order_key_len);
        const std::size_t mask_key_len = m.varint();
        if (mask_key_len < 2 || mask_key_len > kMaxStyleBytes) fail("jsonorder.v3 掩码列名无效");
        const ByteView mask_key = m.bytes(mask_key_len);
        if (same_bytes(order_key, mask_key)) fail("jsonorder.v3 列名冲突");
        std::vector<ByteView> union_keys;
        union_keys.reserve(union_count);
        for (std::uint32_t c = 0; c < union_count; ++c) {
            const std::size_t len = m.varint();
            if (len < 2 || len > kOrderLimit) fail("jsonorder.v3 key 无效");
            union_keys.push_back(m.bytes(len));
        }
        for (std::size_t a = 0; a < union_keys.size(); ++a)
            for (std::size_t b = a + 1; b < union_keys.size(); ++b)
                if (same_bytes(union_keys[a], union_keys[b])) fail("jsonorder.v3 union key 重复");
        Style style;
        if (!read_style_string(m, style.pre) || !read_style_string(m, style.colon_before) ||
            !read_style_string(m, style.colon_after) || !read_style_string(m, style.comma_before) ||
            !read_style_string(m, style.comma_after) || !read_style_string(m, style.post))
            fail("jsonorder.v3 空白风格元数据无效");
        m.expect_end();

        Bytes out;
        out.reserve(input.size() + rows * 8 + 64);
        std::size_t pos = 0;
        for (std::uint32_t r = 0; r < rows; ++r) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl == pos) fail("jsonorder.v3 规范行缺失");
            std::vector<Field> got;
            Style got_style;
            if (!parse_row(input.subspan(pos, nl - pos), got, got_style) || !got_style.empty())
                fail("jsonorder.v3 规范行解析失败");
            if (got.size() != union_count + 2) fail("jsonorder.v3 规范行列数不符");
            for (std::uint32_t c = 0; c < union_count; ++c)
                if (!same_bytes(got[c].key, union_keys[c])) fail("jsonorder.v3 规范行 key 顺序不符");
            if (!same_bytes(got[union_count].key, mask_key)) fail("jsonorder.v3 掩码列缺失");
            if (!same_bytes(got[union_count + 1].key, order_key)) fail("jsonorder.v3 顺序列缺失");

            std::uint64_t mask = 0, rank = 0;
            if (!parse_u64_digits(got[union_count].value, mask) ||
                !parse_u64_digits(got[union_count + 1].value, rank))
                fail("jsonorder.v3 掩码/置换字段无效");
            const std::uint64_t all_bits = (std::uint64_t(1) << union_count) - 1;
            if (mask == 0 || (mask & ~all_bits) != 0) fail("jsonorder.v3 存在位掩码无效");
            std::vector<std::size_t> present_cols;
            for (std::uint32_t c = 0; c < union_count; ++c)
                if (mask & (std::uint64_t(1) << c)) present_cols.push_back(c);
            const std::size_t P = present_cols.size();
            if (P < kOrderMinFields || P > kOrderMaxFields) fail("jsonorder.v3 存在字段数越界");

            std::vector<std::uint8_t> perm(P);
            std::uint64_t rk = rank;
            for (std::size_t j = P; j-- > 0;) {
                perm[j] = static_cast<std::uint8_t>(rk % P);
                rk /= P;
            }
            if (rk != 0) fail("jsonorder.v3 置换秩溢出");
            std::vector<bool> seen(P, false);
            for (auto x : perm) {
                if (x >= P || seen[x]) fail("jsonorder.v3 置换非双射");
                seen[x] = true;
            }

            out.push_back('{');
            for (std::size_t j = 0; j < P; ++j) {
                if (j == 0) {
                    out.insert(out.end(), style.pre.begin(), style.pre.end());
                } else {
                    out.insert(out.end(), style.comma_before.begin(), style.comma_before.end());
                    out.push_back(',');
                    out.insert(out.end(), style.comma_after.begin(), style.comma_after.end());
                }
                const std::size_t c = present_cols[perm[j]];
                out.insert(out.end(), union_keys[c].begin(), union_keys[c].end());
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
            if (out.size() > kOrderOutputLimit) fail("jsonorder.v3 解码输出超过限制");
            if (nl == input.size()) {
                if (r + 1 != rows) fail("jsonorder.v3 规范行不足");
                pos = nl;
            } else {
                pos = nl + 1;
            }
        }
        if (pos != input.size()) fail("jsonorder.v3 规范行有多余字节");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_jsonorder_v3_codec() {
    CodecRegistry::instance().add(std::make_unique<JsonOrderV3Codec>());
}

} // namespace ac
