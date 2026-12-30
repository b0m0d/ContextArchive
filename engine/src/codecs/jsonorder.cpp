// Key-order canonicalization for flat, compact JSON-object records.
//
// Field-order variation defeats template matching (jsoncols rejects a
// differing template and recordcols still pays the mismatch).  This transform
// keeps each line's raw key/value tokens byte-exact, emits fields in a
// canonical (lexicographic key) order, and carries each row's original key
// permutation in an extra ordinary numeric field.  The column/template
// transforms downstream therefore see an identical record shape, while the
// permutation column is compressed with the rest of the payload.  No file
// extension, key vocabulary or external hint is consulted.
//
// Input is deliberately strict: LF lines, one compact flat object per line,
// no whitespace outside strings, scalar values only, 2..15 unique keys and the
// same key set on every row.  Any other input makes the candidate fail so the
// scheduler keeps its existing graph/backend.  Metadata stores only the
// canonical keys, row count and trailing-newline flag; the per-row permutation
// rank is an ordinary numeric field in the payload so the downstream column
// transform and terminal compress it with the values (storing ranks in raw
// metadata cost ~7 KiB on the 7,000-row probe and erased most of the gain).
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

struct Field {
    ByteView key;   // raw JSON string token including quotes
    ByteView value; // raw scalar token
};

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

bool scan_scalar(ByteView s, std::size_t& i) {
    if (i >= s.size()) return false;
    if (s[i] == '"') return scan_string(s, i);
    if (s[i] == 't' && s.size() - i >= 4 && std::memcmp(s.data() + i, "true", 4) == 0) {
        i += 4;
        return true;
    }
    if (s[i] == 'f' && s.size() - i >= 5 && std::memcmp(s.data() + i, "false", 5) == 0) {
        i += 5;
        return true;
    }
    if (s[i] == 'n' && s.size() - i >= 4 && std::memcmp(s.data() + i, "null", 4) == 0) {
        i += 4;
        return true;
    }
    if (s[i] == '-' || (s[i] >= '0' && s[i] <= '9')) {
        const std::size_t start = i;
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
        return i > start;
    }
    return false;
}

// Strictly compact: '{' first, no space around ':' or ',', '}' last.
bool parse_row(ByteView line, std::vector<Field>& fields) {
    fields.clear();
    if (line.size() < 2 || line.front() != '{' || line.back() != '}') return false;
    std::size_t i = 1;
    if (line.size() == 2) return false;
    for (;;) {
        if (i >= line.size() || line[i] != '"') return false;
        const std::size_t key_start = i;
        if (!scan_string(line, i)) return false;
        const ByteView key = line.subspan(key_start, i - key_start);
        if (i >= line.size() || line[i] != ':') return false;
        ++i;
        const std::size_t value_start = i;
        if (!scan_scalar(line, i)) return false;
        const ByteView value = line.subspan(value_start, i - value_start);
        fields.push_back({key, value});
        if (i >= line.size()) return false;
        if (line[i] == ',') {
            ++i;
            if (i >= line.size() || line[i] == '}') return false;
            continue;
        }
        if (line[i] == '}') {
            ++i;
            if (i != line.size()) return false;
            break;
        }
        return false;
    }
    if (fields.size() < kOrderMinFields || fields.size() > kOrderMaxFields) return false;
    for (std::size_t a = 0; a < fields.size(); ++a)
        for (std::size_t b = a + 1; b < fields.size(); ++b)
            if (fields[a].key.size() == fields[b].key.size() &&
                std::memcmp(fields[a].key.data(), fields[b].key.data(), fields[a].key.size()) == 0)
                return false; // duplicate key
    return true;
}

bool same_bytes(ByteView a, ByteView b) {
    return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

class JsonOrderCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "jsonorder.v1";
        d.name = "Key-order canonicalization for compact flat JSONL";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.params = {};
        d.description =
            "把字段顺序变化的紧凑扁平 JSON 行按 key 字典序规范化，并把每行原始字段置换"
            "作为附加数值列写回；下游列/模板变换看到统一记录形状。严格校验，否则失败回退。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() < 2 || input.size() > kOrderLimit) fail("jsonorder 输入大小无效");
        struct Row {
            std::vector<Field> fields;
            std::vector<std::uint8_t> order; // original position -> canonical index
            std::uint64_t rank = 0;
        };
        const bool trailing_newline = input.back() == '\n';
        std::vector<Row> rows;
        std::size_t pos = 0;
        while (pos < input.size()) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl == pos) fail("jsonorder 不允许空行");
            const ByteView line = input.subspan(pos, nl - pos);
            Row row;
            if (!parse_row(line, row.fields)) fail("jsonorder 需要紧凑扁平 JSON 对象行");
            rows.push_back(std::move(row));
            if (rows.size() > kOrderMaxRows) fail("jsonorder 行数过多");
            if (nl == input.size()) break;
            pos = nl + 1;
        }
        if (rows.size() < 2) fail("jsonorder 需要至少两行记录");

        const std::size_t fields = rows.front().fields.size();
        std::vector<ByteView> canon;
        canon.reserve(fields);
        for (const auto& f : rows.front().fields) canon.push_back(f.key);
        std::sort(canon.begin(), canon.end(), [](ByteView a, ByteView b) {
            return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
        });

        // Choose an order-column key that cannot collide with a user key.
        std::string order_key_raw = "\"_o\"";
        auto key_exists = [&](std::string_view raw) {
            for (ByteView k : canon)
                if (k.size() == raw.size() && std::memcmp(k.data(), raw.data(), raw.size()) == 0)
                    return true;
            return false;
        };
        while (key_exists(order_key_raw)) order_key_raw.insert(2, "_");
        if (order_key_raw.size() > 64) fail("jsonorder 顺序列名过长");

        Bytes out;
        out.reserve(input.size() + rows.size() * 8 + 64);
        Bytes metadata;
        // Only compact structural metadata is stored raw; ranks travel as the
        // additional numeric field in the payload below.
        put_u32(metadata, static_cast<std::uint32_t>(rows.size()));
        put_u8(metadata, trailing_newline ? 1 : 0);
        put_u8(metadata, static_cast<std::uint8_t>(fields));
        put_varint(metadata, order_key_raw.size());
        metadata.insert(metadata.end(), order_key_raw.begin(), order_key_raw.end());
        for (ByteView k : canon) {
            put_varint(metadata, k.size());
            metadata.insert(metadata.end(), k.begin(), k.end());
        }

        for (std::size_t r = 0; r < rows.size(); ++r) {
            Row& row = rows[r];
            if (row.fields.size() != fields) fail("jsonorder 各行字段数不一致");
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
                if (found == fields || seen[found]) fail("jsonorder 各行 key 集合不一致");
                seen[found] = true;
                row.order[j] = static_cast<std::uint8_t>(found);
                values[found] = row.fields[j].value;
            }
            std::uint64_t rank = 0;
            for (std::size_t j = 0; j < fields; ++j)
                rank = rank * fields + row.order[j];
            row.rank = rank;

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
            if (out.size() > kOrderOutputLimit) fail("jsonorder 输出超过限制");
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
        const std::uint32_t fields = m.u8();
        if (rows < 2 || rows > kOrderMaxRows || fields < kOrderMinFields || fields > kOrderMaxFields)
            fail("jsonorder 元数据无效");
        const std::size_t order_key_len = m.varint();
        if (order_key_len < 2 || order_key_len > 64) fail("jsonorder 顺序列名无效");
        const ByteView order_key = m.bytes(order_key_len);
        std::vector<ByteView> canon;
        canon.reserve(fields);
        for (std::uint32_t c = 0; c < fields; ++c) {
            const std::size_t len = m.varint();
            if (len > kOrderLimit) fail("jsonorder key 过长");
            canon.push_back(m.bytes(len));
        }
        m.expect_end();

        Bytes out;
        out.reserve(input.size());
        std::size_t pos = 0;
        for (std::uint32_t r = 0; r < rows; ++r) {
            std::size_t nl = pos;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl == pos) fail("jsonorder 规范行缺失");
            std::vector<Field> got;
            if (!parse_row(input.subspan(pos, nl - pos), got)) fail("jsonorder 规范行解析失败");
            if (got.size() != fields + 1) fail("jsonorder 规范行列数不符");
            for (std::uint32_t c = 0; c < fields; ++c)
                if (!same_bytes(got[c].key, canon[c])) fail("jsonorder 规范行 key 顺序不符");
            if (!same_bytes(got[fields].key, order_key)) fail("jsonorder 顺序列缺失");

            // The permutation rank is the raw numeric value of the appended
            // order key in this canonical row.  Validate digits strictly.
            const ByteView rank_token = got[fields].value;
            if (rank_token.empty() || rank_token.size() > 20) fail("jsonorder 置换字段无效");
            std::uint64_t rank = 0;
            for (std::uint8_t ch : rank_token) {
                if (ch < '0' || ch > '9') fail("jsonorder 置换字段非数字");
                const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
                if (rank > (std::numeric_limits<std::uint64_t>::max() - digit) / 10)
                    fail("jsonorder 置换秩溢出");
                rank = rank * 10 + (ch - '0');
            }
            std::vector<std::uint8_t> order(fields);
            for (std::uint32_t j = fields; j-- > 0;) {
                order[j] = static_cast<std::uint8_t>(rank % fields);
                rank /= fields;
            }
            if (rank != 0) fail("jsonorder 置换秩溢出");
            std::vector<bool> seen(fields, false);
            for (auto idx : order) {
                if (idx >= fields || seen[idx]) fail("jsonorder 置换非双射");
                seen[idx] = true;
            }
            out.push_back('{');
            for (std::uint32_t j = 0; j < fields; ++j) {
                if (j) out.push_back(',');
                const std::size_t c = order[j];
                out.insert(out.end(), canon[c].begin(), canon[c].end());
                out.push_back(':');
                const ByteView value = got[c].value;
                out.insert(out.end(), value.begin(), value.end());
            }
            out.push_back('}');
            if (r + 1 < rows || trailing_newline) out.push_back('\n');
            if (out.size() > kOrderOutputLimit) fail("jsonorder 解码输出超过限制");
            if (nl == input.size()) {
                if (r + 1 != rows) fail("jsonorder 规范行不足");
                pos = nl;
            } else {
                pos = nl + 1;
            }
        }
        if (pos != input.size()) fail("jsonorder 规范行有多余字节");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_jsonorder_codec() {
    CodecRegistry::instance().add(std::make_unique<JsonOrderCodec>());
}

} // namespace ac
