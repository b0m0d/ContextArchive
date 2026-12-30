// Columnar field separation for flat JSON-lines records.
//
// Discovers the repeated record template (keys, punctuation, whitespace) and
// variable fields, then writes one column per field.  It is deliberately
// strict: every line must be a flat object with the same literal template and
// scalar values (string/number/true/false/null).  Nested values, arrays,
// per-row formatting differences or non-JSON lines make the candidate fail,
// so the caller falls back to another transform/backend.  Nothing is ever
// inferred from a file extension.  Values are kept byte-exact; reconstruction
// re-emits the learned template.  Metadata carries the template segments, row
// count and column lengths; the transformed payload is columns joined by '\n'.
#include "ac/registry.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kJsonLimit = std::size_t(128) << 20;
constexpr std::size_t kJsonOutputLimit = std::size_t(128) << 20;
constexpr std::size_t kMaxFields = 256;
constexpr std::size_t kMaxRows = 10'000'000;

struct LineShape {
    std::vector<ByteView> segments; // fields + 1 literal segments
    std::vector<ByteView> values;   // fields raw JSON scalar tokens
};

bool json_space(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

std::size_t skip_space(ByteView s, std::size_t i) {
    while (i < s.size() && json_space(s[i])) ++i;
    return i;
}

bool parse_json_string(ByteView s, std::size_t& i) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    while (i < s.size()) {
        const uint8_t c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            const uint8_t e = s[i++];
            if (e == 'u') {
                if (s.size() - i < 4) return false;
                for (unsigned k = 0; k < 4; ++k) {
                    const uint8_t h = s[i + k];
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F')))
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

bool parse_json_scalar(ByteView s, std::size_t& i) {
    if (i >= s.size()) return false;
    if (s[i] == '"') return parse_json_string(s, i);
    if (s[i] == 't' && s.size() - i >= 4 && std::memcmp(s.data() + i, "true", 4) == 0) { i += 4; return true; }
    if (s[i] == 'f' && s.size() - i >= 5 && std::memcmp(s.data() + i, "false", 5) == 0) { i += 5; return true; }
    if (s[i] == 'n' && s.size() - i >= 4 && std::memcmp(s.data() + i, "null", 4) == 0) { i += 4; return true; }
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

// Parses one flat JSON object line into literal segments and raw value tokens.
bool parse_flat_object(ByteView line, LineShape& out) {
    out.segments.clear();
    out.values.clear();
    if (line.empty()) return false;
    std::size_t i = skip_space(line, 0);
    if (i >= line.size() || line[i] != '{') return false;
    ++i;
    std::size_t literal_start = 0;
    for (;;) {
        i = skip_space(line, i);
        if (i >= line.size()) return false;
        if (line[i] == '}') {
            ++i;
            i = skip_space(line, i);
            if (i != line.size()) return false;
            out.segments.push_back(line.subspan(literal_start));
            return !out.values.empty() && out.segments.size() == out.values.size() + 1;
        }
        // A key must be a JSON string.  Everything from the previous value end
        // (or line start) through the colon is a literal template segment.
        if (line[i] != '"') return false;
        const std::size_t key_start = i;
        if (!parse_json_string(line, i)) return false;
        (void)key_start;
        i = skip_space(line, i);
        if (i >= line.size() || line[i] != ':') return false;
        ++i;
        i = skip_space(line, i);
        const std::size_t value_start = i;
        if (!parse_json_scalar(line, i)) return false;
        out.segments.push_back(line.subspan(literal_start, value_start - literal_start));
        out.values.push_back(line.subspan(value_start, i - value_start));
        literal_start = i;
        i = skip_space(line, i);
        if (i >= line.size()) return false;
        if (line[i] == ',') { ++i; continue; }
        if (line[i] == '}') {
            ++i;
            i = skip_space(line, i);
            if (i != line.size()) return false;
            out.segments.push_back(line.subspan(literal_start));
            return out.segments.size() == out.values.size() + 1;
        }
        return false;
    }
}

bool same_segments(const LineShape& a, const LineShape& b) {
    if (a.segments.size() != b.segments.size()) return false;
    for (std::size_t i = 0; i < a.segments.size(); ++i) {
        if (a.segments[i].size() != b.segments[i].size()) return false;
        if (!a.segments[i].empty() &&
            std::memcmp(a.segments[i].data(), b.segments[i].data(), a.segments[i].size()) != 0)
            return false;
    }
    return true;
}

class JsonColumnsCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "jsoncols.v1";
        d.name = "JSONL template + field columns";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description =
            "发现扁平 JSONL 的重复记录模板与字段边界，按字段分列；严格模板一致才编码，"
            "否则候选失败并由其他图/后端兜底。字段字节保持原样，不重排、不丢修饰。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() < 2 || input.size() > kJsonLimit) fail("JSONL 输入大小无效");
        const bool trailing_newline = input.back() == '\n';
        std::size_t begin = 0;
        std::vector<LineShape> shapes;
        struct Row { std::vector<ByteView> values; };
        std::vector<Row> rows;
        LineShape template_shape;
        bool have_template = false;
        for (std::size_t end = 0; end <= input.size();) {
            std::size_t nl = end;
            while (nl < input.size() && input[nl] != '\n') ++nl;
            if (nl == input.size() && end == input.size() && trailing_newline) break;
            ByteView line = input.subspan(end, nl - end);
            LineShape shape;
            if (!parse_flat_object(line, shape)) fail("不是统一的扁平 JSONL 记录");
            if (shape.values.size() > kMaxFields) fail("JSONL 字段过多");
            if (!have_template) {
                template_shape = shape;
                have_template = true;
            } else if (!same_segments(template_shape, shape)) {
                fail("JSONL 记录模板不一致");
            }
            if (rows.size() >= kMaxRows) fail("JSONL 行数过多");
            rows.push_back({std::move(shape.values)});
            if (nl == input.size()) break;
            end = nl + 1;
        }
        if (!have_template || rows.size() < 2) fail("JSONL 需要至少两行记录");

        const std::size_t fields = template_shape.values.size();
        std::vector<Bytes> columns(fields);
        std::uint64_t total = 0;
        for (std::size_t field = 0; field < fields; ++field) {
            auto& column = columns[field];
            for (std::size_t r = 0; r < rows.size(); ++r) {
                if (r) column.push_back('\n');
                const auto value = rows[r].values[field];
                column.insert(column.end(), value.begin(), value.end());
            }
            total += column.size();
            if (total > kJsonOutputLimit) fail("JSONL 列数据超过限制");
        }

        Bytes payload;
        payload.reserve(static_cast<std::size_t>(total));
        for (const auto& column : columns) payload.insert(payload.end(), column.begin(), column.end());

        Bytes metadata;
        put_u32(metadata, static_cast<std::uint32_t>(fields));
        put_u32(metadata, static_cast<std::uint32_t>(rows.size()));
        put_u8(metadata, trailing_newline ? 1 : 0);
        for (const auto& segment : template_shape.segments) {
            put_varint(metadata, segment.size());
            metadata.insert(metadata.end(), segment.begin(), segment.end());
        }
        for (const auto& column : columns) put_varint(metadata, column.size());

        EncodeResult result;
        result.data = std::move(payload);
        result.metadata = std::move(metadata);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader m(metadata);
        const std::uint32_t fields = m.u32();
        const std::uint32_t rows = m.u32();
        const bool trailing_newline = m.u8() != 0;
        if (!fields || fields > kMaxFields || !rows || rows > kMaxRows) fail("JSONL 元数据无效");
        std::vector<ByteView> segments;
        segments.reserve(fields + 1);
        for (std::uint32_t i = 0; i <= fields; ++i) {
            const auto len = m.varint();
            if (len > kJsonLimit) fail("JSONL 模板段过长");
            segments.push_back(m.bytes(static_cast<std::size_t>(len)));
        }
        std::vector<std::size_t> lengths;
        lengths.reserve(fields);
        std::uint64_t total = 0;
        for (std::uint32_t i = 0; i < fields; ++i) {
            const auto len = m.varint();
            if (len > kJsonLimit || total + len > kJsonLimit) fail("JSONL 列长度无效");
            lengths.push_back(static_cast<std::size_t>(len));
            total += len;
        }
        m.expect_end();
        if (input.size() != total) fail("JSONL 列数据长度不匹配");

        // Split each column into row values (raw JSON scalars never contain a
        // literal newline; strings escape it as backslash-n).
        std::vector<std::vector<ByteView>> columns(fields);
        std::size_t off = 0;
        for (std::uint32_t f = 0; f < fields; ++f) {
            const std::size_t len = lengths[f];
            ByteView column = input.subspan(off, len);
            off += len;
            auto& values = columns[f];
            values.reserve(rows);
            std::size_t start = 0;
            for (std::uint32_t r = 0; r < rows; ++r) {
                if (r + 1 == rows) {
                    values.push_back(column.subspan(start));
                    start = column.size();
                    break;
                }
                std::size_t nl = start;
                while (nl < column.size() && column[nl] != '\n') ++nl;
                if (nl == column.size()) fail("JSONL 列的行数不足");
                values.push_back(column.subspan(start, nl - start));
                start = nl + 1;
            }
            if (start != column.size()) fail("JSONL 列尾有多余字节");
        }

        Bytes out;
        out.reserve(input.size() + rows * 16);
        for (std::uint32_t r = 0; r < rows; ++r) {
            for (std::uint32_t f = 0; f < fields; ++f) {
                const auto seg = segments[f];
                out.insert(out.end(), seg.begin(), seg.end());
                const auto value = columns[f][r];
                out.insert(out.end(), value.begin(), value.end());
            }
            const auto suffix = segments[fields];
            out.insert(out.end(), suffix.begin(), suffix.end());
            if (r + 1 < rows || trailing_newline) out.push_back('\n');
            if (out.size() > kJsonOutputLimit + 1) fail("JSONL 解码输出超过限制");
        }
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_jsoncols_codec() {
    CodecRegistry::instance().add(std::make_unique<JsonColumnsCodec>());
}

} // namespace ac
