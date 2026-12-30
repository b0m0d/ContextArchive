// Generic line-template discovery + typed columns.
//
// Unlike jsoncols.v1 (flat JSONL only), this transform discovers repeated line
// templates in any line-oriented block, including mixed blocks (JSONL + CSV +
// YAML + plain lines).  A line is tokenized into literal segments and variable
// values: quoted strings (quotes stay literal, inner bytes are the value),
// ISO-8601 UTC timestamps, fixed decimals, integers and long hex runs.  Lines
// with the same literal skeleton share a template; the variable slots become
// columns, and each column chooses a reversible typed encoding (enum, delta /
// varint integers, fixed-decimal, timestamp-delta, hex, zero-padded int, raw).
// Lines whose template is unique stay literal.  Nothing is dropped; decoder
// expands the same template and values in original line order.
//
// The entire self-describing container is the transform payload, so the
// mature backend's LZMA2 terminal compresses templates, type headers and
// columns together.  Candidate admission is still decided by real whole-block
// archive bytes in the caller; a non-record block fails quickly (template
// coverage gate) and falls back.
#include "ac/registry.hpp"
#include "open_structure.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kRecordLimit = std::size_t(128) << 20;
constexpr std::size_t kRecordOutputLimit = std::size_t(128) << 20;
constexpr std::size_t kMaxTemplates = 1'000'000;
constexpr std::size_t kMaxSlots = 1024;
constexpr std::size_t kMaxRows = 10'000'000;
constexpr std::size_t kMaxLines = 5'000'000;

enum ColType : uint8_t {
    Raw = 0,
    Enum = 1,
    IntVarint = 2,
    IntDelta = 3,
    TimestampDelta = 4,
    FloatVarint = 5,
    FloatDelta = 6,
    Hex = 7,
    PaddedVarint = 8,
    PaddedDelta = 9,
};

uint64_t zigzag(int64_t v) {
    return (static_cast<uint64_t>(v) << 1) ^ static_cast<uint64_t>(v >> 63);
}
int64_t unzigzag(uint64_t u) {
    return static_cast<int64_t>((u >> 1) ^ (0ull - (u & 1ull)));
}
bool ascii_digit(uint8_t c) { return c >= '0' && c <= '9'; }
bool ascii_hex(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
bool ascii_alnum(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
bool token_boundary(const ByteView& line, std::size_t i) {
    if (i == 0) return true;
    const uint8_t p = line[i - 1];
    return !(ascii_alnum(p) || p == '_' || p == '-');
}

int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
}
void civil_from_days(int64_t z, int& y, unsigned& m, unsigned& d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = static_cast<int>(yoe) + static_cast<int>(era) * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2);
}
bool parse_two(const ByteView& v, std::size_t i, int& out) {
    if (i + 1 >= v.size() || !ascii_digit(v[i]) || !ascii_digit(v[i + 1])) return false;
    out = (v[i] - '0') * 10 + (v[i + 1] - '0');
    return true;
}
bool parse_four(const ByteView& v, std::size_t i, int& out) {
    if (i + 3 >= v.size()) return false;
    int n = 0;
    for (int k = 0; k < 4; ++k) {
        if (!ascii_digit(v[i + k])) return false;
        n = n * 10 + (v[i + k] - '0');
    }
    out = n;
    return true;
}
bool parse_timestamp(const ByteView& v, int64_t& epoch) {
    if (v.size() != 20 || v[4] != '-' || v[7] != '-' || v[10] != 'T' ||
        v[13] != ':' || v[16] != ':' || v[19] != 'Z')
        return false;
    int y, mo, d, h, mi, s;
    if (!parse_four(v, 0, y) || !parse_two(v, 5, mo) || !parse_two(v, 8, d) ||
        !parse_two(v, 11, h) || !parse_two(v, 14, mi) || !parse_two(v, 17, s))
        return false;
    if (y < 1970 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > 31 ||
        h > 23 || mi > 59 || s > 59)
        return false;
    static const unsigned mdays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    unsigned dim = mdays[mo];
    if (mo == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) dim = 29;
    if (static_cast<unsigned>(d) > dim) return false;
    epoch = days_from_civil(y, static_cast<unsigned>(mo), static_cast<unsigned>(d)) * 86400 +
            h * 3600 + mi * 60 + s;
    return true;
}
std::string format_timestamp(int64_t epoch) {
    int64_t days = epoch / 86400;
    int64_t sec = epoch % 86400;
    if (sec < 0) { sec += 86400; --days; }
    int y; unsigned m, d;
    civil_from_days(days, y, m, d);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02uT%02d:%02d:%02dZ", y, m, d,
                  static_cast<int>(sec / 3600), static_cast<int>((sec % 3600) / 60),
                  static_cast<int>(sec % 60));
    return std::string(buf);
}

bool parse_int_canonical(const ByteView& v, int64_t& out) {
    if (v.empty()) return false;
    std::size_t i = 0;
    bool neg = false;
    if (v[0] == '-') { neg = true; i = 1; }
    if (i >= v.size()) return false;
    if (v.size() - i > 1 && v[i] == '0') return false;
    if (neg && v.size() == 2 && v[1] == '0') return false;
    uint64_t mag = 0;
    for (; i < v.size(); ++i) {
        if (!ascii_digit(v[i])) return false;
        if (mag > (std::numeric_limits<uint64_t>::max() - 9) / 10) return false;
        mag = mag * 10 + static_cast<unsigned>(v[i] - '0');
    }
    const uint64_t limit = neg ? (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1)
                               : static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (mag > limit) return false;
    out = neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
    return true;
}

std::string format_fixed(int64_t scaled, int scale) {
    if (scale <= 0 || scale > 18) return {};
    bool neg = scaled < 0;
    const uint64_t mag = neg ? (0ull - static_cast<uint64_t>(scaled)) : static_cast<uint64_t>(scaled);
    uint64_t pow10 = 1;
    for (int i = 0; i < scale; ++i) pow10 *= 10;
    const uint64_t whole = mag / pow10;
    const uint64_t frac = mag % pow10;
    std::string out = (neg ? "-" : "") + std::to_string(whole) + ".";
    std::string f = std::to_string(frac);
    if (f.size() < static_cast<std::size_t>(scale))
        out.append(static_cast<std::size_t>(scale) - f.size(), '0');
    out += f;
    return out;
}
bool parse_fixed(const ByteView& v, int& scale_out, int64_t& scaled_out) {
    if (v.empty()) return false;
    std::size_t i = 0;
    bool neg = false;
    if (v[0] == '-') { neg = true; i = 1; }
    const std::size_t int_start = i;
    while (i < v.size() && ascii_digit(v[i])) ++i;
    if (i == int_start || i >= v.size() || v[i] != '.') return false;
    // canonical integer part: no leading zeros unless exactly "0"
    if (i - int_start > 1 && v[int_start] == '0') return false;
    ++i;
    const std::size_t frac_start = i;
    while (i < v.size() && ascii_digit(v[i])) ++i;
    if (i != v.size() || i - frac_start == 0 || i - frac_start > 9) return false;
    const int scale = static_cast<int>(i - frac_start);
    uint64_t mag = 0;
    for (std::size_t k = (neg ? 1 : 0); k < v.size(); ++k) {
        if (v[k] == '.') continue;
        if (mag > (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - 9ull) / 10ull)
            return false;
        mag = mag * 10 + static_cast<unsigned>(v[k] - '0');
    }
    if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;
    const int64_t scaled = neg ? -static_cast<int64_t>(mag) : static_cast<int64_t>(mag);
    if (format_fixed(scaled, scale) != std::string(reinterpret_cast<const char*>(v.data()), v.size()))
        return false;
    scale_out = scale;
    scaled_out = scaled;
    return true;
}

bool parse_padded(const ByteView& v, int& width_out, uint64_t& value_out) {
    if (v.empty() || v.size() > 18) return false;
    uint64_t value = 0;
    for (uint8_t c : v) {
        if (!ascii_digit(c)) return false;
        if (value > (std::numeric_limits<uint64_t>::max() - 9) / 10) return false;
        value = value * 10 + static_cast<unsigned>(c - '0');
    }
    width_out = static_cast<int>(v.size());
    value_out = value;
    return true;
}
std::string format_padded(uint64_t value, int width) {
    std::string s = std::to_string(value);
    if (s.size() > static_cast<std::size_t>(width)) return {};
    if (s.size() < static_cast<std::size_t>(width))
        s.insert(0, static_cast<std::size_t>(width) - s.size(), '0');
    return s;
}

struct Tokenized {
    std::vector<ByteView> lits;
    std::vector<ByteView> vals;
};

std::size_t match_int(const ByteView& s, std::size_t i, std::size_t& end) {
    std::size_t j = i;
    if (j < s.size() && s[j] == '-') ++j;
    const std::size_t ds = j;
    while (j < s.size() && ascii_digit(s[j])) ++j;
    if (j == ds) return 0;
    end = j;
    return end - i;
}
std::size_t match_float(const ByteView& s, std::size_t i, std::size_t& end) {
    std::size_t j = i;
    if (j < s.size() && s[j] == '-') ++j;
    const std::size_t ds = j;
    while (j < s.size() && ascii_digit(s[j])) ++j;
    if (j == ds || j >= s.size() || s[j] != '.') return 0;
    ++j;
    const std::size_t fs = j;
    while (j < s.size() && ascii_digit(s[j])) ++j;
    if (j == fs) return 0;
    end = j;
    return end - i;
}
std::size_t match_timestamp(const ByteView& s, std::size_t i, std::size_t& end) {
    if (i + 20 > s.size()) return 0;
    int64_t epoch = 0;
    if (!parse_timestamp(s.subspan(i, 20), epoch)) return 0;
    end = i + 20;
    return 20;
}
std::size_t match_hex(const ByteView& s, std::size_t i, std::size_t& end) {
    std::size_t j = i;
    while (j < s.size() && ascii_hex(s[j])) ++j;
    if (j - i < 8) return 0;
    end = j;
    return end - i;
}
std::size_t match_word(const ByteView& s, std::size_t i, std::size_t& end) {
    if (i >= s.size()) return 0;
    const uint8_t c = s[i];
    if (!(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return 0;
    std::size_t j = i + 1;
    while (j < s.size() && (s[j] == '_' || ascii_alnum(s[j]))) ++j;
    end = j;
    return end - i;
}

void tokenize_line(const ByteView& line, Tokenized& out) {
    out.lits.clear();
    out.vals.clear();
    const std::size_t n = line.size();
    std::size_t lit_start = 0;
    std::size_t i = 0;
    while (i < n) {
        const uint8_t c = line[i];
        if (c == '"') {
            std::size_t j = i + 1;
            bool closed = false;
            while (j < n) {
                if (line[j] == '\\') {
                    if (j + 1 >= n) break;
                    j += 2;
                    continue;
                }
                if (line[j] == '"') { closed = true; break; }
                ++j;
            }
            if (closed) {
                out.lits.push_back(line.subspan(lit_start, (i + 1) - lit_start));
                out.vals.push_back(line.subspan(i + 1, j - (i + 1)));
                lit_start = j; // closing quote belongs to the next literal
                i = j + 1;
                continue;
            }
            ++i;
            continue;
        }
        if (token_boundary(line, i)) {
            std::size_t end = 0;
            if (c == '-' || ascii_digit(c)) {
                if (match_timestamp(line, i, end) || match_float(line, i, end) || match_int(line, i, end)) {
                    out.lits.push_back(line.subspan(lit_start, i - lit_start));
                    out.vals.push_back(line.subspan(i, end - i));
                    lit_start = end;
                    i = end;
                    continue;
                }
            } else if (ascii_hex(c)) {
                if (match_hex(line, i, end)) {
                    out.lits.push_back(line.subspan(lit_start, i - lit_start));
                    out.vals.push_back(line.subspan(i, end - i));
                    lit_start = end;
                    i = end;
                    continue;
                }
                if (match_word(line, i, end)) {
                    out.lits.push_back(line.subspan(lit_start, i - lit_start));
                    out.vals.push_back(line.subspan(i, end - i));
                    lit_start = end;
                    i = end;
                    continue;
                }
            } else if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
                if (match_word(line, i, end)) {
                    out.lits.push_back(line.subspan(lit_start, i - lit_start));
                    out.vals.push_back(line.subspan(i, end - i));
                    lit_start = end;
                    i = end;
                    continue;
                }
            }
        }
        ++i;
    }
    out.lits.push_back(line.subspan(lit_start));
}

std::string template_key(const Tokenized& t) {
    std::string key;
    for (const auto lit : t.lits) {
        // 4-byte little-endian length + bytes; literal segments are unique.
        const std::uint32_t len = static_cast<std::uint32_t>(lit.size());
        key.append(reinterpret_cast<const char*>(&len), 4);
        key.append(reinterpret_cast<const char*>(lit.data()), lit.size());
    }
    return key;
}

bool same_hex_case(const std::vector<ByteView>& vals, std::size_t& hexlen, bool& upper) {
    hexlen = vals[0].size();
    if (hexlen < 2 || (hexlen & 1) || hexlen > 1 << 20) return false;
    bool has_lo = false, has_hi = false;
    for (const auto v : vals) {
        if (v.size() != hexlen) return false;
        for (uint8_t c : v) {
            if (!ascii_hex(c)) return false;
            if (c >= 'a' && c <= 'f') has_lo = true;
            if (c >= 'A' && c <= 'F') has_hi = true;
        }
    }
    if (has_lo && has_hi) return false;
    upper = has_hi;
    return true;
}

void raw_column(const std::vector<ByteView>& vals, Bytes& out) {
    Bytes joined;
    std::size_t total = 0;
    for (const auto v : vals) total += v.size();
    joined.reserve(total + vals.size());
    for (std::size_t i = 0; i < vals.size(); ++i) {
        if (i) joined.push_back('\n');
        joined.insert(joined.end(), vals[i].begin(), vals[i].end());
    }
    out.push_back(Raw);
    put_varint(out, joined.size());
    out.insert(out.end(), joined.begin(), joined.end());
}

void encode_column(const std::vector<ByteView>& vals, Bytes& out) {
    if (vals.empty()) fail("recordcols 空列");
    Bytes best;
    raw_column(vals, best);
    auto consider = [&](Bytes&& candidate) {
        if (candidate.size() < best.size()) best = std::move(candidate);
    };
    const std::size_t rows = vals.size();

    // Enum: small repeated string sets.
    {
        std::unordered_map<std::string_view, std::uint32_t> index;
        std::vector<ByteView> dict;
        bool ok = true;
        for (const auto v : vals) {
            const std::string_view sv(reinterpret_cast<const char*>(v.data()), v.size());
            auto it = index.find(sv);
            if (it == index.end()) {
                if (dict.size() >= 256) { ok = false; break; }
                index.emplace(sv, static_cast<std::uint32_t>(dict.size()));
                dict.push_back(v);
            }
        }
        if (ok) {
            Bytes b;
            b.push_back(Enum);
            put_varint(b, dict.size());
            for (const auto d : dict) {
                put_varint(b, d.size());
                b.insert(b.end(), d.begin(), d.end());
            }
            for (const auto v : vals) {
                const std::string_view sv(reinterpret_cast<const char*>(v.data()), v.size());
                b.push_back(static_cast<std::uint8_t>(index.find(sv)->second));
            }
            (void)rows;
            consider(std::move(b));
        }
    }

    // Timestamp-delta.
    {
        std::vector<int64_t> ts;
        bool ok = true;
        ts.reserve(rows);
        for (const auto v : vals) {
            int64_t e = 0;
            if (!parse_timestamp(v, e)) { ok = false; break; }
            ts.push_back(e);
        }
        if (ok) {
            Bytes b;
            b.push_back(TimestampDelta);
            put_varint(b, static_cast<uint64_t>(ts[0]));
            for (std::size_t i = 1; i < rows; ++i) {
                if (ts[i] - ts[i - 1] > std::numeric_limits<int64_t>::max() ||
                    ts[i] - ts[i - 1] < std::numeric_limits<int64_t>::min()) { ok = false; break; }
                put_varint(b, zigzag(ts[i] - ts[i - 1]));
            }
            if (ok) consider(std::move(b));
        }
    }

    // Canonical integers: varint and delta candidates.
    {
        std::vector<int64_t> nums;
        bool ok = true;
        nums.reserve(rows);
        for (const auto v : vals) {
            int64_t x = 0;
            if (!parse_int_canonical(v, x)) { ok = false; break; }
            nums.push_back(x);
        }
        if (ok) {
            Bytes bv, bd;
            bv.push_back(IntVarint);
            bd.push_back(IntDelta);
            for (std::size_t i = 0; i < rows; ++i) put_varint(bv, zigzag(nums[i]));
            put_varint(bd, zigzag(nums[0]));
            bool delta_ok = true;
            for (std::size_t i = 1; i < rows; ++i) {
                const int64_t prev = nums[i - 1];
                if ((nums[i] > 0 && prev < nums[i] - std::numeric_limits<int64_t>::max()) ||
                    (nums[i] < 0 && prev > nums[i] - std::numeric_limits<int64_t>::min())) {
                    delta_ok = false;
                    break;
                }
                put_varint(bd, zigzag(nums[i] - prev));
            }
            consider(std::move(bv));
            if (delta_ok) consider(std::move(bd));
        }
    }

    // Fixed decimals with the same fractional scale.
    {
        std::vector<int64_t> nums;
        int scale = -1;
        bool ok = true;
        nums.reserve(rows);
        for (const auto v : vals) {
            int sc = 0; int64_t x = 0;
            if (!parse_fixed(v, sc, x)) { ok = false; break; }
            if (scale < 0) scale = sc;
            if (sc != scale) { ok = false; break; }
            nums.push_back(x);
        }
        if (ok && scale > 0) {
            Bytes bv, bd;
            bv.push_back(FloatVarint);
            put_varint(bv, static_cast<uint64_t>(scale));
            bd.push_back(FloatDelta);
            put_varint(bd, static_cast<uint64_t>(scale));
            for (std::size_t i = 0; i < rows; ++i) put_varint(bv, zigzag(nums[i]));
            put_varint(bd, zigzag(nums[0]));
            bool delta_ok = true;
            for (std::size_t i = 1; i < rows; ++i) {
                const int64_t prev = nums[i - 1];
                if ((nums[i] > 0 && prev < nums[i] - std::numeric_limits<int64_t>::max()) ||
                    (nums[i] < 0 && prev > nums[i] - std::numeric_limits<int64_t>::min())) {
                    delta_ok = false;
                    break;
                }
                put_varint(bd, zigzag(nums[i] - prev));
            }
            consider(std::move(bv));
            if (delta_ok) consider(std::move(bd));
        }
    }

    // Hex strings (fixed even length, consistent letter case).
    {
        std::size_t hexlen = 0;
        bool upper = false;
        if (same_hex_case(vals, hexlen, upper)) {
            Bytes b;
            b.push_back(Hex);
            b.push_back(upper ? 1 : 0);
            put_varint(b, hexlen);
            static const char* lo = "0123456789abcdef";
            static const char* hi = "0123456789ABCDEF";
            const char* digits = upper ? hi : lo;
            std::size_t before = b.size();
            b.resize(before + rows * (hexlen / 2));
            std::size_t at = before;
            for (const auto v : vals) {
                for (std::size_t i = 0; i < hexlen; i += 2) {
                    auto hv = [](uint8_t c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
                    b[at++] = static_cast<std::uint8_t>((hv(v[i]) << 4) | hv(v[i + 1]));
                }
            }
            (void)digits;
            consider(std::move(b));
        }
    }

    // Zero-padded fixed-width integers (e.g. /item/00, cluster-07, shard=06).
    {
        int width = -1;
        std::vector<uint64_t> nums;
        bool ok = true;
        nums.reserve(rows);
        for (const auto v : vals) {
            int w = 0; uint64_t x = 0;
            if (!parse_padded(v, w, x)) { ok = false; break; }
            if (width < 0) width = w;
            if (w != width) { ok = false; break; }
            nums.push_back(x);
        }
        if (ok && width > 0 && width <= 18) {
            Bytes bv, bd;
            bv.push_back(PaddedVarint);
            put_varint(bv, static_cast<uint64_t>(width));
            bd.push_back(PaddedDelta);
            put_varint(bd, static_cast<uint64_t>(width));
            for (std::size_t i = 0; i < rows; ++i) put_varint(bv, nums[i]);
            put_varint(bd, nums[0]);
            bool delta_ok = true;
            for (std::size_t i = 1; i < rows; ++i) {
                if (nums[i] >= nums[i - 1]) put_varint(bd, nums[i] - nums[i - 1]);
                else { delta_ok = false; break; }
            }
            consider(std::move(bv));
            if (delta_ok) consider(std::move(bd));
        }
    }

    out.insert(out.end(), best.begin(), best.end());
}

void split_raw_column(const ByteView& data, std::uint32_t rows, std::vector<Bytes>& out) {
    std::size_t start = 0;
    out.clear();
    out.reserve(rows);
    for (std::uint32_t r = 0; r < rows; ++r) {
        if (r + 1 == rows) {
            out.emplace_back(data.begin() + static_cast<std::ptrdiff_t>(start), data.end());
            return;
        }
        std::size_t nl = start;
        while (nl < data.size() && data[nl] != '\n') ++nl;
        if (nl == data.size()) fail("recordcols raw 列行数不足");
        out.emplace_back(data.begin() + static_cast<std::ptrdiff_t>(start),
                         data.begin() + static_cast<std::ptrdiff_t>(nl));
        start = nl + 1;
    }
    if (start != data.size()) fail("recordcols raw 列尾多余");
}

void decode_column(Reader& r, uint8_t type, std::uint32_t rows, std::vector<Bytes>& out, size_t* budget=nullptr) {
    auto spend=[&](size_t n){if(budget)openstruct::charge(*budget,n);};
    if (!rows || rows > kMaxRows) fail("recordcols 行数无效");
    out.clear();
    out.reserve(rows);
    switch (type) {
        case Raw: {
            const auto len = r.varint();
            if (len > kRecordLimit) fail("recordcols raw 长度无效");
            if(budget){if(len<rows-1)fail("record ports: row lengths");spend(size_t(len)-(rows-1));}
            split_raw_column(r.bytes(static_cast<std::size_t>(len)), rows, out);
            break;
        }
        case Enum: {
            const auto count = r.varint();
            if (!count || count > 256) fail("recordcols enum 字典无效");
            std::vector<Bytes> dict;
            dict.reserve(static_cast<std::size_t>(count));
            for (std::uint64_t i = 0; i < count; ++i) {
                const auto len = r.varint();
                if (len > kRecordLimit) fail("recordcols enum 长度无效");
                const auto view = r.bytes(static_cast<std::size_t>(len));
                dict.emplace_back(view.begin(), view.end());
            }
            for (std::uint32_t i = 0; i < rows; ++i) {
                const auto idx = r.u8();
                if (idx >= dict.size()) fail("recordcols enum 索引无效");
                spend(dict[idx].size());out.push_back(dict[idx]);
            }
            break;
        }
        case IntVarint: {
            for (std::uint32_t i = 0; i < rows; ++i) {
                const int64_t x = unzigzag(r.varint());
                const std::string s = std::to_string(x);
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        case IntDelta: {
            int64_t cur = unzigzag(r.varint());
            for (std::uint32_t i = 0; i < rows; ++i) {
                if (i) {
                    const int64_t d = unzigzag(r.varint());
                    if ((d > 0 && cur > std::numeric_limits<int64_t>::max() - d) ||
                        (d < 0 && cur < std::numeric_limits<int64_t>::min() - d))
                        fail("recordcols int delta 溢出");
                    cur += d;
                }
                const std::string s = std::to_string(cur);
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        case TimestampDelta: {
            int64_t cur = static_cast<int64_t>(r.varint());
            for (std::uint32_t i = 0; i < rows; ++i) {
                if (i) {
                    const int64_t d = unzigzag(r.varint());
                    if ((d > 0 && cur > std::numeric_limits<int64_t>::max() - d) ||
                        (d < 0 && cur < std::numeric_limits<int64_t>::min() - d))
                        fail("recordcols timestamp delta 溢出");
                    cur += d;
                }
                const std::string s = format_timestamp(cur);
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        case FloatVarint:
        case FloatDelta: {
            const auto scale = r.varint();
            if (!scale || scale > 18) fail("recordcols float scale 无效");
            int64_t cur = unzigzag(r.varint());
            for (std::uint32_t i = 0; i < rows; ++i) {
                if (type == FloatDelta && i) {
                    const int64_t d = unzigzag(r.varint());
                    if ((d > 0 && cur > std::numeric_limits<int64_t>::max() - d) ||
                        (d < 0 && cur < std::numeric_limits<int64_t>::min() - d))
                        fail("recordcols float delta 溢出");
                    cur += d;
                } else if (type == FloatVarint && i) {
                    cur = unzigzag(r.varint());
                }
                const std::string s = format_fixed(cur, static_cast<int>(scale));
                if (s.empty()) fail("recordcols float 格式无效");
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        case Hex: {
            const bool upper = r.u8() != 0;
            const auto hexlen = r.varint();
            if (!hexlen || (hexlen & 1) || hexlen > kRecordLimit) fail("recordcols hex 长度无效");
            static const char* lo = "0123456789abcdef";
            static const char* hi = "0123456789ABCDEF";
            const char* digits = upper ? hi : lo;
            for (std::uint32_t row = 0; row < rows; ++row) {
                const auto view = r.bytes(static_cast<std::size_t>(hexlen / 2));
                std::string s;
                if(budget&&hexlen>*budget)fail("record ports: hex output");
                s.resize(static_cast<std::size_t>(hexlen));
                for (std::size_t i = 0; i < view.size(); ++i) {
                    s[2 * i] = digits[view[i] >> 4];
                    s[2 * i + 1] = digits[view[i] & 15];
                }
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        case PaddedVarint:
        case PaddedDelta: {
            const auto width = r.varint();
            if (!width || width > 18) fail("recordcols padded width 无效");
            uint64_t cur = r.varint();
            for (std::uint32_t i = 0; i < rows; ++i) {
                if (type == PaddedDelta && i) {
                    const auto d = r.varint();
                    if (cur > std::numeric_limits<uint64_t>::max() - d)
                        fail("recordcols padded delta 溢出");
                    cur += d;
                } else if (type == PaddedVarint && i) {
                    cur = r.varint();
                }
                const std::string s = format_padded(cur, static_cast<int>(width));
                if (s.empty()) fail("recordcols padded 格式无效 width=" + std::to_string(width) +
                                    " value=" + std::to_string(cur) + " row=" + std::to_string(i) +
                                    " type=" + std::to_string(static_cast<int>(type)));
                spend(s.size());out.emplace_back(s.begin(), s.end());
            }
            break;
        }
        default:
            fail("recordcols 未知列类型");
    }
}

struct TemplateDef {
    std::uint32_t slots = 0;
    std::uint32_t rows = 0;
    std::vector<Bytes> lits;
    std::vector<std::vector<Bytes>> cols;
};

class RecordColsCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "recordcols.v1";
        d.name = "Line template + typed record columns";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description =
            "从行式字节中发现重复模板（引号内值、时间戳、浮点、整数、十六进制），"
            "模板槽位按类型分列（枚举/差分/varint/时间戳/十六进制/零填充），不重复行退化为字面行；"
            "混合 JSONL/CSV/YAML/日志块也可编码，模板覆盖不足则失败回退。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        return parts(input,nullptr);
    }
    EncodeResult parts(ByteView input, openstruct::Cuts* cuts, bool raw_columns=false, openstruct::Packed* alternate=nullptr) {

        if (input.empty() || input.size() > kRecordLimit) fail("recordcols 输入大小无效");
        const bool trailing = input.back() == '\n';
        std::vector<ByteView> lines;
        lines.reserve(static_cast<std::size_t>(input.size() / 32 + 8));
        std::size_t start = 0;
        for (std::size_t i = 0; i <= input.size(); ++i) {
            if (i == input.size()) {
                if (start == i && trailing) break;
                lines.push_back(input.subspan(start, i - start));
                break;
            }
            if (input[i] == '\n') {
                lines.push_back(input.subspan(start, i - start));
                start = i + 1;
            }
        }
        if (lines.size() < 2 || lines.size() > kMaxLines) fail("recordcols 行数不足");

        struct OldTemplate { std::uint32_t count = 0, first = 0; std::vector<ByteView> lits; };
        std::vector<OldTemplate> old;
        std::unordered_map<std::string, std::uint32_t> key_to_old;
        std::vector<std::uint32_t> line_tid(lines.size());
        Tokenized tok;
        for (std::size_t li = 0; li < lines.size(); ++li) {
            tokenize_line(lines[li], tok);
            if (tok.vals.size() > kMaxSlots) fail("recordcols 槽位过多");
            std::string key = template_key(tok);
            auto it = key_to_old.find(key);
            if (it == key_to_old.end()) {
                if (old.size() >= kMaxTemplates) fail("recordcols 模板过多");
                const std::uint32_t id = static_cast<std::uint32_t>(old.size());
                key_to_old.emplace(std::move(key), id);
                OldTemplate t;
                t.count = 1;
                t.first = static_cast<std::uint32_t>(li);
                t.lits = tok.lits;
                old.push_back(std::move(t));
                line_tid[li] = id;
            } else {
                const std::uint32_t id = it->second;
                old[id].count++;
                line_tid[li] = id;
            }
        }
        std::vector<std::int32_t> old_to_active(old.size(), -1);
        std::uint32_t active_count = 0;
        std::uint64_t covered = 0;
        for (std::size_t i = 0; i < old.size(); ++i) {
            if (old[i].count >= 2) {
                old_to_active[i] = static_cast<std::int32_t>(active_count++);
                covered += old[i].count;
            }
        }
        // Non-record text (novels, XML prose, etc.) has mostly unique line
        // skeletons; fail early instead of emitting a useless container.
        if (!active_count || covered * 5 < lines.size())
            fail("recordcols 重复模板覆盖不足");

        struct Active {
            std::uint32_t slots = 0, rows = 0;
            std::vector<ByteView> lits;
            std::vector<std::vector<ByteView>> cols;
        };
        std::vector<Active> active(active_count);
        for (std::size_t i = 0; i < old.size(); ++i) {
            if (old_to_active[i] < 0) continue;
            auto& a = active[static_cast<std::size_t>(old_to_active[i])];
            a.lits = old[i].lits;
            a.slots = static_cast<std::uint32_t>(old[i].lits.size() - 1);
            a.rows = old[i].count;
            a.cols.resize(a.slots);
        }
        std::vector<std::uint32_t> line_ids(lines.size());
        std::vector<ByteView> literal_lines;
        for (std::size_t li = 0; li < lines.size(); ++li) {
            tokenize_line(lines[li], tok);
            const auto aid = old_to_active[line_tid[li]];
            if (aid < 0) {
                line_ids[li] = active_count;
                literal_lines.push_back(lines[li]);
                continue;
            }
            auto& a = active[static_cast<std::size_t>(aid)];
            if (tok.vals.size() != a.slots) fail("recordcols 槽位数不一致");
            for (std::uint32_t s = 0; s < a.slots; ++s) a.cols[s].push_back(tok.vals[s]);
            line_ids[li] = static_cast<std::uint32_t>(aid);
        }

        if(cuts){
            size_t items=0;
            if(lines.size()>openstruct::maxitems||active_count>openstruct::maxparts)fail("record ports: row cap");
            for(const auto& a:active){
                auto n=uint64_t(a.rows)*a.slots;
                if(n>openstruct::maxitems-items)fail("record ports: cell cap");
                items+=size_t(n);
            }
        }
        auto emit=[&](bool use_raw,openstruct::Cuts* cut){
            Bytes out;
            put_varint(out, active_count);
            for (const auto& a : active) {
                put_varint(out, a.slots);
                put_varint(out, a.rows);
                for (const auto lit : a.lits) {
                    put_varint(out, lit.size());
                    out.insert(out.end(), lit.begin(), lit.end());
                }
                if(cut) cut->end(out.size(),openstruct::Role::Schema);
                for (const auto& col : a.cols) {
                    if (col.size() != a.rows) fail("recordcols 列行数不一致");
                    if(use_raw)raw_column(col,out);else encode_column(col,out);
                    if(cut) cut->end(out.size(),openstruct::Role::Value);
                }
                if (out.size() > kRecordOutputLimit) fail("recordcols 输出超过限制");
            }
            put_varint(out, line_ids.size());
            for (const auto id : line_ids) put_varint(out, id);
            if(cut) cut->end(out.size(),openstruct::Role::Order);
            put_varint(out, literal_lines.size());
            for (const auto line : literal_lines) {
                put_varint(out, line.size());
                out.insert(out.end(), line.begin(), line.end());
            }
            out.push_back(trailing ? 1 : 0);
            if(cut) cut->end(out.size(),openstruct::Role::Literal);
            if (out.size() > kRecordOutputLimit) fail("recordcols 输出超过限制");
            return out;
        };
        Bytes out=emit(raw_columns,cuts);
        if(alternate)alternate->bytes=emit(!raw_columns,&alternate->cuts);
        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {return unpack(input,0);}
    DecodeResult unpack(ByteView input,size_t expected) {
        Reader r(input);size_t budget=expected,items=0;
        const auto active_count = r.varint();
        if (!active_count || active_count > kMaxTemplates) fail("recordcols 模板数无效");
        if(expected&&(active_count>openstruct::maxparts||active_count>r.remaining()/3))fail("record ports: template cap");
        std::vector<TemplateDef> templates;
        templates.reserve(static_cast<std::size_t>(active_count));
        for (std::uint64_t t = 0; t < active_count; ++t) {
            TemplateDef d;
            const auto slots = r.varint();
            const auto rows = r.varint();
            if (slots > kMaxSlots || !rows || rows > kMaxRows) fail("recordcols 模板尺寸无效");
            if(expected){
                if(rows>openstruct::maxitems||rows>expected+1||rows*slots>openstruct::maxitems-items)
                    fail("record ports: cell cap");
                items+=size_t(rows*slots);
            }
            d.slots = static_cast<std::uint32_t>(slots);
            d.rows = static_cast<std::uint32_t>(rows);
            for (std::uint64_t i = 0; i <= slots; ++i) {
                const auto len = r.varint();
                if (len > kRecordLimit) fail("recordcols 模板段过长");
                if(expected){if(len>budget/rows)fail("record ports: literal output");openstruct::charge(budget,size_t(len*rows));}
                const auto v = r.bytes(static_cast<std::size_t>(len));
                d.lits.emplace_back(v.begin(), v.end());
            }
            d.cols.resize(d.slots);
            for (std::uint64_t s = 0; s < slots; ++s)
                decode_column(r, r.u8(), d.rows, d.cols[static_cast<std::size_t>(s)],expected?&budget:nullptr);
            templates.push_back(std::move(d));
        }
        const auto line_count = r.varint();
        if (!line_count || line_count > kMaxLines) fail("recordcols 行数无效");
        if(expected&&(line_count>openstruct::maxitems||line_count>r.remaining()||line_count>expected+1))fail("record ports: line cap");
        std::vector<std::uint32_t> line_ids;
        line_ids.reserve(static_cast<std::size_t>(line_count));
        for (std::uint64_t i = 0; i < line_count; ++i) {
            const auto id = r.varint();
            if (id > active_count) fail("recordcols 行模板 id 无效");
            line_ids.push_back(static_cast<std::uint32_t>(id));
        }
        const auto literal_count = r.varint();
        if (literal_count > line_count) fail("recordcols 字面行数无效");
        std::vector<Bytes> literals;
        literals.reserve(static_cast<std::size_t>(literal_count));
        for (std::uint64_t i = 0; i < literal_count; ++i) {
            const auto len = r.varint();
            if (len > kRecordLimit) fail("recordcols 字面行过长");
            const auto v = r.bytes(static_cast<std::size_t>(len));
            if(expected)openstruct::charge(budget,v.size());
            literals.emplace_back(v.begin(), v.end());
        }
        const bool trailing = r.u8() != 0;
        r.expect_end();
        if(expected){openstruct::charge(budget,size_t(line_count-1)+(trailing?1:0));if(budget)fail("record ports: size mismatch");}

        std::vector<std::uint32_t> pos(static_cast<std::size_t>(active_count), 0);
        std::size_t lit_at = 0;
        Bytes out;
        out.reserve(expected?expected:input.size() + line_count * 8);
        for (std::uint64_t li = 0; li < line_count; ++li) {
            const std::uint32_t id = line_ids[static_cast<std::size_t>(li)];
            if (id == active_count) {
                if (lit_at >= literals.size()) fail("recordcols 字面行不足");
                const auto& line = literals[lit_at++];
                out.insert(out.end(), line.begin(), line.end());
            } else {
                const auto& t = templates[id];
                const std::uint32_t row = pos[id]++;
                if (row >= t.rows) fail("recordcols 模板行数越界");
                for (std::uint32_t s = 0; s < t.slots; ++s) {
                    const auto& lit = t.lits[s];
                    out.insert(out.end(), lit.begin(), lit.end());
                    const auto& val = t.cols[s][row];
                    out.insert(out.end(), val.begin(), val.end());
                }
                const auto& last = t.lits[t.slots];
                out.insert(out.end(), last.begin(), last.end());
            }
            if (li + 1 < line_count || trailing) out.push_back('\n');
            if (out.size() > kRecordOutputLimit + 1) fail("recordcols 解码输出超过限制");
        }
        for (std::uint32_t t = 0; t < active_count; ++t)
            if (pos[t] != templates[t].rows) fail("recordcols 模板行未用尽");
        if (lit_at != literals.size()) fail("recordcols 字面行未用尽");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

Bytes openstruct::record_payload(ByteView in,Cuts& cuts,bool raw_columns){return RecordColsCodec{}.parts(in,&cuts,raw_columns).data;}
void openstruct::record_pair(ByteView in,Packed& typed,Packed& raw){
    typed.bytes=RecordColsCodec{}.parts(in,&typed.cuts,false,&raw).data;
}
Bytes openstruct::record_inverse(ByteView in,size_t expected){return RecordColsCodec{}.unpack(in,expected).data;}

void register_recordcols_codec() {
    CodecRegistry::instance().add(std::make_unique<RecordColsCodec>());
}

} // namespace ac
