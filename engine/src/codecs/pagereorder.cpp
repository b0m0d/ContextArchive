// Page-record context reordering for MediaWiki-like XML blocks.
//
// The transform discovers complete <page>...</page> records (with optional
// custom delimiters), extracts <title> and the first part of <text>, builds a
// hashed TF-IDF feature vector per page, runs deterministic k-means, orders
// clusters by centroid similarity and pages within a cluster by normalized
// title, then emits: header/tail + original page lengths + permutation +
// reordered page bytes.  Decoder inverts the permutation exactly.  Metadata is
// inside the transform payload, so the following WRT/LZMA2 stage compresses
// it.  Everything is gated by actual whole-block bytes in the caller; a block
// without page records fails immediately.
#include "ac/registry.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kPageLimit = std::size_t(128) << 20;
constexpr std::size_t kPageOutputLimit = std::size_t(128) << 20;
constexpr std::size_t kMaxPages = 200'000;
constexpr int kDim = 512;

bool ascii_alpha(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
std::size_t find_bytes(ByteView s, std::size_t from, std::string_view pat) {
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
bool starts_with(ByteView s, std::size_t at, std::string_view pat) {
    return at <= s.size() && pat.size() <= s.size() - at &&
           std::memcmp(s.data() + at, pat.data(), pat.size()) == 0;
}

const std::vector<std::string_view>& stopwords() {
    static const std::vector<std::string_view> words = {
        "the","and","of","to","in","for","on","at","an","by","with","from","as","is","was","were",
        "that","this","are","it","its","or","be","has","had","not","but","which","his","her","their",
        "they","he","she","we","you","also","more","than","into","over","after","before","other","new",
        "first","one","two","can","may","such","when","where","who","what","how","all","some","been",
        "being","only","then","them","there","these","those","about","between","under","during","through",
        "while","up","out","no","so","if","do","does","did","would","could","should","have","will",
        "just","like","made","used","using","use","each","many","most","much","very","well","where",
        "whom","whose","why","because","although","though","however","often","usually","generally",
        "mainly","mostly","several","various","known","called","name","named","part","time","year",
        "years","old","born","died","world","war","united","states","american","national","second",
        "third","century","centuries","area","population","country","city","state","town","village",
        "county","region","north","south","east","west","river","lake","island","mountains","range",
        "district","province","municipality","located","near","around","within","without","along",
        "across","include","includes","including","three","four","five","six","seven","eight","nine","ten"
    };
    return words;
}
bool is_stop(std::string_view token) {
    for (const auto w : stopwords()) if (w == token) return true;
    return false;
}
uint32_t hash_word(std::string_view w) {
    uint32_t h = 2166136261u;
    for (const char c : w) { h ^= static_cast<uint8_t>(c); h *= 16777619u; }
    return h;
}

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s;
    }
    double unit() { return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0); }
    uint32_t below(uint32_t n) { return static_cast<uint32_t>(next() % n); }
};

using Vec = std::array<float, kDim>;

double dot(const Vec& a, const Vec& b) {
    double s = 0;
    for (int i = 0; i < kDim; ++i) s += static_cast<double>(a[i]) * b[i];
    return s;
}

void normalize(Vec& v) {
    double s = 0;
    for (const float x : v) s += static_cast<double>(x) * x;
    if (s <= 0) return;
    const float inv = static_cast<float>(1.0 / std::sqrt(s));
    for (float& x : v) x *= inv;
}

std::string normalize_title(ByteView t) {
    std::string out;
    bool pending_space = false;
    for (uint8_t c : t) {
        if ((c >= '0' && c <= '9') || ascii_alpha(c)) {
            if (pending_space && !out.empty()) out.push_back(' ');
            pending_space = false;
            out.push_back(static_cast<char>(ascii_alpha(c) && c >= 'A' && c <= 'Z' ? c + 32 : c));
        } else {
            pending_space = true;
        }
    }
    return out;
}

void add_tokens(ByteView text, bool title, std::unordered_map<uint16_t, uint32_t>& counts) {
    std::size_t i = 0;
    while (i < text.size()) {
        if (!ascii_alpha(text[i])) { ++i; continue; }
        std::size_t j = i + 1;
        while (j < text.size() && (ascii_alpha(text[j]) || text[j] == '\'')) ++j;
        const std::size_t len = j - i;
        const bool eligible = title ? (len >= 2) : (len >= 4);
        if (eligible) {
            std::string w;
            w.resize(len);
            for (std::size_t k = 0; k < len; ++k) {
                uint8_t c = text[i + k];
                if (c >= 'A' && c <= 'Z') c += 32;
                w[k] = static_cast<char>(c);
            }
            if (!is_stop(w)) {
                const uint16_t bucket = static_cast<uint16_t>(hash_word(w) % kDim);
                ++counts[bucket];
            }
        }
        i = j;
    }
}

class PageReorderCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "pagereorder.v1";
        d.name = "Page-record topic reorder";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.params = {
            {"k", "int", "48", "k-means 主题簇数", "2", "256", ""},
            {"window", "int", "2048", "特征使用的正文前缀字节数", "64", "65536", ""},
        };
        d.description =
            "发现 <page>...</page> 记录，读取 <title>/<text> 前缀构造 TF-IDF 特征，"
            "k-means 聚主题后按簇相似度与标题重排页面；保存原长度与置换，可逐字节还原。"
            "只做记录级上下文重组织，随后由 WRT/LZMA2 压缩，按整块真实字节决定采用。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        if (input.empty() || input.size() > kPageLimit) fail("pagereorder 输入大小无效");
        const std::string open = "<page>";
        const std::string close = "</page>";
        const int k_requested = std::max(2, std::min(256, static_cast<int>(params.get_int("k", 48))));
        const std::size_t window = static_cast<std::size_t>(
            std::max(64, std::min(65536, static_cast<int>(params.get_int("window", 2048)))));

        std::vector<std::size_t> starts, clean_ends;
        std::size_t pos = 0;
        while (true) {
            const std::size_t s = find_bytes(input, pos, open);
            if (s == std::string_view::npos) break;
            const std::size_t e = find_bytes(input, s + open.size(), close);
            if (e == std::string_view::npos) break;
            starts.push_back(s);
            clean_ends.push_back(e + close.size());
            pos = e + close.size();
            if (starts.size() > kMaxPages) fail("pagereorder 页面过多");
        }
        const std::size_t n = starts.size();
        if (n < 2) fail("pagereorder 未发现足够的页面记录");

        struct Span { std::size_t begin, end; };
        std::vector<Span> records(n);
        for (std::size_t i = 0; i < n; ++i) {
            records[i].begin = starts[i];
            records[i].end = (i + 1 < n) ? starts[i + 1] : clean_ends[i];
        }
        const std::size_t header_end = starts.front();
        const std::size_t tail_begin = clean_ends.back();
        std::vector<std::string> titles(n);
        std::vector<Vec> features(n);
        std::array<std::uint32_t, kDim> df{};
        for (std::size_t i = 0; i < n; ++i) {
            const ByteView page = input.subspan(records[i].begin, clean_ends[i] - records[i].begin);
            titles[i].clear();
            const std::size_t ts = find_bytes(page, 0, "<title>");
            if (ts != std::string_view::npos) {
                const std::size_t te = find_bytes(page, ts + 7, "</title>");
                if (te != std::string_view::npos)
                    titles[i] = normalize_title(page.subspan(ts + 7, te - (ts + 7)));
            }
            ByteView text;
            const std::size_t xs = find_bytes(page, 0, "<text");
            if (xs != std::string_view::npos) {
                const std::size_t gt = find_bytes(page, xs + 5, ">");
                if (gt != std::string_view::npos) {
                    const std::size_t xe = find_bytes(page, gt + 1, "</text>");
                    if (xe != std::string_view::npos)
                        text = page.subspan(gt + 1, std::min(window, xe - (gt + 1)));
                }
            }
            std::unordered_map<uint16_t, std::uint32_t> tc, bc;
            if (ts != std::string_view::npos) {
                // Tokenize raw title region including tags (matches the probe's
                // title bytes; markup words are harmless but consistent).
                const std::size_t te = find_bytes(page, ts + 7, "</title>");
                if (te != std::string_view::npos) add_tokens(page.subspan(ts + 7, te - (ts + 7)), true, tc);
            }
            add_tokens(text, false, bc);
            for (const auto& [b, c] : tc) {
                features[i][b] += 3.0f * (1.0f + std::log(static_cast<float>(c)));
                ++df[b];
            }
            for (const auto& [b, c] : bc) {
                features[i][b] += 1.0f * (1.0f + std::log(static_cast<float>(c)));
                if (!tc.count(b)) ++df[b];
            }
        }
        for (std::size_t i = 0; i < n; ++i) {
            for (int b = 0; b < kDim; ++b) {
                if (features[i][b] != 0) {
                    const float idf = static_cast<float>(std::log((1.0 + n) / (1.0 + df[b])) + 1.0);
                    features[i][b] *= idf;
                }
            }
            normalize(features[i]);
        }

        // Deterministic k-means++ / Lloyd.
        const int k = std::min<int>(k_requested, static_cast<int>(n));
        Rng rng(0x9e3779b97f4a7c15ull ^ 20261223ull);
        std::vector<Vec> centers(static_cast<std::size_t>(k));
        centers[0] = features[rng.below(static_cast<uint32_t>(n))];
        std::vector<double> d2(n, std::numeric_limits<double>::infinity());
        for (int c = 1; c < k; ++c) {
            const Vec& last = centers[static_cast<std::size_t>(c - 1)];
            double sum = 0;
            for (std::size_t i = 0; i < n; ++i) {
                const double dist = std::max(0.0, 1.0 - dot(features[i], last));
                d2[i] = std::min(d2[i], dist);
                sum += d2[i];
            }
            std::size_t pick = 0;
            if (sum > 0) {
                const double target = rng.unit() * sum;
                double acc = 0;
                for (std::size_t i = 0; i < n; ++i) {
                    acc += d2[i];
                    if (acc >= target) { pick = i; break; }
                }
            } else {
                pick = rng.below(static_cast<uint32_t>(n));
            }
            centers[static_cast<std::size_t>(c)] = features[pick];
        }
        std::vector<int> assign(n, 0);
        for (int iter = 0; iter < 20; ++iter) {
            bool changed = false;
            for (std::size_t i = 0; i < n; ++i) {
                int best = 0;
                double best_dot = dot(features[i], centers[0]);
                for (int c = 1; c < k; ++c) {
                    const double v = dot(features[i], centers[static_cast<std::size_t>(c)]);
                    if (v > best_dot) { best_dot = v; best = c; }
                }
                if (assign[i] != best) { assign[i] = best; changed = true; }
            }
            std::vector<Vec> next(static_cast<std::size_t>(k));
            std::vector<std::uint32_t> count(static_cast<std::size_t>(k), 0);
            for (std::size_t i = 0; i < n; ++i) {
                const int c = assign[i];
                count[static_cast<std::size_t>(c)]++;
                for (int b = 0; b < kDim; ++b)
                    next[static_cast<std::size_t>(c)][b] += features[i][b];
            }
            for (int c = 0; c < k; ++c) {
                if (count[static_cast<std::size_t>(c)] == 0)
                    next[static_cast<std::size_t>(c)] = features[rng.below(static_cast<uint32_t>(n))];
                else
                    normalize(next[static_cast<std::size_t>(c)]);
            }
            centers.swap(next);
            if (!changed) break;
        }
        for (std::size_t i = 0; i < n; ++i) {
            int best = 0;
            double best_dot = dot(features[i], centers[0]);
            for (int c = 1; c < k; ++c) {
                const double v = dot(features[i], centers[static_cast<std::size_t>(c)]);
                if (v > best_dot) { best_dot = v; best = c; }
            }
            assign[i] = best;
        }
        std::vector<std::uint32_t> counts(static_cast<std::size_t>(k), 0);
        for (const int c : assign) ++counts[static_cast<std::size_t>(c)];
        int start_c = 0;
        for (int c = 1; c < k; ++c)
            if (counts[static_cast<std::size_t>(c)] > counts[static_cast<std::size_t>(start_c)]) start_c = c;
        std::vector<int> cluster_order;
        std::vector<char> used(static_cast<std::size_t>(k), 0);
        cluster_order.push_back(start_c);
        used[static_cast<std::size_t>(start_c)] = 1;
        while (static_cast<int>(cluster_order.size()) < k) {
            const int last = cluster_order.back();
            int best = -1;
            double best_dot = -2.0;
            for (int c = 0; c < k; ++c) {
                if (used[static_cast<std::size_t>(c)]) continue;
                const double v = dot(centers[static_cast<std::size_t>(last)], centers[static_cast<std::size_t>(c)]);
                if (best < 0 || v > best_dot) { best = c; best_dot = v; }
            }
            cluster_order.push_back(best);
            used[static_cast<std::size_t>(best)] = 1;
        }
        std::vector<std::uint32_t> order;
        order.reserve(n);
        for (const int c : cluster_order) {
            std::vector<std::uint32_t> members;
            for (std::size_t i = 0; i < n; ++i)
                if (assign[i] == c) members.push_back(static_cast<std::uint32_t>(i));
            std::sort(members.begin(), members.end(), [&](std::uint32_t a, std::uint32_t b) {
                if (titles[a] != titles[b]) return titles[a] < titles[b];
                return a < b;
            });
            order.insert(order.end(), members.begin(), members.end());
        }
        if (order.size() != n) fail("pagereorder 置换不完整");

        Bytes out;
        const auto header = input.subspan(0, header_end);
        const auto tail = input.subspan(tail_begin);
        put_varint(out, header.size());
        out.insert(out.end(), header.begin(), header.end());
        put_varint(out, tail.size());
        out.insert(out.end(), tail.begin(), tail.end());
        put_varint(out, n);
        for (const auto& r : records) put_varint(out, r.end - r.begin);
        for (const auto idx : order) put_varint(out, idx);
        for (const auto idx : order) {
            const auto& r = records[idx];
            out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(r.begin),
                       input.begin() + static_cast<std::ptrdiff_t>(r.end));
        }
        if (out.size() > kPageOutputLimit) fail("pagereorder 输出超过限制");
        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {
        Reader r(input);
        const auto header_size = r.varint();
        if (header_size > kPageLimit) fail("pagereorder 头部过长");
        const auto header = r.bytes(static_cast<std::size_t>(header_size));
        const auto tail_size = r.varint();
        if (tail_size > kPageLimit) fail("pagereorder 尾部过长");
        const auto tail = r.bytes(static_cast<std::size_t>(tail_size));
        const auto n = r.varint();
        if (n < 2 || n > kMaxPages) fail("pagereorder 页面数无效");
        std::vector<std::size_t> lengths;
        lengths.reserve(static_cast<std::size_t>(n));
        std::uint64_t total = 0;
        for (std::uint64_t i = 0; i < n; ++i) {
            const auto len = r.varint();
            if (len > kPageLimit || total + len > kPageLimit) fail("pagereorder 页长无效");
            lengths.push_back(static_cast<std::size_t>(len));
            total += len;
        }
        std::vector<std::uint32_t> perm;
        perm.reserve(static_cast<std::size_t>(n));
        std::vector<char> seen(static_cast<std::size_t>(n), 0);
        for (std::uint64_t i = 0; i < n; ++i) {
            const auto idx = r.varint();
            if (idx >= n || seen[static_cast<std::size_t>(idx)]) fail("pagereorder 置换无效");
            seen[static_cast<std::size_t>(idx)] = 1;
            perm.push_back(static_cast<std::uint32_t>(idx));
        }
        if (r.remaining() != total) fail("pagereorder 记录字节长度不匹配");
        std::vector<ByteView> reordered;
        reordered.reserve(static_cast<std::size_t>(n));
        for (std::uint64_t i = 0; i < n; ++i)
            reordered.push_back(r.bytes(lengths[static_cast<std::size_t>(perm[static_cast<std::size_t>(i)])]));
        std::vector<ByteView> original(static_cast<std::size_t>(n));
        for (std::size_t pos2 = 0; pos2 < original.size(); ++pos2)
            original[perm[pos2]] = reordered[pos2];
        Bytes out;
        out.reserve(header.size() + tail.size() + static_cast<std::size_t>(total));
        out.insert(out.end(), header.begin(), header.end());
        for (const auto v : original) out.insert(out.end(), v.begin(), v.end());
        out.insert(out.end(), tail.begin(), tail.end());
        if (out.size() > kPageOutputLimit) fail("pagereorder 解码输出超过限制");
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_pagereorder_codec() {
    CodecRegistry::instance().add(std::make_unique<PageReorderCodec>());
}

} // namespace ac
