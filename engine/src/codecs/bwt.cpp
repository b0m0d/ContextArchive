// BWT（Burrows-Wheeler Transform）组件。
//
// 通过可逆的循环移位排序，把相同上下文集中到一起，是 BWT+MTF+熵编码
// 文本压缩流水线（类 bzip2）的第一步。后缀数组使用倍增 + 计数排序实现，
// 复杂度 O(n log n)，适合 64 KB ~ 16 MB 的数据块。
#include "ac/registry.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <numeric>

namespace ac {
namespace {

// 循环移位数组：前缀倍增 + 计数排序，比较时对下标取模，得到的是
// “循环移位”的排序（真正的 BWT 定义），而不是普通后缀数组。
// 若使用普通后缀数组，当一个后缀是另一个后缀的前缀时顺序会与循环移位不同，
// 从而导致 BWT 逆变换失败。
std::vector<std::int32_t> build_rotation_array(ByteView s) {
    const int n = static_cast<int>(s.size());
    std::vector<std::int32_t> sa(n);
    if (n == 0) return sa;
    if (n == 1) {
        sa[0] = 0;
        return sa;
    }

    std::vector<std::int32_t> rank(n);
    std::vector<std::int32_t> tmp(n);
    std::vector<int> count(std::max(n, 256) + 1, 0);

    for (int i = 0; i < n; ++i) rank[i] = s[i];
    std::fill(count.begin(), count.begin() + 256, 0);
    for (int i = 0; i < n; ++i) ++count[rank[i]];
    for (int i = 1; i < 256; ++i) count[i] += count[i - 1];
    for (int i = n - 1; i >= 0; --i) sa[--count[rank[i]]] = i;

    int classes = 1;
    tmp[sa[0]] = 0;
    for (int i = 1; i < n; ++i) {
        if (rank[sa[i]] != rank[sa[i - 1]]) ++classes;
        tmp[sa[i]] = classes - 1;
    }
    rank.swap(tmp);

    for (int k = 1; classes < n && k < n; k <<= 1) {
        // Shift the previous order: the second half is already sorted.
        // One stable bucket pass on the first rank completes this round.
        std::fill_n(count.begin(), classes, 0);
        for (int i = 0; i < n; ++i) {
            const int pos = sa[i] - k;
            tmp[i] = pos < 0 ? pos + n : pos;
            ++count[rank[tmp[i]]];
        }
        for (int c = 1; c < classes; ++c) count[c] += count[c - 1];
        for (int i = n; i-- > 0;) {
            const auto pos = tmp[i];
            sa[--count[rank[pos]]] = pos;
        }
        tmp[sa[0]] = 0;
        int new_classes = 1;
        auto second = [&](int pos) { return rank[pos < n - k ? pos + k : pos - (n - k)]; };
        for (int i = 1; i < n; ++i) {
            const int cur = sa[i], prev = sa[i-1];
            new_classes += rank[cur] != rank[prev] || second(cur) != second(prev);
            tmp[cur] = new_classes - 1;
        }
        rank.swap(tmp);
        // Periodic input: unchanged classes imply identical rotations.
        if (new_classes == classes) {
            std::fill_n(count.begin(), classes, 0);
            for (auto r : rank) ++count[r];
            for (int c = 1; c < classes; ++c) count[c] += count[c - 1];
            for (int i = n; i-- > 0;) sa[--count[rank[i]]] = i;
            break;
        }
        classes = new_classes;
    }
    return sa;
}

class BwtCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "bwt.v1";
        d.name = "BWT";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description = "Burrows-Wheeler 变换；把相同上下文聚集，需配合 MTF/RLE 使用。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        const std::uint32_t n = static_cast<std::uint32_t>(input.size());
        std::uint32_t primary = 0;

        // The mature scheduler offers both bwt->LZMA2 and bwt->MTF->LZMA2 on
        // the same block.  BWT is the expensive part (O(n log n)); cache the
        // last transformed block so the MTF variant does not recompute it.
        // Keyed by pointer + size + content hash; capped at 24 MiB to bound
        // retained memory (matches the mature large-text BWT cap).  Pure
        // memoization: identical bytes.
        struct Cache {
            const std::uint8_t* ptr = nullptr;
            std::size_t size = 0;
            std::uint64_t hash = 0;
            Bytes data;
        };
        static thread_local Cache cache;
        constexpr std::size_t kCacheLimit = std::size_t(24) << 20;
        const bool cacheable = !input.empty() && input.size() <= kCacheLimit;
        std::uint64_t content_hash = 0;
        if (cacheable) {
            std::uint64_t h = 1469598103934665603ull;
            for (const uint8_t c : input) {
                h ^= c;
                h *= 1099511628211ull;
            }
            content_hash = h;
            if (cache.ptr == input.data() && cache.size == input.size() &&
                cache.hash == content_hash) {
                EncodeResult result;
                result.data = cache.data;
                return result;
            }
        }

        Bytes out;
        out.reserve(input.size() + 8);
        put_u32(out, n);
        put_u32(out, 0); // primary 占位，稍后回填

        if (n == 0) {
            EncodeResult result;
            result.data = std::move(out);
            return result;
        }

        const std::vector<std::int32_t> sa = build_rotation_array(input);
        for (std::uint32_t i = 0; i < n; ++i) {
            if (sa[i] == 0) {
                primary = i;
                break;
            }
        }
        if (primary == 0 && sa[0] != 0) fail("BWT 未找到原始串位置");

        // 回填 primary（小端）。
        out[4] = static_cast<std::uint8_t>(primary & 0xFFu);
        out[5] = static_cast<std::uint8_t>((primary >> 8) & 0xFFu);
        out[6] = static_cast<std::uint8_t>((primary >> 16) & 0xFFu);
        out[7] = static_cast<std::uint8_t>((primary >> 24) & 0xFFu);

        for (std::uint32_t i = 0; i < n; ++i) {
            const std::uint32_t position = (static_cast<std::uint32_t>(sa[i]) + n - 1) % n;
            out.push_back(input[position]);
        }

        EncodeResult result;
        if (cacheable) {
            cache.ptr = input.data();
            cache.size = input.size();
            cache.hash = content_hash;
            cache.data = out;
        }
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t n = reader.u32();
        const std::uint32_t primary = reader.u32();
        const ByteView transformed = reader.bytes(n);
        reader.expect_end();
        if (n > 0 && primary >= n) fail("BWT 主索引越界");

        Bytes out;
        out.resize(n);
        if (n == 0) {
            DecodeResult result;
            result.data = std::move(out);
            return result;
        }

        // LF 映射：lf[i] = C[B[i]] + (B[0..i-1] 中 B[i] 的出现次数)
        std::array<std::int32_t, 256> counts{};
        for (const std::uint8_t byte : transformed) ++counts[byte];
        std::array<std::int32_t, 256> cumulative{};
        std::int32_t running = 0;
        for (int c = 0; c < 256; ++c) {
            cumulative[c] = running;
            running += counts[c];
        }
        // Pack the emitted byte and its successor into a single dependent
        // read. The 24-bit index exactly covers up to 16 MiB inclusive.
        std::vector<std::uint32_t> lf(n);
        std::array<std::int32_t, 256> seen{};
        if (n <= (1u << 24)) {
            for (std::uint32_t i = 0; i < n; ++i) {
                const std::uint8_t byte = transformed[i];
                lf[i] = (std::uint32_t(cumulative[byte] + seen[byte]++) << 8) | byte;
            }
            std::uint32_t row = primary;
            for (std::uint32_t k = n; k-- > 0;) {
                const auto cell = lf[row];
                out[k] = static_cast<std::uint8_t>(cell);
                row = cell >> 8;
            }
        } else {
            for (std::uint32_t i = 0; i < n; ++i) {
                const std::uint8_t byte = transformed[i];
                lf[i] = cumulative[byte] + seen[byte]++;
            }
            std::uint32_t row = primary;
            for (std::uint32_t k = n; k-- > 0;) {
                out[k] = transformed[row];
                row = lf[row];
            }
        }

        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_bwt_codec() {
    CodecRegistry::instance().add(std::make_unique<BwtCodec>());
}

} // namespace ac
