// Word-replacing transform (WRT) for text-like data.
//
// It learns a bounded frequency dictionary of tokens from the block itself,
// replaces frequent tokens with short codes, and stores the dictionary in node
// metadata.  The transform is byte-exact and reversible for arbitrary input:
// 0x00 is the escape byte, 0x00 0x00 is a literal NUL, and 0x00 <varint code>
// (code >= 1) addresses a dictionary entry.  The transform is only a
// front-end: the mature backend (usually LZMA2) is still what compresses the
// reorganized stream, and callers must compare real encoded bytes before
// adopting it.
#include "ac/registry.hpp"

#include <algorithm>
#include "pair_fold.hpp"
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ac {
namespace {

constexpr std::size_t kWrtLimit = std::size_t(128) << 20;
constexpr std::size_t kWrtOutputLimit = std::size_t(128) << 20;
constexpr std::size_t kMaxWordLength = 64;

bool word_start(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
bool word_cont(uint8_t c) {
    return word_start(c) || c == '\'';
}

class WrtCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "wrt.v1";
        d.name = "Word Replacing Transform";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.params = {
            {"vocab", "int", "4096", "词表条目数上限", "1", "65536", ""},
            {"minlen", "int", "3", "进入词表的最短词长", "2", "64", ""},
            {"mincount", "int", "8", "进入词表的最少出现次数", "1", "1000000", ""},
        };
        d.description =
            "从当前块学习高频词表，用短码替换词并保存词表；字节精确可逆。"
            "只做数据组织，最终仍由 Zstd/LZMA2 等成熟后端压缩，按整块实测决定是否采用。";
        return d;
    }

    static std::size_t clamp(std::size_t value, std::size_t lo, std::size_t hi) {
        return std::max(lo, std::min(hi, value));
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        if (input.size() > kWrtLimit) fail("WRT 输入超过 128 MiB");
        const std::size_t vocab = clamp(static_cast<std::size_t>(
            params.get_int("vocab", 4096)), 1, 65536);
        const std::size_t minlen = clamp(static_cast<std::size_t>(
            params.get_int("minlen", 3)), 2, kMaxWordLength);
        const std::size_t mincount = clamp(static_cast<std::size_t>(
            params.get_int("mincount", 8)), 1, 1000000);

        // Count distinct word views directly into the input buffer: no
        // per-token string allocation.  input stays alive for the whole call.
        std::unordered_map<std::string_view, std::uint32_t> counts;
        counts.reserve(std::min<std::size_t>(1u << 20, std::max<std::size_t>(1024, input.size() / 16)));
        const std::size_t n = input.size();
        for (std::size_t i = 0; i < n;) {
            if (!word_start(input[i])) { ++i; continue; }
            std::size_t j = i + 1;
            while (j < n && word_cont(input[j])) ++j;
            const std::size_t len = j - i;
            if (len >= minlen && len <= kMaxWordLength) {
                const std::string_view token(reinterpret_cast<const char*>(input.data() + i), len);
                auto [it, inserted] = counts.try_emplace(token, 0u);
                if (it->second != 0xffffffffu) ++it->second;
            }
            i = j;
        }

        struct Candidate { std::string_view word; std::uint64_t score; std::uint32_t count; };
        std::vector<Candidate> candidates;
        candidates.reserve(counts.size());
        for (const auto& [word, count] : counts) {
            if (count < mincount) continue;
            // A token saves roughly (len - 2) bytes in the transformed stream.
            const std::uint64_t score = std::uint64_t(word.size() - 1) * count;
            candidates.push_back({word, score, count});
        }
        std::sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
            if (a.score != b.score) return a.score > b.score;
            if (a.count != b.count) return a.count > b.count;
            return a.word < b.word;
        });
        if (candidates.size() > vocab) candidates.resize(vocab);

        std::unordered_map<std::string_view, std::uint32_t> codes;
        codes.reserve(candidates.size() * 2 + 1);
        Bytes metadata;
        put_u32(metadata, static_cast<std::uint32_t>(candidates.size()));
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            const auto word = candidates[i].word;
            codes.emplace(word, static_cast<std::uint32_t>(i + 1));
            put_varint(metadata, word.size());
            metadata.insert(metadata.end(), word.begin(), word.end());
        }

        Bytes out;
        out.reserve(input.size());
        for (std::size_t i = 0; i < n;) {
            if (word_start(input[i])) {
                std::size_t j = i + 1;
                while (j < n && word_cont(input[j])) ++j;
                const std::size_t len = j - i;
                const std::string_view token(reinterpret_cast<const char*>(input.data() + i), len);
                const auto found = codes.find(token);
                if (found != codes.end()) {
                    out.push_back(0);
                    put_varint(out, found->second);
                } else {
                    out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(i),
                               input.begin() + static_cast<std::ptrdiff_t>(j));
                }
                i = j;
                continue;
            }
            const uint8_t c = input[i++];
            if (c == 0) out.push_back(0);
            out.push_back(c);
            if (out.size() > kWrtOutputLimit) fail("WRT 输出超过 128 MiB");
        }
        if (out.size() > kWrtOutputLimit) fail("WRT 输出超过 128 MiB");
        EncodeResult result;
        result.data = std::move(out);
        result.metadata = std::move(metadata);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader meta(metadata);
        const std::uint32_t count = meta.u32();
        if (count > 65536) fail("WRT 词表条目数无效");
        std::vector<ByteView> dictionary;
        dictionary.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto len = meta.varint();
            if (len < 1 || len > kMaxWordLength) fail("WRT 词长无效");
            dictionary.push_back(meta.bytes(static_cast<std::size_t>(len)));
        }
        meta.expect_end();

        Reader reader(input);
        Bytes out;
        out.reserve(std::min<std::size_t>(input.size() * 2 + 64, kWrtOutputLimit));
        while (reader.remaining()) {
            const uint8_t c = reader.u8();
            if (c != 0) {
                out.push_back(c);
            } else {
                const auto code = reader.varint();
                if (code == 0) {
                    out.push_back(0);
                } else {
                    if (code > dictionary.size()) fail("WRT 词码越界");
                    const auto word = dictionary[static_cast<std::size_t>(code - 1)];
                    out.insert(out.end(), word.begin(), word.end());
                }
            }
            if (out.size() > kWrtOutputLimit) fail("WRT 解码输出超过 128 MiB");
        }
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_wrt_codec() {
    CodecRegistry::instance().add(std::make_unique<WrtCodec>());
    CodecRegistry::instance().add(std::make_unique<PairFold>());
}

} // namespace ac
