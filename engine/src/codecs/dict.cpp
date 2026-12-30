// 共享字典组件：用外部字典匹配重复片段。
//
// 字典以 base64 形式存放在计算图参数中，归档只保存一次；所有使用同一
// 计算图的数据块共享该字典。编码输出 literal / dictionary-match 标记流，
// 再交给后续 LZ77/熵编码继续压缩。
#include "ac/registry.hpp"

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace ac {
namespace {
constexpr std::size_t kLegacyStageLimit = std::size_t(256) << 20;

struct Match {
    std::uint32_t offset = 0;
    std::uint32_t length = 0;
};

class DictionaryCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "dict.v1";
        d.name = "共享字典匹配";
        d.kind = CodecKind::Dictionary;
        d.version = 1;
        d.invertible = true;
        d.params = {
            {"dict", "string", "", "base64 编码的共享字典字节", "", "", ""},
            {"min_match", "int", "4", "最小字典匹配长度", "3", "32", ""},
        };
        d.description = "在外部共享字典中查找匹配；字典随计算图保存一次。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        if (input.size()>kLegacyStageLimit) fail("dict input exceeds stage limit");
        const Bytes dictionary = dictionary_of(params);
        const int min_match = static_cast<int>(params.get_int("min_match", 4));

        std::unordered_map<std::uint32_t, std::vector<std::uint32_t>> index;
        if (dictionary.size() >= 4) {
            index.reserve(dictionary.size());
            for (std::size_t i = 0; i + 4 <= dictionary.size(); ++i) {
                const std::uint32_t key = load_key(&dictionary[i]);
                std::vector<std::uint32_t>& positions = index[key];
                if (positions.size() < 32) {
                    positions.push_back(static_cast<std::uint32_t>(i));
                }
            }
        }

        Bytes out;
        out.reserve(input.size() + 64);
        put_u32(out, static_cast<std::uint32_t>(input.size()));

        std::size_t pos = 0;
        std::size_t literal_start = 0;
        auto flush_literal = [&](std::size_t end) {
            if (end <= literal_start) return;
            put_u8(out, 0);
            put_varint(out, end - literal_start);
            out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(literal_start),
                       input.begin() + static_cast<std::ptrdiff_t>(end));
        };

        while (pos < input.size()) {
            Match best;
            if (pos + 4 <= input.size() && !index.empty()) {
                const std::uint32_t key = load_key(&input[pos]);
                const auto iterator = index.find(key);
                if (iterator != index.end()) {
                    for (const std::uint32_t offset : iterator->second) {
                        std::size_t length = 4;
                        const std::size_t max_length =
                            std::min(input.size() - pos, dictionary.size() - offset);
                        while (length < max_length &&
                               input[pos + length] == dictionary[offset + length]) {
                            ++length;
                        }
                        if (length > best.length) {
                            best.offset = offset;
                            best.length = static_cast<std::uint32_t>(length);
                        }
                    }
                }
            }
            if (best.length >= static_cast<std::uint32_t>(min_match)) {
                flush_literal(pos);
                put_u8(out, 1);
                put_varint(out, best.offset);
                put_varint(out, best.length);
                pos += best.length;
                literal_start = pos;
            } else {
                ++pos;
            }
        }
        flush_literal(input.size());

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams& params) override {
        if (!metadata.empty()) fail("dict metadata must be empty");
        const Bytes dictionary = dictionary_of(params);
        Reader header(input);
        const std::uint32_t raw_size = header.u32();
        if (raw_size>kLegacyStageLimit) fail("dict output exceeds stage limit");
        // Scan packet boundaries and exact length before output allocation.
        auto scan=[&](Bytes* out) {
            Reader reader(input.subspan(4));
            std::size_t produced=0;
            while (!reader.eof()) {
                const auto tag=reader.u8();
                ByteView range;
                if (tag==0) {
                    const auto length=reader.varint();
                    if (!length || length>raw_size-produced) fail("dict invalid literal length");
                    range=reader.bytes(static_cast<std::size_t>(length));
                } else if (tag==1) {
                    const auto offset=reader.varint();
                    const auto length=reader.varint();
                    // Subtraction guards avoid unsigned addition wrap and
                    // avoid narrowing/iterator arithmetic before validation.
                    if (!length || length>raw_size-produced || offset>dictionary.size() ||
                        length>dictionary.size()-offset) fail("dict invalid match range");
                    range=ByteView(dictionary).subspan(static_cast<std::size_t>(offset),
                                                       static_cast<std::size_t>(length));
                } else fail("dict invalid packet tag");
                produced+=range.size();
                if (out) out->insert(out->end(),range.begin(),range.end());
            }
            if (produced!=raw_size) fail("dict output length mismatch");
        };
        scan(nullptr);
        Bytes out;out.reserve(raw_size);
        scan(&out);
        return {std::move(out)};
    }

private:
    static std::uint32_t load_key(const std::uint8_t* data) {
        return static_cast<std::uint32_t>(data[0]) |
               (static_cast<std::uint32_t>(data[1]) << 8) |
               (static_cast<std::uint32_t>(data[2]) << 16) |
               (static_cast<std::uint32_t>(data[3]) << 24);
    }

    static Bytes dictionary_of(const CodecParams& params) {
        const std::string text = params.get("dict", "");
        if (text.empty()) fail("dict 组件需要非空 dict 参数");
        Bytes dictionary = base64_decode(text);
        if (dictionary.empty()) fail("dict 参数解码为空");
        if (dictionary.size() > 32000) fail("dict 参数不能超过 32000 字节");
        return dictionary;
    }
};

} // namespace

void register_dict_codec() {
    CodecRegistry::instance().add(std::make_unique<DictionaryCodec>());
}

} // namespace ac
