// MTF（Move-To-Front）组件：把“最近出现过的符号”映射为较小数值。
//
// 常与 BWT 组合：BWT 之后相同上下文聚集，MTF 输出大量 0/1，
// 再由 RLE 或熵编码继续压缩。
#include "ac/registry.hpp"

#include <array>
#include <numeric>

namespace ac {
namespace {
constexpr std::size_t kLegacyStageLimit = std::size_t(256) << 20;

class MtfCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "mtf.v1";
        d.name = "Move-To-Front";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description = "把字节映射为其在动态表中的序号，配合 BWT 使用。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size()>kLegacyStageLimit) fail("mtf input exceeds stage limit");
        std::array<std::uint8_t, 256> table{};
        std::iota(table.begin(), table.end(), 0);

        Bytes out;
        out.reserve(input.size() + 4);
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        for (const std::uint8_t byte : input) {
            std::size_t index = 0;
            while (table[index] != byte) ++index;
            out.push_back(static_cast<std::uint8_t>(index));
            if (index != 0) {
                for (std::size_t k = index; k > 0; --k) table[k] = table[k - 1];
                table[0] = byte;
            }
        }

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        if (!metadata.empty() || raw_size>kLegacyStageLimit || reader.remaining()!=raw_size)
            fail("mtf invalid declared size/metadata");
        std::array<std::uint8_t, 256> table{};
        std::iota(table.begin(), table.end(), 0);

        Bytes out;
        out.reserve(raw_size);
        for (std::uint32_t i = 0; i < raw_size; ++i) {
            const std::size_t index = reader.u8();
            const std::uint8_t byte = table[index];
            out.push_back(byte);
            if (index != 0) {
                for (std::size_t k = index; k > 0; --k) table[k] = table[k - 1];
                table[0] = byte;
            }
        }
        reader.expect_end();
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_mtf_codec() {
    CodecRegistry::instance().add(std::make_unique<MtfCodec>());
}

} // namespace ac
