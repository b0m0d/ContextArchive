// BitShuffle：按位平面重排字节块，把同一位位置上的比特聚在一起。
//
// 对浮点数组、传感器整数等数据，高位字节变化很小，位平面重排后会出现
// 长游程或大量重复平面，便于后续 LZ77/熵编码。变换严格等长且可逆。
#include "ac/registry.hpp"

namespace ac {
namespace {

bool valid_block(std::uint8_t block) {
    return block == 8 || block == 16 || block == 32 || block == 64;
}

Bytes shuffle_block(ByteView input, std::uint8_t block, bool encode) {
    const std::size_t full = (input.size() / block) * block;
    Bytes out(input.begin(), input.end());
    for (std::size_t offset = 0; offset < full; offset += block) {
        if (encode) {
            std::uint8_t planes[64] = {};
            for (int bit = 0; bit < 8; ++bit) {
                for (std::size_t i = 0; i < block; ++i) {
                    const std::uint8_t value =
                        static_cast<std::uint8_t>((input[offset + i] >> bit) & 1u);
                    const std::size_t index = static_cast<std::size_t>(bit) * block + i;
                    planes[index / 8] |= static_cast<std::uint8_t>(value << (index % 8));
                }
            }
            for (std::size_t i = 0; i < block; ++i) out[offset + i] = planes[i];
        } else {
            std::uint8_t bytes[64] = {};
            for (int bit = 0; bit < 8; ++bit) {
                for (std::size_t i = 0; i < block; ++i) {
                    const std::size_t index = static_cast<std::size_t>(bit) * block + i;
                    const std::uint8_t value =
                        static_cast<std::uint8_t>((out[offset + index / 8] >> (index % 8)) & 1u);
                    bytes[i] |= static_cast<std::uint8_t>(value << bit);
                }
            }
            for (std::size_t i = 0; i < block; ++i) out[offset + i] = bytes[i];
        }
    }
    return out;
}

class BitShuffleCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "bitshuffle.v1";
        d.name = "BitShuffle";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description = "按位平面重排固定大小字节块，适合浮点/整数数组，改善后续熵编码。";
        d.params.push_back({"block", "int", "16", "位平面块大小：8 / 16 / 32 / 64 字节",
                            "", "", "8,16,32,64"});
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        const std::uint8_t block = block_size(params);
        Bytes shuffled = shuffle_block(input, block, true);
        Bytes out;
        out.reserve(shuffled.size() + 5);
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        put_u8(out, block);
        out.insert(out.end(), shuffled.begin(), shuffled.end());
        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        const std::uint8_t block = reader.u8();
        if (!valid_block(block)) fail("BitShuffle 块大小必须是 8/16/32/64");
        const ByteView payload = reader.bytes(raw_size);
        reader.expect_end();
        Bytes out = shuffle_block(payload, block, false);
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }

private:
    static std::uint8_t block_size(const CodecParams& params) {
        int block = 16;
        if (params.has("block")) block = params.get_int("block", 16);
        if (!valid_block(static_cast<std::uint8_t>(block))) {
            fail("BitShuffle 块大小必须是 8/16/32/64");
        }
        return static_cast<std::uint8_t>(block);
    }
};

} // namespace

void register_bitshuffle_codec() {
    CodecRegistry::instance().add(std::make_unique<BitShuffleCodec>());
}

} // namespace ac
