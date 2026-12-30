// x86 BCJ（Branch/Call/Jump）指令变换。
//
// 可执行文件里的 E8/E9 后跟 32 位相对偏移。相对偏移随代码位置变化，
// 跨文件的相同函数难以匹配；BCJ 把它改成相对文件起点的绝对偏移，
// 让不同位置/不同版本的同一段代码产生相同字节，便于 LZ77 匹配。
//
// 为保持严格可逆，遇到 E8/E9 后跳过 4 字节操作数，避免把操作数中
// 偶然出现的 E8/E9 当成下一条指令。
#include "ac/registry.hpp"

#include <algorithm>
#include <bit>
#include <span>
#if defined(__SSE2__) && !defined(AC_PORTABLE)
#include <emmintrin.h>
#endif

namespace ac {
namespace {

constexpr std::size_t kOpcodeSize = 1;
constexpr std::size_t kOperandSize = 4;
constexpr std::size_t kInstructionSize = kOpcodeSize + kOperandSize;

std::uint32_t load_le32(const std::uint8_t* data) {
    return static_cast<std::uint32_t>(data[0]) |
           (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

void store_le32(std::uint8_t* data, std::uint32_t value) {
    data[0] = static_cast<std::uint8_t>(value & 0xFFu);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    data[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    data[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

void convert(std::span<uint8_t> data, bool encode) {
    if (data.size() < kInstructionSize) return;
    for (std::size_t i = 0; i + kInstructionSize <= data.size();) {
#if defined(__SSE2__) && !defined(AC_PORTABLE)
        // Search only for instruction starts. Restart after a hit so
        // neither modified operands nor overlapping hits are examined.
        if (i+20<=data.size()) {
            auto v=_mm_loadu_si128(reinterpret_cast<const __m128i*>(data.data()+i));
            auto op=_mm_and_si128(v,_mm_set1_epi8(-2));
            unsigned mask=_mm_movemask_epi8(_mm_cmpeq_epi8(op,_mm_set1_epi8(-24)));
            if (!mask) { i+=16; continue; }
            i+=std::countr_zero(mask);
        }
#endif
        const std::uint8_t opcode = data[i];
        if (opcode == 0xE8 || opcode == 0xE9) {
            const std::uint32_t relative = load_le32(&data[i + 1]);
            const std::uint32_t base = static_cast<std::uint32_t>(i + kInstructionSize);
            const std::uint32_t value = encode ? relative + base : relative - base;
            store_le32(&data[i + 1], value);
            i += kInstructionSize;
        } else {
            ++i;
        }
    }
}

class BcjCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "bcj.v1";
        d.name = "x86 BCJ";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.description = "把 x86 的 CALL/JMP 相对偏移改为绝对偏移，提升可执行文件跨位置匹配。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        Bytes out;
        out.reserve(input.size() + 4);
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        out.insert(out.end(), input.begin(), input.end());
        // 只在载荷上转换，偏移基准以载荷起点为准，头部不参与。
        convert(std::span<uint8_t>(out).subspan(4), true);
        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        const ByteView payload = reader.bytes(raw_size);
        Bytes out(payload.begin(), payload.end());
        reader.expect_end();
        convert(out, false);
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

// v2 keeps the original length in codec metadata instead of prepending it to
// the transformed bytes.  The old v1 format is retained for reading existing
// archives, but the generic search offers v2: a no-op BCJ on text must not
// look like a winning transform merely because a four-byte header changes
// the downstream CM context.
class BcjV2Codec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "bcj.v2";
        d.name = "x86 BCJ (metadata length)";
        d.kind = CodecKind::Transform;
        d.version = 2;
        d.invertible = true;
        d.description = "x86 CALL/JMP relative-to-absolute transform; raw length stored in metadata, not payload.";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        EncodeResult result;
        result.data.assign(input.begin(), input.end());
        convert(result.data, true);
        put_u32(result.metadata, static_cast<std::uint32_t>(input.size()));
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        if (metadata.size() != 4) fail("bcj.v2 metadata 长度无效");
        const std::uint32_t raw_size = load_le32(metadata.data());
        if (input.size() != raw_size) fail("bcj.v2 载荷长度与 metadata 不一致");
        Bytes out(input.begin(), input.end());
        convert(out, false);
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

} // namespace

void register_bcj_codec() {
    CodecRegistry::instance().add(std::make_unique<BcjCodec>());
    CodecRegistry::instance().add(std::make_unique<BcjV2Codec>());
}

} // namespace ac
