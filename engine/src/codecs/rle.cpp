// RLE 组件：PackBits 风格的字节游程编码。
//
// 输出格式：u32 原始长度 + 若干控制块
//   控制字节 h ∈ [0,127]   : 后接 h+1 个原始字节
//   控制字节 h ∈ [128,255] : 后接 1 个字节，重复 257-h 次（2..129 次）
#include "ac/registry.hpp"

namespace ac {
namespace {

// ACP physical blocks are at most 128 MiB. Allow up to twice that
// for intermediate streams, but never let an untrusted u32 force a
// multi-gigabyte allocation. This is a resource limit, not a wire change.
constexpr std::size_t kRleStageLimit = std::size_t(256) << 20;

class RleCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "rle.v1";
        d.name = "RLE (PackBits)";
        d.kind = CodecKind::Entropy;
        d.version = 1;
        d.invertible = true;
        d.description = "游程编码；适合大量连续重复字节的数据。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() > kRleStageLimit) fail("RLE input exceeds 256 MiB stage limit");
        Bytes out;
        out.reserve(input.size() + input.size() / 64 + 8);
        put_u32(out, static_cast<std::uint32_t>(input.size()));

        const std::size_t n = input.size();
        std::size_t i = 0;
        while (i < n) {
            std::size_t run = 1;
            while (i + run < n && input[i + run] == input[i] && run < 128) ++run;
            if (run >= 3) {
                out.push_back(static_cast<std::uint8_t>(257 - run));
                out.push_back(input[i]);
                i += run;
                continue;
            }
            const std::size_t start = i;
            std::size_t length = 0;
            while (i < n && length < 128) {
                if (i + 2 < n && input[i] == input[i + 1] && input[i] == input[i + 2]) break;
                ++i;
                ++length;
            }
            out.push_back(static_cast<std::uint8_t>(length - 1));
            out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(start),
                       input.begin() + static_cast<std::ptrdiff_t>(start + length));
        }

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        if (!metadata.empty()) fail("RLE metadata must be empty");
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        if (raw_size > kRleStageLimit) fail("RLE output exceeds 256 MiB stage limit");

        // Validate the entire frame before allocating. Each packet has at
        // least two bytes and emits at most 129 bytes. Test the exact counts,
        // rather than trusting even a plausible header or reserving first.
        std::size_t produced = 0;
        while (!reader.eof()) {
            const std::uint8_t control = reader.u8();
            const std::size_t count = control < 128 ? std::size_t(control) + 1
                                                     : 257 - std::size_t(control);
            if (count > std::size_t(raw_size) - produced)
                fail("RLE packet exceeds declared output size");
            reader.skip(control < 128 ? count : 1);
            produced += count;
        }
        if (produced != raw_size) fail("RLE output size mismatch");

        // Preserve existing controls, including legacy runs of 129 and 2.
        // No canonicalization: every accepted old frame reconstructs exactly.
        Reader replay(input.subspan(4));
        Bytes out;
        out.reserve(raw_size);
        while (!replay.eof()) {
            const std::uint8_t control = replay.u8();
            if (control < 128) {
                const auto chunk = replay.bytes(std::size_t(control) + 1);
                out.insert(out.end(), chunk.begin(), chunk.end());
            } else {
                const auto value = replay.u8();
                out.insert(out.end(), 257 - std::size_t(control), value);
            }
        }
        return {std::move(out)};
    }
};

} // namespace

void register_rle_codec() {
    CodecRegistry::instance().add(std::make_unique<RleCodec>());
}

} // namespace ac
