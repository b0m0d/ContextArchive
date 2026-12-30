#include "ac/xf_codec.hpp"
#include "ac/registry.hpp"
#include "ac/xf_own_entropy.hpp"
#include "ac/xf_own_lz.hpp"
#include <algorithm>
#include <cstdint>
#include <new>
#include <utility>
#ifdef AC_WITH_ZSTD
#include <zstd.h>
#endif
#ifdef AC_XF_WITH_LZMA
#include <lzma.h>
#endif
namespace ac::xf {
namespace {
constexpr std::size_t max_raw = std::size_t(128) << 20;
// Compression is normally much smaller, but lzma_stream_buffer_bound allows
// output to grow by ~1/3 for incompressible data; keep the guard above that
// worst-case bound so a 128 MiB LZMA2 chunk is accepted before its real
// (usually far smaller) payload is known.
constexpr std::size_t max_packed = max_raw + (max_raw / 2);
}
#ifdef AC_XF_WITH_LZMA
bool lzma2_encode(const Blob& raw, Blob& out, int level, bool extreme,
                  std::uint32_t dict_size) {
    if (level < 0 || level > 9 || raw.size() > max_raw) return false;
    lzma_options_lzma opt{};
    const unsigned preset = unsigned(level) | (extreme ? LZMA_PRESET_EXTREME : 0u);
    if (lzma_lzma_preset(&opt, preset)) return false;
    if (dict_size) opt.dict_size = dict_size;
    lzma_filter fs[]={{LZMA_FILTER_LZMA2,&opt},{LZMA_VLI_UNKNOWN,nullptr}};
    const auto bound = lzma_stream_buffer_bound(raw.size());
    if (!bound || bound > max_packed) return false;
    out.resize(bound);
    std::size_t used=0;
    if (lzma_stream_buffer_encode(fs,LZMA_CHECK_CRC64,nullptr,raw.data(),raw.size(),
                                  out.data(),&used,out.size()) != LZMA_OK) {
        out.clear();
        return false;
    }
    out.resize(used);
    return true;
}
#endif
bool codec_available(int id) noexcept {
    if (id == 0 || (id >= 3 && id <= 6)) return true;
#ifdef AC_WITH_ZSTD
    if (id == 1) return true;
#endif
#ifdef AC_XF_WITH_LZMA
    if (id == 2) return true;
#endif
    return false;
}
bool codec_encode(int id, const Blob& raw, Blob& out) {
    if (!codec_available(id) || raw.size() > max_raw) return false;
    try {
        Blob tmp;
        if (id == 3 || id == 4) return own_entropy_encode(id,raw,out);
        if (id == 5 || id == 6) return own_lz_encode(id,raw,out);
        if (id == 0) tmp = raw;
#ifdef AC_WITH_ZSTD
        else if (id == 1) {
            const std::size_t bound = ZSTD_compressBound(raw.size());
            if (!bound || bound > max_packed) return false;
            tmp.resize(bound);
            const auto used = ZSTD_compress(tmp.data(),tmp.size(),raw.data(),raw.size(),19);
            if (ZSTD_isError(used)) return false;
            tmp.resize(used);
        }
#endif
#ifdef AC_XF_WITH_LZMA
        else if (id == 2) {
            if (!lzma2_encode(raw, tmp, 9, true, 8u << 20)) return false;
        }
#endif
        else return false;
        out.swap(tmp); return true;
    } catch (const std::bad_alloc&) { return false; }
}
bool codec_decode(int id, const Blob& packed, std::size_t expected, Blob& out) {
    if (!codec_available(id) || expected > max_raw || packed.size() > max_packed) return false;
    try {
        Blob tmp;
        if (id == 3 || id == 4) return own_entropy_decode(id,packed,expected,out);
        if (id == 5 || id == 6) return own_lz_decode(id,packed,expected,out);
        if (id == 0) {
            if (packed.size() != expected) return false;
            tmp = packed;
        }
#ifdef AC_WITH_ZSTD
        else if (id == 1) {
            if (packed.empty() || ZSTD_getFrameContentSize(packed.data(),packed.size()) != expected) return false;
            const auto single=ZSTD_findFrameCompressedSize(packed.data(),packed.size());
            if (ZSTD_isError(single) || single!=packed.size()) return false;
            tmp.resize(std::max<std::size_t>(expected,1));
            // Single-pass zstd uses the bounded destination as its history buffer.
            // ZSTD_d_windowLogMax applies to streaming decoders, not this API.
            const auto n=ZSTD_decompress(tmp.data(),expected,packed.data(),packed.size());
            if (ZSTD_isError(n) || n!=expected) return false;
            tmp.resize(expected);
        }
#endif
#ifdef AC_XF_WITH_LZMA
        else if (id == 2) {
            if (packed.empty()) return false;
            tmp.resize(std::max<std::size_t>(expected,1));
            std::size_t ai=0,ao=0; std::uint64_t limit=256ull<<20;
            if (lzma_stream_buffer_decode(&limit,0,nullptr,packed.data(),&ai,packed.size(),
                                          tmp.data(),&ao,tmp.size()) != LZMA_OK ||
                ai!=packed.size() || ao!=expected) return false;
            tmp.resize(expected);
        }
#endif
        else return false;
        out.swap(tmp); return true;
    } catch (const std::bad_alloc&) { return false; }
}
} // namespace ac::xf

#ifdef AC_XF_WITH_LZMA
namespace ac {
namespace {
class Lzma2XzCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "lzma2.xz.v1"; d.name = "LZMA2 (XZ)";
        d.kind = CodecKind::Complete;
        d.description = "liblzma XZ/LZMA2；默认 preset 9 extreme、8 MiB 字典，可按节点参数覆盖";
        d.params = {{"level","int","9","liblzma 预设 0–9","0","9",""},
                    {"extreme","int","","慢速 extreme 模式，缺省仅 level 9 使用","0","1","0,1"},
                    {"dict","int","","字典字节数，0 或省略为预设值","65536","67108864",""}};
        return d;
    }
    EncodeResult encode(ByteView input, const CodecParams& params) override {
        if (input.size() > (128u << 20)) fail("LZMA2 graph input exceeds 128 MiB");
        EncodeResult out;
        put_u32(out.metadata, static_cast<std::uint32_t>(input.size()));
        const int level = params.get_int("level", 9);
        const bool extreme = params.has("extreme") ? params.get_int("extreme", 0) != 0 : level >= 9;
        const auto requested = params.get_int("dict", 0);
        const std::uint32_t dict = requested > 0
            ? static_cast<std::uint32_t>(std::min<long long>(requested, 1ll << 30))
            : (level >= 9 ? (8u << 20) : 0u);
        if (!xf::lzma2_encode(Bytes(input.begin(), input.end()), out.data, level, extreme, dict))
            fail("LZMA2 encode failed");
        return out;
    }
    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader r(metadata); const auto size = r.u32(); r.expect_end();
        if (size > (128u << 20)) fail("LZMA2 graph output exceeds 128 MiB");
        DecodeResult out;
        if (!xf::codec_decode(2, Bytes(input.begin(), input.end()), size, out.data))
            fail("LZMA2 decode failed");
        return out;
    }
};
}
void register_lzma2_codec() {
    CodecRegistry::instance().add(std::make_unique<Lzma2XzCodec>());
}
} // namespace ac
#endif
