#include "ac/profile.hpp"
#include "ac/routes.hpp"
#include "ac/registry.hpp"
#ifndef ZSTD_STATIC_LINKING_ONLY
#define ZSTD_STATIC_LINKING_ONLY
#endif
#include <zstd.h>
#include <array>
#include <bit>
#include <cstring>
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
#include <immintrin.h>
#endif

namespace ac {
namespace {
constexpr std::size_t max_input = 64u << 20;

Bytes dictionary(const CodecParams& params) {
    auto raw = base64_decode(params.get("dict", ""));
    if (raw.size() > 32000) fail("Zstd 字典超过 32000 字节");
    return raw;
}

class ZstdCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "zstd.v1";
        d.name = "Zstandard";
        d.kind = CodecKind::Complete;
        d.description = "独立 Zstd 帧，可引用归档共享字典";
        d.params = {{"level","int","3","压缩级别","1","19",""},
                    {"match","int","0","双哈希最短匹配，0 为默认","0","6","0,5,6"},
                    {"dict","string","","共享字典（Base64）","","",""}};
        return d;
    }
    EncodeResult encode(ByteView input, const CodecParams& params) override {
        return compress(input,params,false,false,nullptr,0);
    }
    static EncodeResult compress(ByteView input,const CodecParams& params,bool small_tables,bool sparse,
                                 Bytes* owner,uint64_t overhead) {
        if (input.size() > max_input) fail("Zstd 单块上限 64 MiB");
        thread_local std::unique_ptr<ZSTD_CCtx, decltype(&ZSTD_freeCCtx)>
            ctx(ZSTD_createCCtx(), ZSTD_freeCCtx);
        if (!ctx) throw std::bad_alloc();
        auto dict = dictionary(params);
        EncodeResult result;
        // Reuse the large destination for independent frames. Keep thread
        // retention bounded even when the user requests 64 MiB windows.
        thread_local Bytes scratch;
        const bool reuse=input.size()>=(128u<<10) && input.size()<=(4u<<20);
        auto& dst=reuse ? scratch : result.data;
        size_t bound=ZSTD_compressBound(input.size());
        if (dst.size()<bound) dst.resize(bound);
        size_t size;
        const auto match=params.get_int("match",0);
        const int level=int(params.get_int("level",3));
        if (match || sparse) {
            if (!dict.empty() || (sparse ? level!=1 || match : level!=3 || (match!=5 && match!=6)))
                fail("双哈希匹配只支持无字典的第 3 级");
            auto check=[](size_t code) {
                if (ZSTD_isError(code)) fail(ZSTD_getErrorName(code));
            };
            check(ZSTD_CCtx_reset(ctx.get(),ZSTD_reset_session_and_parameters));
            auto set=[&](ZSTD_cParameter k,int v){check(ZSTD_CCtx_setParameter(ctx.get(),k,v));};
            set(ZSTD_c_compressionLevel,level);
            if (sparse) {
                // Fast single table, but keep a whole block of history.
                set(ZSTD_c_strategy,ZSTD_fast);
                set(ZSTD_c_windowLog,20);
                set(ZSTD_c_hashLog,16);
                set(ZSTD_c_minMatch,4);
            } else {
                set(ZSTD_c_strategy,ZSTD_dfast);
                set(ZSTD_c_hashLog,18);
                set(ZSTD_c_chainLog,small_tables ? 16 : 17);
                set(ZSTD_c_minMatch,int(match));
            }
            size=ZSTD_compress2(ctx.get(),dst.data(),bound,input.data(),input.size());
        } else {
            size=ZSTD_compress_usingDict(ctx.get(),dst.data(),bound,input.data(),input.size(),
                                         dict.data(),dict.size(),level);
        }
        if (ZSTD_isError(size)) fail(ZSTD_getErrorName(size));
        // A one-shot path can fall back to Store without first copying
        // an unprofitable frame. Preserve the input until the cost is known.
        if ((owner || sparse) && size+overhead>=input.size()) {
            if (profile::enabled) profile::discarded_bytes+=size;
            return {};
        }
        if (reuse && owner && owner->capacity()>=bound && owner->capacity()<=(5u<<20)) {
            result.data=std::move(scratch);
            scratch=std::move(*owner);
            result.data.resize(size);
            if (profile::enabled) ++profile::frame_swaps;
            return result;
        }
        if (reuse) result.data.assign(dst.begin(),dst.begin()+size);
        else result.data.resize(size);
        return result;
    }
    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams& params) override {
        return decode_reuse(input,metadata,params,{});
    }
    DecodeResult decode_reuse(ByteView input, ByteView metadata, const CodecParams& params,
                              Bytes previous) override {
        auto size = ZSTD_getFrameContentSize(input.data(), input.size());
        if (!metadata.empty() || size > max_input ||
            ZSTD_findFrameCompressedSize(input.data(), input.size()) != input.size())
            fail("Zstd 帧长度异常");
        thread_local std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)>
            ctx(ZSTD_createDCtx(), ZSTD_freeDCtx);
        if (!ctx) throw std::bad_alloc();
        auto dict = dictionary(params);
        DecodeResult result{std::move(previous)};
        result.data.resize(size);
        auto actual = ZSTD_decompress_usingDict(ctx.get(), result.data.data(), size,
            input.data(), input.size(), dict.data(), dict.size());
        if (ZSTD_isError(actual) || actual != size) fail("Zstd 解码失败");
        return result;
    }
};
}
namespace {
// Anchor positions depend on content rather than alignment. Every candidate
// is checked against source bytes before it can reach the sequence encoder.
struct AnchorScan {
    ByteView src;
    std::array<uint32_t,16384> last{};
    std::vector<ZSTD_Sequence> seq;
    size_t end=0;
    unsigned probes=0,short_hits=0;
    void visit(size_t pos) {
        // Index five bytes so clusters of shorter matches can trigger
        // regular parsing even when no long sequence is worth emitting.
        uint32_t tail;
        std::memcpy(&tail,src.data()+pos+1,4);
        const uint64_t word=(uint64_t(tail)<<8)|src[pos];
        auto& slot=last[(word*0x9e3779b97f4a7c15ULL)>>50];
        const auto prev=slot;
        slot=uint32_t(pos+1);
        ++probes;
        if (!prev || pos<end) return;
        const size_t old=prev-1;
        if (std::memcmp(src.data()+old,src.data()+pos,5)) return;
        if (std::memcmp(src.data()+old+5,src.data()+pos+5,3)) {
            ++short_hits;
            return;
        }
        const auto distance=pos-old;
        size_t start=pos,stop=pos+8;
        while (start>=end+8 && start>=distance+8 &&
               !std::memcmp(src.data()+start-8,src.data()+start-distance-8,8)) start-=8;
        while (start>end && start>distance && src[start-1]==src[start-1-distance]) --start;
        while (stop+8<=src.size() &&
               !std::memcmp(src.data()+stop,src.data()+stop-distance,8)) stop+=8;
        while (stop<src.size() && src[stop]==src[stop-distance]) ++stop;
        if (stop-start<64) { ++short_hits; return; }
        seq.push_back({uint32_t(distance),uint32_t(start-end),uint32_t(stop-start),0});
        end=stop;
    }
    void scalar(size_t i) {
        for (;i+8<=src.size() && probes<16384;++i)
            if ((src[i]^src[i+1])==0x5a) visit(i);
    }
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
    __attribute__((target("avx2"))) void vectorized() {
        size_t i=0;
        for (;i+39<=src.size() && probes<16384;i+=32) {
            auto p=src.data()+i;
            auto a=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
            auto b=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p+1));
            auto hit=_mm256_cmpeq_epi8(_mm256_xor_si256(a,b),_mm256_set1_epi8(0x5a));
            auto mask=uint32_t(_mm256_movemask_epi8(hit));
            while (mask && probes<16384) {
                visit(i+std::countr_zero(mask));
                mask&=mask-1;
            }
        }
        scalar(i);
    }
#endif
};
}

Bytes tuned_frame(ByteView input,const CodecParams& params,Execution mode,
                  Bytes* owner,uint64_t overhead) {
    return ZstdCodec::compress(input,params,mode==Execution::text,
                               mode==Execution::sparse,owner,overhead).data;
}

Bytes anchor_frame(ByteView input) {
    if (input.size()<(256u<<10) || input.size()>(1u<<20)) fail("anchor block size");
    AnchorScan scan{input,{},{}};
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
    if (__builtin_cpu_supports("avx2")) scan.vectorized();
    else
#endif
        scan.scalar(0);
    // An unusually dense or absent marker is not evidence for storage.
    const bool fallback=scan.probes==16384 || scan.probes<input.size()/1024 ||
                        (scan.short_hits>=3 && scan.seq.empty());
    if (!fallback && scan.seq.empty()) return {};
    thread_local std::unique_ptr<ZSTD_CCtx,decltype(&ZSTD_freeCCtx)>
        ctx(ZSTD_createCCtx(),ZSTD_freeCCtx);
    if (!ctx) throw std::bad_alloc();
    auto check=[](size_t n) {
        if (ZSTD_isError(n)) fail(ZSTD_getErrorName(n));
        return n;
    };
    check(ZSTD_CCtx_reset(ctx.get(),ZSTD_reset_session_and_parameters));
    auto set=[&](ZSTD_cParameter k,int v){check(ZSTD_CCtx_setParameter(ctx.get(),k,v));};
    set(ZSTD_c_compressionLevel,1);
    set(ZSTD_c_windowLog,20);
    set(ZSTD_c_validateSequences,1);
    thread_local Bytes dst;
    const auto cap=ZSTD_compressBound(input.size());
    if (dst.size()<cap) dst.resize(cap);
    const auto n=check(fallback ?
        ZSTD_compress2(ctx.get(),dst.data(),cap,input.data(),input.size()) :
        ZSTD_compressSequences(ctx.get(),dst.data(),cap,scan.seq.data(),scan.seq.size(),
                               input.data(),input.size()));
    return Bytes(dst.begin(),dst.begin()+n);
}
void register_zstd_codec() {
    CodecRegistry::instance().add(std::make_unique<ZstdCodec>());
}
} // namespace ac
