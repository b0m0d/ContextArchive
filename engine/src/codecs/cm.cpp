#include "ac/registry.hpp"
#include "context_mix.hpp"
#include "entropy_budget.hpp"
#include <future>

namespace ac {
namespace {
constexpr size_t max_size = 64u << 20;

template<bool Fast> class ContextMixer final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = Fast ? "cm.v2" : "cm.v1";
        d.version = Fast ? 2 : 1;
        d.name = "Context Mix";
        d.kind = CodecKind::Complete;
        d.description = Fast ? "六阶上下文、双权重表与 12 字节长匹配" : "自研整数上下文混合、长匹配与区间编码，优先节省体积";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size() > max_size) fail("上下文编码单块上限为 64 MiB");
        EncodeResult result;
        put_u32(result.data, uint32_t(input.size()));
        cm::Range<false> range({}, result.data);
        cm::Predictor<Fast>(input.size()).run(input, range);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader reader(input);
        const auto size = reader.u32();
        if (!metadata.empty() || size > max_size) fail("上下文编码头无效");
        DecodeResult result;
        cm::Range<true> range(input.subspan(4), result.data);
        result.data.resize(size);
        cm::Predictor<Fast>(size).run(result.data, range);
        return result;
    }
};

// Chunked context-mixing terminal for large blocks (above cm.v1's 64 MiB cap,
// up to 128 MiB).  Each 32 MiB chunk is an independent cm.v1-style stream;
// lengths live in the container so model reset/memory are bounded.  This lets
// the existing CM backend participate in large-input candidates (e.g. the
// enwik8 page/XMill/WRT stream) that previously only had LZMA2.
class ChunkedContextMixer final : public ICodec {
    // Outer archive workers normally get a budget of one. Only an otherwise
    // idle frame may lend up to three additional workers. Futures join before
    // referenced buffers leave scope even on a malformed range or allocation failure.
    template<class Work>
    static void lanes(std::size_t n, Work work) {
        const size_t width=std::min<size_t>(n,std::clamp(entropy_threads,1,4));
        if(width<=1){ for(size_t i=0;i<n;++i) work(i); return; }
        std::vector<std::future<void>> jobs;
        for(size_t j=1;j<width;++j)
            jobs.push_back(std::async(std::launch::async,[&,j] {
                for(size_t i=j;i<n;i+=width) work(i);
            }));
        for(size_t i=0;i<n;i+=width) work(i);
        for(auto& job:jobs) job.get();
    }
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "cmchunk.v1";
        d.version = 1;
        d.name = "Chunked Context Mix";
        d.kind = CodecKind::Complete;
        d.description = "32 MiB 分块的自研上下文混合编码，支持最多 128 MiB 输入，用于大块候选。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        constexpr std::size_t kChunk = std::size_t(32) << 20;
        constexpr std::size_t kLimit = std::size_t(128) << 20;
        if (input.size() > kLimit) fail("cmchunk 输入超过 128 MiB");
        const std::size_t nchunks = (input.size() + kChunk - 1) / kChunk;
        // Keep the v1 wire layout (total, count, lengths, payloads), but write
        // each range stream directly into its final storage. The small length
        // table is backpatched by offset, never by a pointer into the vector.
        EncodeResult result;
        auto& out = result.data;
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        put_u32(out, static_cast<std::uint32_t>(nchunks));
        out.resize(8 + 4 * nchunks);
        if(nchunks>1 && entropy_threads>1) {
            // Workers own separate vectors. Concatenate their finished ranges
            // deterministically after joining; never append to a shared vector.
            std::vector<Bytes> parts(nchunks);
            lanes(nchunks,[&](size_t i) {
                const auto chunk=input.subspan(i*kChunk,std::min(kChunk,input.size()-i*kChunk));
                auto& part=parts[i];
                put_u32(part,static_cast<uint32_t>(chunk.size()));
                cm::Range<false> range({},part);
                cm::Predictor<false>(chunk.size()).run(chunk,range);
            });
            size_t bytes=out.size();
            for(const auto& part:parts) bytes+=part.size();
            out.reserve(bytes);
            for(size_t i=0;i<nchunks;++i) {
                const auto len=static_cast<uint32_t>(parts[i].size());
                for(unsigned j=0;j<4;++j)out[8+4*i+j]=static_cast<uint8_t>(len>>(8*j));
                out.insert(out.end(),parts[i].begin(),parts[i].end());
            }
            return result;
        }
        for (std::size_t i = 0; i < nchunks; ++i) {
            const std::size_t off = i * kChunk;
            const std::size_t len = std::min<std::size_t>(kChunk, input.size() - off);
            const auto start = out.size();
            put_u32(out, static_cast<std::uint32_t>(len));
            cm::Range<false> range({}, out);
            const ByteView chunk = input.subspan(off, len);
            cm::Predictor<false>(len).run(chunk, range);
            const auto coded = static_cast<std::uint32_t>(out.size() - start);
            for (unsigned j = 0; j < 4; ++j)
                out[8 + 4 * i + j] = static_cast<std::uint8_t>(coded >> (8 * j));
        }
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        if (!metadata.empty()) fail("cmchunk 无 metadata");
        Reader r(input);
        const auto total = r.u32();
        const auto nchunks = r.u32();
        if (total > (std::size_t(128) << 20) || nchunks > 64) fail("cmchunk 头部无效");
        std::vector<std::uint32_t> lens;
        lens.reserve(nchunks);
        for (std::uint32_t i = 0; i < nchunks; ++i) lens.push_back(r.u32());
        // Preflight the complete length table before allocating output or
        // initializing any CM predictor, including the summed raw size.
        auto probe = r;
        std::size_t raw_total = 0;
        struct Span { ByteView bytes; size_t offset,size; };
        std::vector<Span> spans; spans.reserve(nchunks);
        for (auto len : lens) {
            const ByteView wire=probe.bytes(len);
            Reader chunk(wire);
            const auto raw = chunk.u32();
            if (chunk.remaining() < 4 || raw > (std::size_t(32) << 20) || raw > total - raw_total)
                fail("cmchunk invalid chunk length");
            spans.push_back({wire.subspan(4),raw_total,raw});
            raw_total += raw;
        }
        probe.expect_end();
        if (raw_total != total) fail("cmchunk uncompressed length mismatch");
        DecodeResult result;
        result.data.resize(total);
        auto dest = MutByteView(result.data);
        lanes(nchunks,[&](size_t i) {
            const auto& s=spans[i];
            auto chunk=dest.subspan(s.offset,s.size);
            Bytes unused; // Reader mode does not need an output sink.
            cm::Range<true> range(s.bytes,unused);
            cm::Predictor<false>(s.size).run(chunk,range);
        });
        return result;
    }
};
}
void register_cm_codec() {
    CodecRegistry::instance().add(std::make_unique<ContextMixer<false>>());
    CodecRegistry::instance().add(std::make_unique<ContextMixer<true>>());
    CodecRegistry::instance().add(std::make_unique<ChunkedContextMixer>());
}
} // namespace ac
