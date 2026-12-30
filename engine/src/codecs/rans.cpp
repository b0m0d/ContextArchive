// 静态 rANS（range Asymmetric Numeral Systems）字节熵编码器。
//
// 对输入字节做零阶频率统计，归一化到 2^14 的频度表；编码从后向前进行，
// 解码按正向还原。频度表随数据块一起存储，因此不依赖外部模型。
// 适用于高熵但仍有偏置的数据，以及 BWT/MTF 之后的熵编码阶段。
#include "ac/registry.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <memory>
#include <vector>

namespace ac {
namespace {
constexpr std::size_t kLegacyStageLimit = std::size_t(256) << 20;

constexpr std::uint32_t kScaleBits = 14;
constexpr std::uint32_t kScale = 1u << kScaleBits;
constexpr std::uint32_t kRansL = 1u << 23;

struct Model {
    std::array<std::uint32_t, 256> freq{};
    std::array<std::uint32_t, 256> cum{};
    std::vector<std::uint8_t> symbols;
};

Model build_model(ByteView input,uint32_t scale=kScale) {
    Model model;
    if (input.empty()) return model;

    std::array<std::uint64_t, 256> counts{};
    for (const std::uint8_t byte : input) ++counts[byte];

    std::vector<std::uint8_t> used;
    for (std::size_t symbol = 0; symbol < 256; ++symbol) {
        if (counts[symbol] != 0) used.push_back(static_cast<std::uint8_t>(symbol));
    }
    if (used.size() > 256) fail("rANS 符号表过大");

    // 初始频度：按比例四舍五入，至少为 1。
    std::uint32_t sum = 0;
    for (const std::uint8_t symbol : used) {
        const std::uint64_t scaled =
            (counts[symbol] * scale + input.size() / 2) / input.size();
        model.freq[symbol] = static_cast<std::uint32_t>(std::max<std::uint64_t>(1, scaled));
        sum += model.freq[symbol];
    }

    // 把总和精确调整到 scale。
    std::vector<std::uint8_t> by_count = used;
    std::sort(by_count.begin(), by_count.end(), [&](std::uint8_t a, std::uint8_t b) {
        return counts[a] > counts[b];
    });
    while (sum < scale) {
        for (const std::uint8_t symbol : by_count) {
            if (sum == scale) break;
            ++model.freq[symbol];
            ++sum;
        }
    }
    while (sum > scale) {
        bool changed = false;
        for (const std::uint8_t symbol : by_count) {
            if (sum == scale) break;
            if (model.freq[symbol] > 1) {
                --model.freq[symbol];
                --sum;
                changed = true;
            }
        }
        if (!changed) fail("rANS 频度表无法归一化");
    }

    std::uint32_t running = 0;
    for (const std::uint8_t symbol : used) {
        model.cum[symbol] = running;
        running += model.freq[symbol];
        model.symbols.push_back(symbol);
    }
    return model;
}

class RansCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "rans.v1";
        d.name = "静态 rANS";
        d.kind = CodecKind::Entropy;
        d.version = 1;
        d.invertible = true;
        d.description = "零阶静态 rANS 熵编码，频度表随块存储，适合偏置数据与 BWT/MTF 之后。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams&) override {
        if (input.size()>kLegacyStageLimit) fail("rANS v1 input exceeds stage limit");
        const Model model = build_model(input);

        Bytes out;
        out.reserve(input.size() + 1024);
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        put_u16(out, static_cast<std::uint16_t>(model.symbols.size()));
        for (const std::uint8_t symbol : model.symbols) {
            put_u8(out, symbol);
            put_u16(out, static_cast<std::uint16_t>(model.freq[symbol]));
        }

        std::uint32_t state = kRansL;
        std::vector<std::uint8_t> renormalized;
        renormalized.reserve(input.size() + input.size() / 8 + 16);
        for (std::size_t index = input.size(); index-- > 0;) {
            const std::uint8_t symbol = input[index];
            const std::uint32_t frequency = model.freq[symbol];
            const std::uint32_t start = model.cum[symbol];
            const std::uint64_t x_max =
                (static_cast<std::uint64_t>(kRansL >> kScaleBits) << 8) * frequency;
            while (state >= x_max) {
                renormalized.push_back(static_cast<std::uint8_t>(state & 0xFFu));
                state >>= 8;
            }
            state = ((state / frequency) << kScaleBits) + (state % frequency) + start;
        }

        put_u32(out, state);
        for (auto it = renormalized.rbegin(); it != renormalized.rend(); ++it) {
            out.push_back(*it);
        }

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        if (!metadata.empty() || raw_size>kLegacyStageLimit) fail("invalid rANS v1 decoded size/metadata");
        const std::uint16_t used = reader.u16();
        if (used > 256) fail("rANS 符号表数量非法");

        std::array<std::uint32_t, 256> frequency{};
        std::array<std::uint32_t, 256> cumulative{};
        std::uint32_t total = 0;
        for (std::uint16_t i = 0; i < used; ++i) {
            const std::uint8_t symbol = reader.u8();
            const std::uint16_t value = reader.u16();
            if (frequency[symbol] || value>kScale-total) fail("invalid rANS v1 histogram");
            if (value == 0) fail("rANS 频度不能为 0");
            frequency[symbol] = value;
            cumulative[symbol] = total;
            total += value;
        }
        if (raw_size != 0 && used == 0) fail("rANS 非空数据缺少频度表");
        if (raw_size == 0 && used != 0) fail("rANS 空数据包含多余频度表");
        if (raw_size != 0 && total != kScale) fail("rANS 频度总和不是 2^14");

        std::vector<std::uint16_t> slots(kScale, 0);
        for (std::size_t symbol = 0; symbol < 256; ++symbol) {
            if (frequency[symbol] == 0) continue;
            for (std::uint32_t i = 0; i < frequency[symbol]; ++i) {
                slots[cumulative[symbol] + i] = static_cast<std::uint16_t>(symbol);
            }
        }

        std::uint32_t state = reader.u32();
        if (state>=kRansL*256u) fail("invalid rANS v1 state");
        if (state < kRansL) fail("rANS 初始状态非法");
        const ByteView tail = reader.bytes(reader.remaining());
        reader.expect_end();
        std::size_t position = 0;

        Bytes out;
        out.reserve(std::min<std::size_t>(raw_size,1u<<20));
        for (std::uint32_t i = 0; i < raw_size; ++i) {
            const std::uint32_t slot = state & (kScale - 1);
            const std::uint16_t symbol = slots[slot];
            out.push_back(static_cast<std::uint8_t>(symbol));
            state = frequency[symbol] * (state >> kScaleBits) +
                    slot - cumulative[symbol];
            while (state < kRansL) {
                if (position >= tail.size()) fail("rANS 重归一化字节不足");
                state = (state << 8) | tail[position++];
            }
        }
        if (position != tail.size()) fail("rANS 存在多余字节");

        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

// Four independent states share one reverse byte stream. A packed slot holds
// symbol, frequency minus one and bias in a 16 KiB decode table.
class InterleavedRans final : public ICodec {
    static constexpr unsigned bits=12, scale=1u<<bits;
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="rans.v2";
        d.version=2;
        d.name="Interleaved rANS";
        d.kind=CodecKind::Entropy;
        d.description="Four interleaved states and a 12-bit frequency table";
        return d;
    }
    EncodeResult encode(ByteView input,const CodecParams&) override {
        if (input.size()>(64u<<20)) fail("rANS v2 block too large");
        auto m=build_model(input,scale);
        struct Entry { uint32_t limit, freq, base, shift, reciprocal; };
        std::array<Entry,256> table;
        Bytes out;
        out.reserve(input.size()+800);
        put_u32(out,uint32_t(input.size()));
        put_u16(out,uint16_t(m.symbols.size()));
        for (auto s:m.symbols) {
            auto f=m.freq[s];
            const unsigned shift=31+std::bit_width(f-1);
            table[s]={((kRansL>>bits)<<8)*f,f,m.cum[s],shift,
                      uint32_t(((uint64_t{1}<<shift)+f-1)/f)};
            put_u8(out,s);
            put_u16(out,uint16_t(f));
        }
        uint32_t state[4]={kRansL,kRansL,kRansL,kRansL};
        const auto capacity=2*input.size();
        auto buf=std::make_unique_for_overwrite<uint8_t[]>(capacity);
        size_t pos=capacity;
        auto emit=[&](size_t i,uint32_t& x) {
            const auto& e=table[input[i]];
            // Always have two scratch bytes. Only commit the bytes actually used.
            buf[pos-1]=uint8_t(x);
            const unsigned drop=x>=e.limit;
            pos-=drop;
            x>>=8*drop;
            if (x>=e.limit) {
                buf[--pos]=uint8_t(x);
                x>>=8;
            }
            // x < 2^31, so rounding up adds strictly less than 1/f.
            const auto q=uint32_t((uint64_t(x)*e.reciprocal)>>e.shift);
            x+=q*(scale-e.freq)+e.base;
        };
        size_t i=input.size();
        while (i%4) { --i; emit(i,state[i&3]); }
        while (i) {
            i-=4;
            emit(i+3,state[3]); emit(i+2,state[2]);
            emit(i+1,state[1]); emit(i,state[0]);
        }
        for (auto x:state) put_u32(out,x);
        out.insert(out.end(),buf.get()+pos,buf.get()+capacity);
        return {std::move(out),{}};
    }
    DecodeResult decode(ByteView data,ByteView meta,const CodecParams&) override {
        Reader r(data);
        const auto size=r.u32();
        const auto count=r.u16();
        if (size>(64u<<20) || count>256 || (!size)!=(!count) || !meta.empty())
            fail("invalid rANS v2 header");
        std::array<uint32_t,scale> slots;
        bool seen[256]{};
        uint32_t total=0;
        for (unsigned i=0;i<count;++i) {
            auto s=r.u8();
            uint32_t f=r.u16();
            if (seen[s] || !f || total+f>scale) fail("invalid rANS v2 histogram");
            seen[s]=true;
            for (unsigned j=0;j<f;++j) slots[total++]=s|((f-1)<<8)|(j<<20);
        }
        if (size && total!=scale) fail("incomplete rANS v2 histogram");
        uint32_t state[4];
        for (auto& x:state) {
            x=r.u32();
            if (x<kRansL || x>=kRansL*256u) fail("invalid rANS v2 state");
        }
        const auto tail=r.bytes(r.remaining());
        size_t pos=0;
        Bytes out(size);
        auto step=[&](uint32_t& x,size_t i) {
            auto v=slots[x&(scale-1)];
            out[i]=uint8_t(v);
            x=(1+((v>>8)&(scale-1)))*(x>>bits)+(v>>20);
        };
        auto refill=[&](uint32_t& x) {
            while (x<kRansL) {
                if (pos==tail.size()) fail("truncated rANS v2");
                x=(x<<8)|tail[pos++];
            }
        };
        size_t i=0;
        // Each inverse step needs zero, one or two bytes. Calculate all four
        // offsets from the previous states before accessing the shared stream.
        auto group=[&](size_t base) {
            const auto va=slots[state[0]&(scale-1)], vb=slots[state[1]&(scale-1)];
            const auto vc=slots[state[2]&(scale-1)], vd=slots[state[3]&(scale-1)];
            auto inverse=[](uint32_t x,uint32_t v) {
                return (1+((v>>8)&(scale-1)))*(x>>bits)+(v>>20);
            };
            const auto x=inverse(state[0],va), y=inverse(state[1],vb);
            const auto z=inverse(state[2],vc), w=inverse(state[3],vd);
            out[base]=uint8_t(va); out[base+1]=uint8_t(vb);
            out[base+2]=uint8_t(vc); out[base+3]=uint8_t(vd);
            auto need=[](uint32_t v) { return unsigned(v<kRansL)+unsigned(v<(kRansL>>8)); };
            const unsigned a=need(x),b=need(y),c=need(z),d=need(w);
            const unsigned ab=a+b,cd=c+d;
            auto expand=[&](uint32_t v,unsigned count,unsigned offset) {
                uint16_t pair;
                std::memcpy(&pair,tail.data()+pos+offset,2);
                if constexpr (std::endian::native==std::endian::little)
                    pair=uint16_t((pair>>8)|(pair<<8));
                return uint32_t(((uint64_t(v)<<16)|pair)>>(16-count*8));
            };
            state[0]=expand(x,a,0);
            state[1]=expand(y,b,a);
            state[2]=expand(z,c,ab);
            state[3]=expand(w,d,ab+c);
            pos+=ab+cd;
        };
        // Two groups share one bounds check, up to two bytes per state.
        for (;i+8<=size && tail.size()-pos>=16;i+=8) {
            group(i);
            group(i+4);
        }
        for (;i<size;++i) {
            step(state[i&3],i);
            refill(state[i&3]);
        }
        for (auto x:state) if (x!=kRansL) fail("rANS v2 state mismatch");
        if (pos!=tail.size()) fail("trailing rANS v2 bytes");
        return {std::move(out)};
    }
};

} // namespace

void register_rans_codec() {
    CodecRegistry::instance().add(std::make_unique<RansCodec>());
    CodecRegistry::instance().add(std::make_unique<InterleavedRans>());
}

} // namespace ac
