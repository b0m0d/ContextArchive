#if defined(__SSE2__) && !defined(AC_PORTABLE)
#include <emmintrin.h>
#endif
// Delta 组件：按固定宽度做字节差分，增强数值序列的局部规律。
//
// 对数值型数据（传感器、时间序列、CSV 整数列）效果明显：
//   X = [1000,1001,1002,1003] -> D = [1000,1,1,1]
// 参数：width ∈ [1,8]，表示差分间隔（字节）。
#include "ac/registry.hpp"
#include "adaptive_numeric_planes.hpp"
#include "tensor_field_planes.hpp"
#include <algorithm>
#include <bit>
#include <cstring>

namespace ac {
namespace {

class DeltaCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "delta.v1";
        d.name = "Delta";
        d.kind = CodecKind::Transform;
        d.version = 1;
        d.invertible = true;
        d.params = {{"width", "int", "1", "差分间隔（字节），取值 1..8", "1", "8", ""}};
        d.description = "字节差分变换；对有规律数值序列可显著降低信息熵。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        const int width = clamp_width(params.get_int("width", 1));
        Bytes out;
        out.reserve(input.size() + 5);
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        put_u8(out, static_cast<std::uint8_t>(width));

        const std::size_t n = input.size();
        const std::size_t step = static_cast<std::size_t>(width);
        for (std::size_t i = 0; i < n; ++i) {
            if (i < step) {
                out.push_back(input[i]);
            } else {
                out.push_back(static_cast<std::uint8_t>(input[i] - input[i - step]));
            }
        }

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView, const CodecParams&) override {
        Reader reader(input);
        const std::uint32_t raw_size = reader.u32();
        const int width = clamp_width(reader.u8());
        ByteView payload = reader.bytes(raw_size);
        reader.expect_end();

        Bytes out;
        out.resize(raw_size);
        const std::size_t step = static_cast<std::size_t>(width);
        for (std::size_t i = 0; i < raw_size; ++i) {
            if (i < step) {
                out[i] = payload[i];
            } else {
                out[i] = static_cast<std::uint8_t>(payload[i] + out[i - step]);
            }
        }
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }

private:
    static int clamp_width(long long width) {
        if (width < 1 || width > 8) fail("delta width 必须位于 1..8");
        return static_cast<int>(width);
    }
};

// Unsigned little-endian differences, zigzag residuals and byte lanes.
// Odd trailing bytes remain literal. No expansion and no per-block headers.
class WordPlaneCodec final : public ICodec {
    template<class T,bool inverse>
    static Bytes process(ByteView in,size_t step) {
        constexpr size_t w=sizeof(T);
        const size_t count=in.size()/w;
        Bytes out(in.size());
        const size_t first=std::min(step,count);
        std::copy_n(in.begin(),first*w,out.begin());
        const size_t span=count-first;
        auto load=[](const uint8_t* p) {
            T x;
            if constexpr (std::endian::native==std::endian::little)
                std::memcpy(&x,p,w);
            else {
                x=0;
                for (size_t j=0;j<w;++j) x|=T(p[j])<<(8*j);
            }
            return x;
        };
        if constexpr (inverse) {
            if (step==1 && count) {
                T x=load(in.data());
                size_t i=1;
#if defined(__SSE2__) && !defined(AC_PORTABLE)
                // Prefix sum eight signed residuals modulo 2^16. Each
                // 64-bit load stays in its plane, including odd tails.
                if constexpr (w==2) {
                    auto carry=_mm_set1_epi16(short(x));
                    for (;i+8<=count;i+=8) {
                        const auto* p=in.data()+w+i-1;
                        auto lo=_mm_loadl_epi64(reinterpret_cast<const __m128i*>(p));
                        auto hi=_mm_loadl_epi64(reinterpret_cast<const __m128i*>(p+span));
                        auto z=_mm_unpacklo_epi8(lo,hi);
                        auto sign=_mm_srai_epi16(_mm_slli_epi16(z,15),15);
                        auto v=_mm_xor_si128(_mm_srli_epi16(z,1),sign);
                        v=_mm_add_epi16(v,_mm_slli_si128(v,2));
                        v=_mm_add_epi16(v,_mm_slli_si128(v,4));
                        v=_mm_add_epi16(v,_mm_slli_si128(v,8));
                        v=_mm_add_epi16(v,carry);
                        _mm_storeu_si128(reinterpret_cast<__m128i*>(out.data()+w*i),v);
                        carry=_mm_shuffle_epi32(_mm_shufflehi_epi16(v,255),255);
                    }
                    x=T(_mm_extract_epi16(carry,0));
                }
#endif
                for (;i<count;++i) {
                    T z=0;
                    for (size_t j=0;j<w;++j) z|=T(in[w+i-1+j*span])<<(8*j);
                    x=T(x+T((z>>1)^T(0-(z&1))));
                    for (size_t j=0;j<w;++j) out[i*w+j]=uint8_t(x>>(8*j));
                }
                std::copy(in.begin()+count*w,in.end(),out.begin()+count*w);
                return out;
            }
        }
        for (size_t i=first;i<count;++i) {
            const size_t pos=first*w+i-first;
            if constexpr (!inverse) {
                T diff=T(load(in.data()+w*i)-load(in.data()+w*(i-step)));
                T z=T((diff<<1)^T(0-(diff>>(w*8-1))));
                for (size_t j=0;j<w;++j) out[pos+j*span]=uint8_t(z>>(8*j));
            } else {
                T z=0;
                for (size_t j=0;j<w;++j) z|=T(in[pos+j*span])<<(8*j);
                T diff=T((z>>1)^T(0-(z&1)));
                T x=T(load(out.data()+w*(i-step))+diff);
                for (size_t j=0;j<w;++j) out[i*w+j]=uint8_t(x>>(8*j));
            }
        }
        std::copy(in.begin()+count*w,in.end(),out.begin()+count*w);
        return out;
    }
    template<bool inverse>
    static Bytes apply(ByteView in,const CodecParams& p) {
        auto w=p.get_int("width",2), step=p.get_int("step",1);
        if (step<1 || step>64) fail("invalid word plane step");
        if (w==2) return process<uint16_t,inverse>(in,step);
        if (w==4) return process<uint32_t,inverse>(in,step);
        fail("invalid word plane width");
    }
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="wordplane.v1";
        d.name="Word Delta Planes";
        d.kind=CodecKind::Transform;
        d.version=1;
        d.invertible=true;
        d.params={{"width","int","2","整数宽度","2","4","2,4"},
                  {"step","int","1","预测间距（整数个数）","1","64",""}};
        d.description="小端整数差分、ZigZag 和字节分平面";
        return d;
    }
    EncodeResult encode(ByteView in,const CodecParams& p) override {
        return {apply<false>(in,p),{}};
    }
    DecodeResult decode(ByteView in,ByteView meta,const CodecParams& p) override {
        if (!meta.empty()) fail("unexpected word plane metadata");
        return {apply<true>(in,p)};
    }
};

// Bytewise XOR predictor: useful when adjacent values share a bit mask
// (not necessarily a small signed difference). No endian or alignment rule;
// first lag bytes are literals and the length is unchanged.
class XorLagCodec final : public ICodec {
    static size_t lag(const CodecParams& p){
        const auto text=p.get("lag","1");
        if(text.empty()||text.size()>3||text.find_first_not_of("0123456789")!=std::string::npos)fail("invalid xorlag lag");
        const auto n=p.get_int("lag",1);
        if(n<1||n>256)fail("xorlag lag outside 1..256");
        return static_cast<size_t>(n);
    }
public:
    CodecDescriptor describe() const override{
        CodecDescriptor d;
        d.id="xorlag.v1";d.name="Lagged XOR";d.kind=CodecKind::Transform;
        d.version=1;d.invertible=true;
        d.params={{"lag","int","1","Distance in bytes","1","256",""}};
        d.description="Copy the prefix, XOR each subsequent byte with its lagged original.";
        return d;
    }
    EncodeResult encode(ByteView src,const CodecParams& p) override{
        const size_t k=lag(p);
        Bytes out(src.begin(),src.end());
        for(size_t i=k;i<src.size();++i)out[i]^=src[i-k];
        return {std::move(out),{}};
    }
    DecodeResult decode(ByteView src,ByteView meta,const CodecParams& p) override{
        if(!meta.empty())fail("unexpected xorlag metadata");
        const size_t k=lag(p);
        Bytes out(src.begin(),src.end());
        for(size_t i=k;i<out.size();++i)out[i]^=out[i-k];
        return {std::move(out)};
    }
};

// Bytewise lag predictor. The graph carries the stride, so no size header
// or padding is required and a partial final record is always reversible.
class StrideCodec final : public ICodec {
    static size_t lag(const CodecParams& params) {
        auto n=params.get_int("lag",4);
        if (n<1 || n>4096) fail("stride lag outside 1..4096");
        return size_t(n);
    }
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="stride.v1";
        d.name="Stride Delta";
        d.kind=CodecKind::Transform;
        d.invertible=true;
        d.version=1;
        d.params={{"lag","int","4","预测字节间距","1","4096",""}};
        d.description="按记录间距预测字节并写入模 256 残差";
        return d;
    }
    EncodeResult encode(ByteView in,const CodecParams& params) override {
        auto k=std::min(in.size(),lag(params));
        EncodeResult out;
        out.data.resize(in.size());
        std::copy_n(in.begin(),k,out.data.begin());
        for (size_t i=k;i<in.size();++i) out.data[i]=uint8_t(in[i]-in[i-k]);
        return out;
    }
    DecodeResult decode(ByteView in,ByteView metadata,const CodecParams& params) override {
        if (!metadata.empty()) fail("unexpected stride metadata");
        auto k=std::min(in.size(),lag(params));
        DecodeResult out;
        out.data.resize(in.size());
        std::copy_n(in.begin(),k,out.data.begin());
        for (size_t i=k;i<in.size();++i) out.data[i]=uint8_t(in[i]+out.data[i-k]);
        return out;
    }
};

} // namespace

void register_delta_codec() {
    CodecRegistry::instance().add(std::make_unique<tensorplanes::Codec>());
    CodecRegistry::instance().add(std::make_unique<numplanes::Codec>());
    CodecRegistry::instance().add(std::make_unique<DeltaCodec>());
    CodecRegistry::instance().add(std::make_unique<StrideCodec>());
    CodecRegistry::instance().add(std::make_unique<XorLagCodec>());
    CodecRegistry::instance().add(std::make_unique<WordPlaneCodec>());
}

} // namespace ac
