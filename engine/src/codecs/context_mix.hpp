#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#if defined(__SSE2__) && !defined(AC_CM_SCALAR_SCORE)
#include <emmintrin.h>
#endif

namespace ac::cm {

// A binary interval coder. The encoder and decoder use only integer arithmetic.
template<bool Reading> struct Range {
    uint32_t lo = 0, hi = UINT32_MAX, code = 0;
    ByteView input;
    Bytes& output;
    size_t pos = 0;
    uint32_t next() {
        if (pos == input.size()) fail("上下文编码数据截断");
        return input[pos++];
    }
    Range(ByteView data, Bytes& dest) : input(data), output(dest) {
        if constexpr (Reading) for (int i=0;i<4;++i) code = code*256 + next();
    }
    int bit(unsigned p, int value) {
        const uint32_t mid = lo + uint32_t((uint64_t(hi-lo)*p)>>16);
        if constexpr (Reading) value = code <= mid;
        if (value) hi = mid;
        else lo = mid+1;
        while ((lo>>24) == (hi>>24)) {
            if constexpr (Reading) code = code*256 + next();
            else output.push_back(uint8_t(lo>>24));
            lo <<= 8;
            hi = (hi<<8)|255;
        }
        return value;
    }
    void finish() {
        if constexpr (Reading) {
            if (pos != input.size() || code != lo) fail("上下文编码尾部无效");
        } else for (int i=24;i>=0;i-=8) output.push_back(uint8_t(lo>>i));
    }
};

inline uint32_t mix(uint32_t x) {
    x ^= x>>16;
    x *= 0x7feb352du;
    x ^= x>>15;
    return x*0x846ca68bu;
}

// Each tagged bucket holds the binary decision tree for one nibble.
// Exact tag replacement and update order are shared by encoder and decoder.
// State zero is exactly (0,0). Use compact IDs for reachable count pairs.
// Keep two bytes per node: the collision/replacement semantics are unchanged.
struct Group { uint16_t tag{}; uint16_t tree[15]{}; };
struct Tables {
    // Log odds in 1/32-bit units. No floating-point rounding in the format.
    static constexpr unsigned capacity = 4096;
    int16_t score[capacity];
    uint16_t next[2][capacity];
    uint16_t sigmoid[1025];
    Tables() {
        auto log = [](unsigned n) {
            int k = std::bit_width(n)-1;
            return 32*k+int((n<<5)>>k)-32;
        };
        // Enumerate the exact saturating/decaying counter automaton once.
        // IDs in the temporary reverse map are one-based. The hot tables
        // occupy 24 KiB instead of the old 128 KiB two-dimensional score.
        std::vector<uint16_t> ids(65536);
        std::array<uint16_t,capacity> pairs{};
        unsigned size=0;
        auto intern=[&](unsigned a,unsigned b) -> uint16_t {
            unsigned key=a*256+b;
            auto& id=ids[key];
            if (!id) {
                if (size==capacity) fail("CM state limit exceeded");
                pairs[size]=uint16_t(key);
                id=uint16_t(++size);
            }
            return uint16_t(id-1);
        };
        auto decay=[](unsigned x) { return x>5 ? 3+(x>>1) : x; };
        intern(0,0);
        for (unsigned i=0;i<size;++i) {
            unsigned a=pairs[i]>>8,b=pairs[i]&255;
            score[i]=int16_t(log(4*b+1)-log(4*a+1));
            next[0][i]=intern(a+(a!=255),decay(b));
            next[1][i]=intern(decay(a),b+(b!=255));
        }
        uint64_t odds = 1u<<24;
        for (int i=0;i<=512;++i) {
            const int q = std::max<uint64_t>(1, (uint64_t(65536)<<24)/((1u<<24)+odds));
            sigmoid[512-i] = q;
            sigmoid[512+i] = 65536-q;
            odds = (odds*66971+32768)>>16;
        }
    }
};

// Store the first 32 bytes (12 in v2) of a repeated run in the ordinary model.
// The remaining length uses a self-delimiting Elias gamma code.
template<bool Reading>
unsigned more_bytes(Range<Reading>& coder, unsigned count, unsigned limit) {
    unsigned bits = 0;
    while (coder.bit(32768, (count+1)>>(bits+1) != 0)) {
        if (++bits > 26) fail("匹配长度溢出");
    }
    unsigned n = 1;
    while (bits) {
        --bits;
        n = 2*n + coder.bit(32768, ((count+1)>>bits)&1);
    }
    if (n-1 > limit) fail("匹配长度越界");
    return n-1;
}

inline const Tables& prediction_tables() {
    static const Tables tables;
    return tables;
}

// The fourteen independent table lookups are costly dependency chains. Expose
// them to GCC's scheduler while preserving the order of aliased bucket writes.
// The smaller v2 kernel keeps its ordinary loop and existing code size.
template<int N, class Op> inline void each_context(Op&& op) {
    if constexpr (N == 14) {
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 14
#endif
        for (int k = 0; k < N; ++k) op(k);
    } else {
        for (int k = 0; k < N; ++k) op(k);
    }
}

template<bool Fast> struct Predictor {
    static constexpr int contexts = Fast ? 6 : 14;
    static constexpr int width = contexts+2;
    static constexpr size_t banks = Fast ? 2 : 4;
    using Weights = std::array<int16_t,width>;
    std::vector<Group> slots;
    std::vector<uint32_t> last;
    std::vector<Weights> weights;
    explicit Predictor(size_t size) : slots(std::clamp<size_t>(std::bit_ceil(size), 1<<14, Fast ? (1<<20) : (1<<22))),
        last(slots.size()), weights(1088) {}

    template<bool Reading, class Buffer>
    void run(Buffer& data, Range<Reading>& coder) {
        const Tables& tables=prediction_tables();
        uint32_t word = 0, previous_word = 0, classes = 0, history = 0;
        uint64_t recent = 0;
        size_t ref = 0;
        unsigned length = 0;
        unsigned skip = 0;
        for (size_t i=0;i<data.size();++i) {
            uint32_t a = recent & 255, b = (recent>>8)&255, c = (recent>>16)&255;
            uint32_t d = (recent>>24)&255;
            uint32_t h4 = uint32_t(recent), h8 = (recent>>32)*317u + h4;
            auto& ptr = last[mix(h4) & (last.size()-1)];
            if (!length && ptr && i>=4) {
                ref = ptr;
                while (length<64 && length<ref && data[ref-1-length]==data[i-1-length]) ++length;
                if (length<4) length = 0;
            }
            ptr = uint32_t(i);
            const int expected = length ? data[ref] : 0;
            if (length == (Fast ? 12u : 32u)) {
                unsigned count = 0;
                if constexpr (!Reading) {
                    while (i+count < data.size() && data[i+count]==data[ref+count]) ++count;
                }
                skip = more_bytes(coder, count, unsigned(data.size()-i));
            }
            if (skip) {
                --skip;
                if constexpr (Reading) data[i] = uint8_t(expected);
                ++ref;
                ++length;
            } else {
                unsigned strength = std::bit_width(std::min(length, 255u));
                // Orders 0, 1, 2, 3, 4, 6, 8, 12 plus sparse, byte-class and word contexts.
                uint32_t keys[14] = {0, a, uint32_t(recent&65535), h4&0xffffff, h4,
                    h4+uint32_t((recent>>32)&65535)*317, h8, history,
                    b, d, a*256+c, a*256+d, classes*256+a, word ? word : previous_word};
                int prefix = 1;
                bool matching = length != 0;
                Group* groups[contexts]{};
                int node = 1;
                for (int j=7;j>=0;--j) {
                    if (j==7 || j==3) {
                        node = 1;
                        uint16_t tags[contexts];
                        each_context<contexts>([&](int k) {
                            const auto h=mix(keys[k]*16777619u+k*0x9e3779b9u+uint32_t(prefix));
                            groups[k]=&slots[h & (slots.size()-1)];
                            tags[k]=uint16_t(h>>16);
#if defined(__GNUC__) || defined(__clang__)
                            __builtin_prefetch(groups[k],1,3);
#endif
                        });
                        // Distinct contexts can alias. Always replace in wire order.
                        each_context<contexts>([&](int k) {
                            if (groups[k]->tag!=tags[k]) *groups[k]=Group{tags[k]};
                        });
                    }
                    int16_t x[width];
                    unsigned used = 0;
                    each_context<contexts>([&](int k) {
                        const auto state=groups[k]->tree[node-1];
                        x[k]=tables.score[state];
                        if (k<8) used+=state!=0;
                    });
                    x[contexts] = matching ? ((expected>>j)&1 ? 1 : -1)*int(32*strength) : 0;
                    x[contexts+1] = 32;
                    // Independent online weight banks share the prediction error.
                    Weights* model[] = {&weights[a], &weights[256+prefix],
                        &weights[512+used*32+strength*2+matching],
                        &weights[832+((classes>>4)&255)]};
                    int sum = 0;
#if defined(__SSE2__) && !defined(AC_CM_SCALAR_SCORE)
                    // Each bank weight is in [-4096,4096]; even four banks
                    // fit signed 16 bits before the exact paired products.
                    __m128i accum = _mm_setzero_si128();
                    for (int k=0;k<width;k+=8) {
                        __m128i combined = _mm_loadu_si128(reinterpret_cast<const __m128i*>(model[0]->data()+k));
                        for (size_t m=1;m<banks;++m)
                            combined = _mm_add_epi16(combined,_mm_loadu_si128(reinterpret_cast<const __m128i*>(model[m]->data()+k)));
                        accum = _mm_add_epi32(accum,_mm_madd_epi16(combined,_mm_loadu_si128(reinterpret_cast<const __m128i*>(x+k))));
                    }
                    accum = _mm_add_epi32(accum,_mm_shuffle_epi32(accum,0x4e));
                    accum = _mm_add_epi32(accum,_mm_shuffle_epi32(accum,0xb1));
                    sum = _mm_cvtsi128_si32(accum);
#else
                    for (size_t m=0;m<banks;++m)
                        for (int k=0;k<width;++k) sum += x[k]*(*model[m])[k];
#endif
                    const unsigned p = tables.sigmoid[512+std::clamp(sum>>10,-512,512)];
                    const int y = coder.bit(p,(data[i]>>j)&1);
#if defined(__SSE2__) && !defined(AC_CM_SCALAR_SCORE)
                    // err = elo + carry*65536. For rounding >>21 only the
                    // signed high half of the product contributes:
                    // ((err*x + 2^20)>>21) = ((high16(elo*x)+carry*x+16)>>5).
                    const int16_t elo = static_cast<int16_t>(-int(p));
                    const __m128i ev = _mm_set1_epi16(elo);
                    const __m128i positive = _mm_set1_epi16(static_cast<int16_t>(-y));
                    const __m128i negative = _mm_set1_epi16(static_cast<int16_t>(-int(p>32768)));
                    for (int k=0;k<width;k+=8) {
                        const __m128i xv = _mm_loadu_si128(reinterpret_cast<const __m128i*>(x+k));
                        __m128i delta = _mm_add_epi16(_mm_mulhi_epi16(ev,xv),_mm_sub_epi16(_mm_and_si128(positive,xv),_mm_and_si128(negative,xv)));
                        delta = _mm_srai_epi16(_mm_add_epi16(delta,_mm_set1_epi16(16)),5);
                        for (size_t m=0;m<banks;++m) {
                            auto ptr = reinterpret_cast<__m128i*>(model[m]->data()+k);
                            __m128i v = _mm_add_epi16(_mm_loadu_si128(ptr),delta);
                            v = _mm_min_epi16(_mm_set1_epi16(4096),_mm_max_epi16(_mm_set1_epi16(-4096),v));
                            _mm_storeu_si128(ptr,v);
                        }
                    }
#else
                    const int err = y*65536-int(p);
                    Weights update;
                    for (int k=0;k<width;++k)
                        update[k] = int16_t((err*x[k]+(1<<20))>>21);
                    for (size_t m=0;m<banks;++m)
                        for (int k=0;k<width;++k)
                            (*model[m])[k] = int16_t(std::clamp((*model[m])[k]+update[k],-4096,4096));
#endif
                    const auto* advance=tables.next[y];
                    each_context<contexts>([&](int k) {
                        auto& state=groups[k]->tree[node-1];
                        state=advance[state];
                    });
                    matching &= y==((expected>>j)&1);
                    prefix = prefix*2+y;
                    node = node*2+y;
                }
                if constexpr (Reading) data[i] = uint8_t(prefix);
                if (matching) { ++length; ++ref; }
                else length = 0;
            }
            uint8_t v = data[i];
            history = history*317 + v;
            if (i>=12) {
                constexpr uint32_t power = []{uint32_t p=1;for(int t=0;t<12;++t)p*=317;return p;}();
                history -= power*data[i-12];
            }
            recent = recent*256+v;
            bool alpha = (v|32)>='a' && (v|32)<='z';
            classes = classes*16 + (alpha ? 1 : v>='0' && v<='9' ? 2 : v==32 ? 3 :
                       v==0 ? 4 : v<32 ? 5 : 6+(v>>5));
            if (alpha) word = word*263+(v|32);
            else if (word) { previous_word=word; word=0; }
        }
        coder.finish();
    }
};
}
