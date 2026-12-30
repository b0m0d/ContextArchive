#include "ac/patch.hpp"
#include <algorithm>
#include <cstring>
#include <bit>
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
#include <immintrin.h>
#endif

namespace ac {
namespace {
// Explicit little-endian fingerprint, used for lookup only. COPY always verifies bytes.
std::uint32_t fingerprint(const std::uint8_t* p) {
    std::uint64_t x = 0;
    for (unsigned i = 0; i < 8; ++i) x |= std::uint64_t(p[i]) << (8*i);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    return static_cast<std::uint32_t>(x ^ (x >> 31));
}
constexpr unsigned add = 0, copy = 1, run = 2;
} // namespace

Sketch sketch_block(ByteView data) {
    Sketch sketch;
    sketch.fill(UINT32_MAX);
    for (std::size_t i = 0; i+8 <= data.size(); ++i) {
        const auto h = fingerprint(data.data()+i);
        auto& bucket = sketch[h & 31];
        bucket = std::min(bucket, h >> 5);
    }
    return sketch;
}

unsigned matching_buckets(const Sketch& a, const Sketch& b) {
    unsigned count = 0;
    for (unsigned i = 0; i < a.size(); ++i) count += a[i] != UINT32_MAX && a[i] == b[i];
    return count;
}

Bytes make_patch(ByteView base, ByteView target) {
    // One offset per slot, at most 1 MiB of working memory. Index every fourth
    // base position but probe every target position so insertions can realign.
    std::size_t slots = 1024;
    while (slots < base.size()/2 && slots < (1u<<18)) slots *= 2;
    std::vector<std::uint32_t> offsets(slots, UINT32_MAX);
    for (std::size_t i = 0; i+8 <= base.size(); i += 4)
        offsets[fingerprint(base.data()+i) & (slots-1)] = static_cast<std::uint32_t>(i);
    Bytes out;
    std::size_t start = 0, i = 0;
    int64_t displacement=0;
    auto flush = [&] {
        if (start == i) return;
        put_u8(out, add);
        put_varint(out, i-start);
        out.insert(out.end(), target.begin()+start, target.begin()+i);
    };
    while (i+8 <= target.size()) {
        // A 16 MiB checkpoint has ~16 positions per hash slot. The original
        // diagonal is often the longest match and hash collisions must not
        // evict it. Also follow the last COPY displacement after an insertion.
        std::uint32_t pos=UINT32_MAX;
        const int64_t shifted=int64_t(i)+displacement;
        if (shifted>=0 && uint64_t(shifted)+8<=base.size() &&
            !std::memcmp(target.data()+i,base.data()+shifted,8)) pos=uint32_t(shifted);
        else if (displacement && i+8<=base.size() && !std::memcmp(target.data()+i,base.data()+i,8)) pos=uint32_t(i);
        else pos=offsets[fingerprint(target.data()+i) & (slots-1)];
        if (pos != UINT32_MAX && std::memcmp(target.data()+i, base.data()+pos, 8) == 0) {
            displacement=int64_t(pos)-int64_t(i);
            std::size_t n = 8;
            while (i+n < target.size() && pos+n < base.size() && target[i+n] == base[pos+n]) ++n;
            flush();
            put_u8(out, copy);
            put_varint(out, n);
            put_varint(out, pos);
            i += n;
            start = i;
        } else {
            std::size_t n = 1;
            while (i+n < target.size() && target[i+n] == target[i]) ++n;
            if (n < 8) { ++i; continue; }
            flush();
            put_u8(out, run);
            put_varint(out, n);
            put_u8(out, target[i]);
            i += n;
            start = i;
        }
    }
    i = target.size();
    flush();
    return out;
}

Bytes apply_patch(ByteView base, ByteView patch, std::size_t expected) {
    if (expected > (16u<<20)) fail("差分目标块过大");
    Bytes out;
    out.reserve(expected);
    Reader reader(patch);
    while (!reader.eof()) {
        auto op = reader.u8();
        auto n = reader.varint();
        if (!n || n > expected-out.size()) fail("差分指令长度非法");
        if (op == run) {
            out.insert(out.end(), n, reader.u8());
            continue;
        }
        ByteView range;
        if (op == add) {
            range = reader.bytes(n);
        } else if (op == copy) {
            const auto pos = reader.varint();
            if (pos > base.size() || n > base.size()-pos) fail("差分复制越界");
            range = base.subspan(pos, n);
        } else fail("未知差分指令");
        out.insert(out.end(), range.begin(), range.end());
    }
    if (out.size() != expected) fail("差分重建长度不一致");
    return out;
}
} // namespace ac

namespace ac {
namespace {
constexpr size_t anchor_step=1024, slots=1u<<18;
constexpr size_t max_retained=64u<<20, max_bases=128;
constexpr size_t max_block=4u<<20;

// Match only verified bytes. Start on the most likely diagonal, then build
// a sparse local LZ index on demand when an insertion changes alignment.
Bytes sparse_patch(ByteView base,ByteView data,size_t limit) {
    Bytes out;
    std::vector<uint32_t> offsets;
    size_t i=0, literal=0;
    int64_t shift=0;
    auto flush=[&] {
        if (literal==i) return;
        put_u8(out,add);
        put_varint(out,i-literal);
        out.insert(out.end(),data.begin()+literal,data.begin()+i);
    };
    while (i+16<=data.size()) {
        if (out.size()+i-literal>limit) return {};
        auto equal=[&](size_t p) {
            return p<=base.size()-16 && std::memcmp(base.data()+p,data.data()+i,16)==0;
        };
        size_t p=size_t(int64_t(i)+shift);
        if (!equal(p)) {
            // Isolated substitutions are much cheaper to skip in place.
            if (i-literal<8) { ++i; continue; }
            if (offsets.empty()) {
                offsets.assign(65536,UINT32_MAX);
                for (size_t k=0;k+16<=base.size();k+=32)
                    offsets[fingerprint(base.data()+k)&65535]=uint32_t(k);
            }
            p=offsets[fingerprint(data.data()+i)&65535];
            if (!equal(p)) { ++i; continue; }
        }
        while (i>literal && p && base[p-1]==data[i-1]) { --p; --i; }
        flush();
        shift=int64_t(p)-int64_t(i);
        const auto bound=std::min(base.size()-p,data.size()-i);
        size_t n=16;
        while (n+32<=bound && !std::memcmp(base.data()+p+n,data.data()+i+n,32)) n+=32;
        while (n<bound && data[i+n]==base[p+n]) ++n;
        put_u8(out,copy);
        put_varint(out,n);
        put_varint(out,p);
        i+=n;
        literal=i;
    }
    i=data.size();
    flush();
    if (out.size()>limit) return {};
    return out;
}
}

void SparseBases::remember(uint32_t id,ByteView data,size_t packed) {
    if (data.size()<(64u<<10) || data.size()>max_block || packed<data.size()/100) return;
    if (slots_.empty()) slots_.resize(slots);
    while (bases_.size()>=max_bases || retained_+data.size()>max_retained) {
        retained_-=bases_.front().data.size();
        bases_.pop_front();
    }
    ++serial_;
    bases_.push_back({id,Bytes(data.begin(),data.end()),packed});
    retained_+=data.size();
    for (size_t i=0;i+32<=data.size();i+=anchor_step)
        slots_[fingerprint(data.data()+i)&(slots-1)]={serial_,uint32_t(i)};
}

Bytes SparseBases::probe(ByteView data,uint32_t& ref,uint64_t& candidates) const {
    if (bases_.empty() || data.size()<(64u<<10) || data.size()>max_block) return {};
    // Shared assets may lose sparse anchors to unrelated newer blocks.
    // Compare full bytes only after both boundaries agree. Emit a normal
    // V5 COPY rather than relying on a lookup key for data identity.
    for (auto it=bases_.rbegin();it!=bases_.rend();++it) {
        const auto& b=it->data;
        if (b.size()!=data.size() || std::memcmp(b.data(),data.data(),16) ||
            std::memcmp(b.data()+b.size()-16,data.data()+data.size()-16,16)) continue;
        ++candidates;
        if (!std::memcmp(b.data(),data.data(),b.size())) {
            ref=it->id;
            Bytes patch;
            put_u8(patch,copy);
            put_varint(patch,b.size());
            put_varint(patch,0);
            return patch;
        }
    }
    std::array<uint8_t,max_bases> votes{};
    size_t best=0;
    constexpr size_t width=1536;
    for (size_t j=0;j<8;++j) {
        const size_t start=(data.size()-width-32)*j/7;
        for (size_t i=start;i<start+width;++i) {
            auto slot=slots_[fingerprint(data.data()+i)&(slots-1)];
            const uint32_t age=serial_-slot.serial;
            if (!slot.serial || age>=bases_.size() || (votes[age]&(1u<<j))) continue;
            const auto& b=bases_[bases_.size()-1-age].data;
            if (slot.offset>b.size()-32 || std::memcmp(data.data()+i,b.data()+slot.offset,32)) continue;
            if (!votes[age]) ++candidates;
            votes[age]|=uint8_t(1u<<j);
            if (std::popcount(votes[age])>std::popcount(votes[best])) best=age;
        }
    }
    if (std::popcount(votes[best])<4) return {};
    const auto& base=bases_[bases_.size()-1-best];
    ref=base.id;
    // Charge literals and instructions before spending any encoding time.
    const size_t limit=std::min(data.size()/8,base.packed/3);
    return sparse_patch(base.data,data,limit);
}
} // namespace ac

namespace ac {
namespace {
uint64_t little64(const uint8_t* p) {
    uint64_t x;
    std::memcpy(&x,p,sizeof(x));
    if constexpr (std::endian::native!=std::endian::little) {
        x=0;
        for (unsigned j=0;j<8;++j) x|=uint64_t(p[j])<<(8*j);
    }
    return x;
}
// Only a ranking hint. Every emitted COPY still compares actual bytes.
constexpr uint32_t mul1=0x9e3779b1u,mul2=0x85ebca87u;
uint32_t minimum_scalar(const uint8_t* p,size_t count,uint32_t best=UINT32_MAX) {
    for (size_t i=0;i<count;++i) {
        auto x=little64(p+i);
        const uint32_t h=(uint32_t(x)*mul1)^(uint32_t(x>>32)*mul2);
        if (h) best=std::min(best,h);
    }
    return best;
}
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
__attribute__((target("avx2")))
uint32_t minimum_avx2(const uint8_t* p,size_t count) {
    const auto lo=_mm256_set1_epi32(int32_t(mul1)),hi=_mm256_set1_epi32(int32_t(mul2));
    auto best=_mm256_set1_epi32(-1);
    size_t i=0;
    for (;i+32<=count;i+=32) {
        // Four byte alignments cover all 32 sliding 8-byte words.
        for (size_t offset=0;offset<4;++offset) {
            auto a=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p+i+offset));
            auto b=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p+i+offset+4));
            auto hash=_mm256_xor_si256(_mm256_mullo_epi32(a,lo),_mm256_mullo_epi32(b,hi));
            hash=_mm256_or_si256(hash,_mm256_cmpeq_epi32(hash,_mm256_setzero_si256()));
            best=_mm256_min_epu32(best,hash);
        }
    }
    uint32_t lanes[8];
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(lanes),best);
    return minimum_scalar(p+i,count-i,*std::min_element(lanes,lanes+8));
}
#endif
} // namespace

ReuseSignature reuse_signature(ByteView block) {
    ReuseSignature result;
    if (block.size()<65536 || block.size()>max_block) fail("invalid reuse block size");
    result.head=little64(block.data());
    result.tail=little64(block.data()+block.size()-8);
    // Two runs preserve adjacency across a shift. For smaller blocks
    // spread all windows evenly, keeping the tail in bounds.
    constexpr size_t width=16384;
    // Four additional interior samples cover common bodies hidden by
    // unrelated headers and trailers. All offsets are bounded by size-width.
    for (size_t j=0;j<result.minima.size();++j) {
        size_t offset=j>=8 ? (block.size()-width)*(j-7)/5 :
                      block.size()<8*width ? (block.size()-width)*j/7 :
                      j<4 ? j*width : block.size()-(8-j)*width;
        auto best=UINT32_MAX;
        for (size_t k=0;k<8;++k) {
            const auto* start=block.data()+offset+k*2048;
            const size_t count=k==7 ? 2048-7 : 2048;
            uint32_t hash;
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
            if (__builtin_cpu_supports("avx2"))
                hash=minimum_avx2(start,count);
            else
#endif
                hash=minimum_scalar(start,count);
            result.fragments[8*j+k]=hash;
            best=std::min(best,hash);
        }
        result.minima[j]=best;
    }
    std::sort(result.fragments.begin(),result.fragments.end());
    return result;
}

unsigned shared_fragments(const ReuseSignature& a,const ReuseSignature& b) {
    // Count distinct anchors, never let repeated padding dominate.
    auto i=a.fragments.begin(),j=b.fragments.begin();
    unsigned common=0;
    while (i!=a.fragments.end() && j!=b.fragments.end()) {
        if (*i<*j) ++i;
        else if (*j<*i) ++j;
        else {
            const auto key=*i;
            if (key==UINT32_MAX) break;
            ++common;
            while (i!=a.fragments.end() && *i==key) ++i;
            while (j!=b.fragments.end() && *j==key) ++j;
        }
    }
    return common;
}

unsigned reuse_score(const ReuseSignature& a,const ReuseSignature& b) {
    unsigned matches=0;
    for (size_t j=0;j<a.minima.size();++j)
        matches+=a.minima[j]==b.minima[j] && a.minima[j]!=UINT32_MAX;
    if (a.head==b.head && a.tail==b.tail && a.minima==b.minima) return 13;
    return matches;
}

Bytes reuse_patch(ByteView base,ByteView target,size_t limit) {
    if (base.size()<65536 || base.size()>max_block ||
        target.size()<65536 || target.size()>max_block) return {};
    if (base.size()==target.size() && !std::memcmp(base.data(),target.data(),base.size())) {
        Bytes patch;
        put_u8(patch,copy);
        put_varint(patch,base.size());
        put_varint(patch,0);
        return patch;
    }
    return sparse_patch(base,target,std::min(2*target.size()/3,limit));
}
} // namespace ac
