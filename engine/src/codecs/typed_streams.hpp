#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <bit>
#include <charconv>

// Structural nodes used by the reversible DAG. An empty byte lane is valid.
namespace ac::typed {
enum class Type { Bytes, U32, Residual };
constexpr size_t limit = 128u << 20;

inline bool digit(uint8_t c) { return c >= '0' && c <= '9'; }

// A marker records decimal width. Preserve signs, punctuation, quoting,
// exponent notation, leading zeroes and even embedded NUL literally.
inline void numbers(ByteView in, Bytes& shape, Bytes& values) {
    for (size_t i=0; i<in.size();) {
        if (!digit(in[i])) {
            if (!in[i]) shape.push_back(0);
            shape.push_back(in[i++]);
            continue;
        }
        uint32_t v=0;
        size_t start=i;
        while (i<in.size() && digit(in[i]) && i-start<9)
            v=v*10+in[i++]-'0';
        shape.push_back(0);
        shape.push_back(uint8_t(i-start));
        put_u32(values,v);
    }
}

inline Bytes decimals(ByteView shape, ByteView values) {
    Reader s(shape), v(values);
    Bytes out;
    while (s.remaining()) {
        const auto c=s.u8();
        const auto width=c ? 0 : s.u8();
        if (width>9 || out.size()+std::max<int>(1,width)>limit) fail("数字恢复长度越界");
        if (!width) { out.push_back(c); continue; }
        char buf[10];
        const auto n=std::to_chars(buf,buf+10,v.u32()).ptr-buf;
        if (n>width) fail("十进制宽度不匹配");
        out.insert(out.end(),width-n,'0');
        out.insert(out.end(),buf,buf+n);
    }
    v.expect_end();
    return out;
}

// Per 128 values, one width byte and little-endian bits; count only once.
inline Bytes pack(ByteView in) {
    if (in.size()%4 || in.size()>limit*2) fail("整数流大小无效");
    Bytes out;
    put_u32(out,uint32_t(in.size()/4));
    Reader r(in);
    while (r.remaining()) {
        const size_t n=std::min<size_t>(128,r.remaining()/4);
        uint32_t values[128], mask=0;
        for (size_t i=0;i<n;++i) mask|=(values[i]=r.u32());
        const unsigned width=std::bit_width(mask);
        out.push_back(uint8_t(width));
        uint64_t buffer=0;
        unsigned bits=0;
        for (size_t i=0;i<n;++i) {
            buffer|=uint64_t(values[i])<<bits;
            bits+=width;
            while (bits>=8) { out.push_back(uint8_t(buffer)); buffer>>=8; bits-=8; }
        }
        if (bits) out.push_back(uint8_t(buffer));
    }
    return out;
}

inline Bytes unpack(ByteView in) {
    Reader r(in);
    size_t left=r.u32();
    if (left>limit/2 || (left+127)/128>r.remaining()) fail("位打包长度无效");
    Bytes out;
    while (left) {
        const auto n=std::min<size_t>(128,left);
        const unsigned width=r.u8();
        if (width>32) fail("位宽越界");
        uint64_t buffer=0;
        unsigned bits=0;
        for (size_t i=0;i<n;++i) {
            while (bits<width) { buffer|=uint64_t(r.u8())<<bits; bits+=8; }
            put_u32(out,uint32_t(buffer & ((uint64_t(1)<<width)-1)));
            buffer>>=width;
            bits-=width;
        }
        if (buffer) fail("位填充无效");
        left-=n;
    }
    r.expect_end();
    return out;
}

inline Bytes transform(std::string_view op, Bytes data, bool inverse) {
    if (op=="pack32") return inverse ? unpack(data) : pack(data);
    if (data.size()%4) fail("整数流未按 4 字节对齐");
    if (op=="u32" || op=="bytes") return data;
    Reader r(data);
    Bytes out;
    out.reserve(data.size());
    uint32_t prev=0;
    while (r.remaining()) {
        const uint32_t x=r.u32();
        if (op=="zigzag") {
            put_u32(out,inverse ? (x>>1)^(0u-(x&1)) : (x<<1)^(0u-(x>>31)));
        } else {
            const uint32_t y=inverse ? prev+x : x-prev;
            put_u32(out,y);
            prev=inverse ? y : x;
        }
    }
    return out;
}

// Include each delimiter in its preceding field. No per-row index required.
// Quotes closed and reopened by a doubled quote preserve the quoted state.
inline bool field_end(uint8_t c, bool& quoted, uint8_t sep) {
    if (c=='"') quoted=!quoted;
    return !quoted && (c==sep || c=='\n');
}
inline void columns(ByteView data, std::vector<Bytes>& lanes, uint8_t sep) {
    size_t col=0;
    bool quoted=false;
    for (auto c:data) {
        lanes[col].push_back(c);
        if (!field_end(c,quoted,sep)) continue;
        if (c=='\n') {
            col=0;
        } else if (++col==lanes.size()) fail("表格列数过多");
    }
    if (quoted)
        fail("不完整的表格行");
}
inline Bytes rows(const std::vector<Bytes>& lanes, uint8_t sep) {
    std::vector<size_t> pos(lanes.size());
    Bytes out;
    size_t col=0;
    while (pos[col]<lanes[col].size()) {
        bool quoted=false;
        const auto& lane=lanes[col];
        while (pos[col]<lane.size()) {
            if (out.size()>=limit) fail("表格过大");
            const auto c=lane[pos[col]++];
            out.push_back(c);
            if (!field_end(c,quoted,sep)) continue;
            if (c=='\n') col=0;
            else if (++col==lanes.size()) fail("列数越界");
            break;
        }
        if (quoted) fail("表格列截断");
    }
    for (size_t j=0;j<lanes.size();++j)
        if (pos[j]!=lanes[j].size()) fail("表格列长度异常");
    return out;
}
} // namespace ac::typed
