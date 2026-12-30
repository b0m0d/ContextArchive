#pragma once
#include "ac/registry.hpp"
#include <cstring>

namespace ac {
// Byte-preserving packing of UTF-8 triples for U+3000..U+ABFF and U+FF00..U+FFFF.
// No Unicode conversion or boundary assumptions. ASCII stays literal,
// 80..FC introduces a pair, FD/FE abbreviate U+3002/U+FF0C, FF escapes a high byte.
class CjkCodec final : public ICodec {
    static constexpr size_t limit=64u<<20;
    static inline void expand(uint8_t a,uint8_t b,uint8_t* out) {
        out[0]=uint8_t(0xe3+((a-128)>>4));
        out[1]=uint8_t(128|((a&15)<<2)|(b>>6));
        out[2]=uint8_t(128|(b&63));
    }
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="cjk.v1";
        d.name="CJK UTF-8 pairs";
        d.kind=CodecKind::Transform;
        d.version=1;
        d.invertible=true;
        d.description="常见三字节 UTF-8 字符打包，保留原始字节与截断片段";
        return d;
    }
    EncodeResult encode(ByteView in,const CodecParams&) override {
        if(in.size()>limit) fail("cjk input too large");
        EncodeResult r;
        const size_t n=in.size();
        r.data.resize(n+1);
        size_t j=0;
        for(size_t i=0;i<n && j<n;) {
            const auto x=in[i];
            if(x<128) {r.data[j++]=x; ++i; continue;}
            if (i+2<n && x>=0xe3 && (x<=0xea || x==0xef) &&
                (in[i+1]&192)==128 && (in[i+2]&192)==128) {
                unsigned v=((x-0xe3)<<12)|((in[i+1]&63)<<6)|(in[i+2]&63);
                if (v==2 || v==0xcf0c) {
                    r.data[j++]=v==2 ? 253 : 254;
                    i+=3;
                    continue;
                }
                if (v<0x7c00 || v>=0xcf00) {
                    r.data[j++]=v<0x7c00 ? uint8_t(128+(v>>8)) : 252;
                    r.data[j++]=uint8_t(v);
                    i+=3;
                    continue;
                }
            }
            r.data[j++]=255; r.data[j++]=x; ++i;
        }
        // Never pass an expanded intermediate to the next component.
        if (j>=n) {
            r.data.assign(in.begin(),in.end());
            put_u32(r.metadata,uint32_t(n)|0x80000000u);
        } else {
            r.data.resize(j);
            put_u32(r.metadata,uint32_t(n));
        }
        return r;
    }
    DecodeResult decode(ByteView in,ByteView meta,const CodecParams& params) override {
        return decode_reuse(in,meta,params,{});
    }
    DecodeResult decode_reuse(ByteView in,ByteView meta,const CodecParams&,Bytes prior) override {
        Reader reader(meta);
        const auto header=reader.u32();
        reader.expect_end();
        const size_t n=header&0x7fffffffu;
        if(n>limit) fail("cjk output too large");
        if (header>>31) {
            if (n!=in.size()) fail("cjk literal size");
            prior.assign(in.begin(),in.end());
            return {std::move(prior)};
        }
        if (in.size()>=n || n>in.size()*3) fail("cjk packed size");
        prior.resize(n);
        size_t j=0;
        for (size_t i=0;i<in.size();) {
            if(j==n) fail("cjk overflow");
            const uint8_t a=in[i++];
            if (a<128) { prior[j++]=a; continue; }
            if(a==253 || a==254) {
                if(n-j<3) fail("cjk punctuation overflow");
                if(a==253) expand(128,2,prior.data()+j);
                else {prior[j]=0xef; prior[j+1]=0xbc; prior[j+2]=0x8c;}
                j+=3;
                continue;
            }
            if(i==in.size()) fail("cjk truncated pair");
            const uint8_t b=in[i++];
            if(a==255) {
                if (b<128) fail("cjk escape");
                prior[j++]=b;
                continue;
            }
            if (n-j<3) fail("cjk truncated output");
            if(a==252) {
                prior[j]=0xef;
                prior[j+1]=uint8_t(0xbc|(b>>6));
                prior[j+2]=uint8_t(0x80|(b&63));
            } else expand(a,b,prior.data()+j);
            j+=3;
        }
        if (j!=n) fail("cjk length mismatch");
        return {std::move(prior)};
    }
};
}
