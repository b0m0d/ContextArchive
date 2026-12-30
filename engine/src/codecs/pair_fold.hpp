#pragma once
#include "ac/codec.hpp"
#include <algorithm>
#include <array>
#include <vector>

namespace ac {
// A small reversible byte-pair transform, not a tokenizer or entropy coder.
// Tokens are absent from the entire input. Selection uses no source grammar.
// A short dictionary preserves local byte/word contexts for the next codec.
class PairFold final : public ICodec {
    static constexpr size_t limit=32u<<20;
    static constexpr unsigned rounds=4;
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="pairfold.v1"; d.name="Frequent byte pairs";
        d.kind=CodecKind::Transform; d.version=1; d.invertible=true;
        d.description="Reversible replacement of repeated adjacent bytes by unused symbols";
        return d;
    }
    EncodeResult encode(ByteView input,const CodecParams&) override {
        if(input.size()>limit) fail("pairfold: input limit");
        EncodeResult result;
        auto& data=result.data;
        data.assign(input.begin(),input.end());
        put_u32(result.metadata,uint32_t(data.size()));
        std::array<bool,256> present{};
        for(auto c:data)present[c]=true;
        std::vector<uint32_t> freq(65536);
        unsigned token=128;
        for(unsigned round=0;round<rounds && data.size()>=64;++round) {
            while(token<288 && present[token&255])++token;
            if(token==288) break;
            const auto code=uint8_t(token++);
            std::fill(freq.begin(),freq.end(),0);
            for(size_t i=1;i<data.size();++i) ++freq[(unsigned(data[i-1])<<8)|data[i]];
            auto top=std::max_element(freq.begin(),freq.end());
            if(*top<8 || *top*128ull<data.size())break;
            auto id=unsigned(top-freq.begin());
            auto a=uint8_t(id>>8),b=uint8_t(id&255);
            result.metadata.insert(result.metadata.end(),{code,a,b});
            size_t dst=0;
            for(size_t i=0;i<data.size();) {
                const auto c=data[i++];
                if(c==a && i<data.size() && data[i]==b){++i;data[dst++]=code;}
                else data[dst++]=c;
            }
            data.resize(dst);
        }
        return result;
    }
    DecodeResult decode(ByteView input,ByteView metadata,const CodecParams&) override {
        Reader r(metadata);
        const auto n=r.u32();
        if(n>limit || input.size()>n || r.remaining()>rounds*3 || r.remaining()%3)
            fail("pairfold: bad sizes");
        struct Rule {uint8_t key,a,b;};
        std::array<Rule,rounds> rules{};
        std::array<int,256> index{};
        unsigned count=0;
        while(r.remaining()) {
            const Rule rule{r.u8(),r.u8(),r.u8()};
            if(index[rule.key])fail("pairfold: duplicate token");
            rules[count]=rule;index[rule.key]=int(++count);
        }
        // Topological order bounds a fully expanded token to 2^rounds
        // bytes. The original dictionary-free alphabet is implicit.
        std::array<Bytes,rounds+1> expansions;
        for(unsigned i=1;i<=count;++i) {
            for(auto c:{rules[i-1].a,rules[i-1].b}) {
                auto id=unsigned(index[c]);
                if(id>=i)fail("pairfold: forward substitution");
                if(!id)expansions[i].push_back(c);
                else expansions[i].insert(expansions[i].end(),expansions[id].begin(),expansions[id].end());
            }
        }
        Bytes out;out.reserve(n);
        for(auto c:input) {
            const auto id=index[c];
            if(!id) {
                if(out.size()>=n)fail("pairfold: extra literal");
                out.push_back(c);
            } else {
                auto& bytes=expansions[id];
                if(bytes.size()>n-out.size())fail("pairfold: output limit");
                out.insert(out.end(),bytes.begin(),bytes.end());
            }
        }
        if(out.size()!=n)fail("pairfold: truncated output");
        return {std::move(out)};
    }
};
} // namespace ac
