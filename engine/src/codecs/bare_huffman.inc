// Included inside lz77h.cpp: share its canonical tables, length limiter and bit IO.
// Wire v1: u32 raw length, u32 exact bit count, u8 book kind.
// 0 empty, 1 constant + symbol, 2 sparse (+count, ascending symbol/length
// pairs), 3 dense (+128 bytes of nibble lengths). Remaining data is LSB-first.
class BareHuffman final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d; d.id="huffman.byte.v1"; d.name="Canonical byte Huffman";
        d.kind=CodecKind::Entropy; return d;
    }
    EncodeResult encode(ByteView raw,const CodecParams&) override {
        if(raw.size()>(64u<<20)) fail("byte Huffman input too large");
        std::vector<uint64_t> counts(256);
        for(auto s:raw) ++counts[s];
        auto lengths=build_code_lengths(counts,kMaxCodeLen);
        std::vector<unsigned> used;
        for(unsigned s=0;s<256;++s) if(counts[s]) used.push_back(s);
        Bytes out; put_u32(out,uint32_t(raw.size()));
        uint64_t nbits=0;
        if(used.size()>1) for(auto s:used) nbits+=counts[s]*lengths[s];
        put_u32(out,uint32_t(nbits));
        if(used.empty()) out.push_back(0);
        else if(used.size()==1) { out.push_back(1); out.push_back(uint8_t(used[0])); }
        else {
            static_assert(kMaxCodeLen<=15);
            if(used.size()<=63) {
                out.push_back(2); out.push_back(uint8_t(used.size()));
                for(auto s:used) {out.push_back(uint8_t(s)); out.push_back(lengths[s]);}
            } else {
                out.push_back(3);
                for(unsigned s=0;s<256;s+=2) out.push_back(uint8_t(lengths[s]|(lengths[s+1]<<4)));
            }
            auto enc=build_encoder(lengths);
            BitWriter bits(out);
            for(auto s:raw) bits.write(enc.codes[s],enc.lengths[s]);
            bits.flush();
        }
        return {std::move(out),{}};
    }
    DecodeResult decode(ByteView data,ByteView meta,const CodecParams&) override {
        Reader r(data); auto n=r.u32(); auto bits=r.u32(); auto mode=r.u8();
        if(!meta.empty() || n>(64u<<20)) fail("invalid byte Huffman header");
        if(mode==0) { if(n||bits) fail("invalid empty Huffman frame"); r.expect_end(); return {{}}; }
        if(mode==1) { auto s=r.u8(); if(!n||bits) fail("invalid constant Huffman frame"); r.expect_end(); return {Bytes(n,s)}; }
        if(!n || bits<n || uint64_t(bits)>uint64_t(n)*kMaxCodeLen) fail("invalid Huffman bit count");
        std::vector<uint8_t> lengths(256,0);
        if(mode==2) {
            auto used=r.u8(); int prev=-1;
            if(used<2 || used>63) fail("invalid sparse Huffman count");
            for(unsigned i=0;i<used;++i){auto s=r.u8(), l=r.u8(); if(s<=prev||l==0||l>kMaxCodeLen) fail("invalid sparse Huffman book"); lengths[s]=l; prev=s;}
        } else if(mode==3) {
            unsigned used=0;
            for(unsigned s=0;s<256;s+=2){auto v=r.u8(); lengths[s]=v&15; lengths[s+1]=v>>4; used+=(lengths[s]!=0)+(lengths[s+1]!=0);}
            if(used<64) fail("invalid dense Huffman book");
        } else fail("unknown Huffman book");
        if(!kraft_valid(lengths,kMaxCodeLen)) fail("incomplete Huffman book");
        auto payload=r.bytes((uint64_t(bits)+7)/8); r.expect_end();
        if((bits&7) && (payload.back()>>(bits&7))) fail("invalid Huffman padding");
        auto dec=build_decoder(lengths); BitReader br(payload);
        Bytes out; out.reserve(n);
        for(unsigned i=0;i<n;++i){int s=decode_symbol(br,dec); if(s<0) fail("invalid Huffman code"); out.push_back(uint8_t(s));}
        if(br.bit_position()!=bits) fail("invalid Huffman frame length");
        return {std::move(out)};
    }
};
