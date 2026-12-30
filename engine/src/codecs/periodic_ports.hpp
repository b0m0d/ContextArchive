#pragma once
#include "ac/common.hpp"
#include <algorithm>
#include <array>
#include <cmath>

// Interleaved small fields in otherwise dense byte streams, including
// block-quantized weights. No tensor deserialization or float conversion.
namespace ac::periodic {
constexpr size_t tile=1u<<20,cap=32u<<20,max_period=320;
struct Model {
    unsigned period=0;
    std::array<uint8_t,max_period> lane{};
    double gain=0;
};
// Learn a set of atypical phases on one window and measure the same set
// on a second. Work in upper nybbles so even long periods get enough counts.
inline Model measure(ByteView x,unsigned p) {
    if (p<3 || p>max_period || x.size()<131072) return {};
    const unsigned rows=32768/p;
    using Hist=std::array<unsigned,16>;
    std::array<Hist,max_period> counts{};
    Hist base{};
    auto start=(x.size()/8/p)*p;
    for (size_t j=0;j<rows;++j) {
        auto ptr=x.data()+start+j*p;
        for (unsigned k=0;k<p;++k) {
            auto c=ptr[k]>>4;
            ++counts[k][c];++base[c];
        }
    }
    Model m;
    unsigned selected=0;
    for (unsigned k=0;k<p;++k) {
        double divergence=0;
        for (unsigned c=0;c<16;++c) if (auto n=counts[k][c])
            divergence+=n*std::log2(double(n)*p/base[c]);
        if (divergence>rows*.35+16) {m.lane[k]=1;++selected;}
    }
    if (!selected || selected*2>p) return {};
    // Predict the held-out bytes with smoothed probabilities. Random
    // high-entropy data cannot win just by increasing the period.
    Hist group[2]{};
    for (unsigned k=0;k<p;++k)
        for (unsigned c=0;c<16;++c) group[m.lane[k]][c]+=counts[k][c];
    const size_t second=(x.size()*7/8/p)*p-rows*p;
    Hist validation[2]{};
    for (size_t j=0;j<rows;++j) {
        auto ptr=x.data()+second+j*p;
        for (unsigned k=0;k<p;++k) ++validation[m.lane[k]][ptr[k]>>4];
    }
    double gain=0;
    for (unsigned i=0;i<2;++i) {
        const auto n=rows*(i?selected:p-selected);
        for (unsigned c=0;c<16;++c)
            gain+=validation[i][c]*std::log2((group[i][c]+1.)*(rows*p+16)/((base[c]+1.)*(n+16)));
    }
    m.gain=gain/(rows*p)-.000025*p;
    if (m.gain>.019) m.period=p;
    return m;
}
inline Model discover(ByteView x) {
    if (x.size()<(256u<<10) || x.size()>cap) return {};
    Model best;
    // Includes non-power-of-two strides and fractional-byte quantizers.
    // This shortlist ranks field spacings, not complete codec pipelines.
    for (unsigned p:{3,4,5,6,7,8,9,10,12,14,16,18,20,22,24,28,32,34,36,40,
                     48,52,56,60,64,66,68,72,80,84,96,100,110,128,132,136,
                     144,160,176,192,210,224,256,292}) {
        auto m=measure(x,p);
        if (m.period && m.gain>best.gain+.002) best=m;
    }
    return best;
}
inline std::vector<Bytes> split(ByteView x,Model first) {
    if (!first.period || x.size()>cap) fail("periodic1: no stable field layout");
    std::vector<Bytes> v(3);
    put_varint(v[0],x.size());put_varint(v[0],first.period);
    v[2].reserve(x.size());
    for (size_t start=0;start<x.size();start+=tile) {
        auto slice=x.subspan(start,std::min(tile,x.size()-start));
        auto model=start?measure(slice,first.period):first;
        if (!model.period) {
            v[0].push_back(0);v[2].insert(v[2].end(),slice.begin(),slice.end());
            continue;
        }
        v[0].push_back(1);
        for (unsigned k=0;k<model.period;k+=8) {
            unsigned bits=0;
            for (unsigned j=0;j<8 && k+j<model.period;++j) bits|=model.lane[k+j]<<j;
            v[0].push_back(uint8_t(bits));
        }
        unsigned k=0;
        for (auto c:slice) {
            v[model.lane[k]?1:2].push_back(c);
            if (++k==model.period) k=0;
        }
    }
    return v;
}
inline Bytes restore(const std::vector<Bytes>& v) {
    if (v.size()!=3) fail("periodic1: width");
    Reader map(v[0]);
    const auto n=map.varint(),p=map.varint();
    if (!n || n>cap || p<3 || p>max_period || v[1].size()>n || v[2].size()!=n-v[1].size())
        fail("periodic1: invalid extent");
    Bytes out(n);
    size_t cursor[3]{};
    for (size_t start=0;start<n;start+=tile) {
        const auto count=std::min<size_t>(tile,n-start);
        auto enabled=map.u8();
        if (enabled>1) fail("periodic1: tile flag");
        auto mask=map.bytes(enabled?(p+7)/8:0);
        size_t k=0;
        for (size_t j=0;j<count;++j) {
            const auto lane=enabled && ((mask[k/8]>>(k&7))&1)?1:2;
            if (cursor[lane]>=v[lane].size()) fail("periodic1: short lane");
            out[start+j]=v[lane][cursor[lane]++];
            if (++k==p) k=0;
        }
    }
    map.expect_end();
    return out;
}
} // namespace ac::periodic
