#pragma once
#include "ac/hash.hpp"
#include "verified_history.hpp"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <map>
#include <vector>

namespace ac::autolayout {
// Group by content, never by a checkpoint name. A proposal must share two
// distinct, non-padding 32-byte runs in disjoint windows. This only selects
// an order and chunk size. No reference is ever accepted on this evidence.
inline uint64_t marker(ByteView x) {
    uint64_t best=UINT64_MAX;
    for (size_t j=0;j+32<=x.size();++j) {
        uint64_t a,b;
        std::memcpy(&a,x.data()+j,8);
        std::memcpy(&b,x.data()+j+24,8);
        if (a==b || ((a^(a>>8))<<8)==0) continue;
        best=std::min(best,verified_history::mix(a)^verified_history::mix(b));
    }
    return best;
}
struct Family {
    size_t root=SIZE_MAX;
    bool matched=false;
};
template<class Files,class Entries,class Check>
std::vector<Family> cluster(Files& files,const Entries& entries,uint64_t& bytes,Check check) {
    std::vector<Family> plan(entries.size());
    if (files.size()<2) return plan;
    // Cap scouting I/O regardless of the directory count.
    std::map<std::pair<unsigned,uint64_t>,size_t> owners;
    size_t sampled=0,rank=0;
    for (auto& f:files) {
        const auto id=f.entry_index,n=entries[id].size;
        auto& item=plan[id];item.root=rank++;
        if (n<(1u<<20) || sampled>=4096) continue;
        ++sampled;check();
        std::ifstream in(f.source,std::ios::binary);
        if (!in) continue;
        std::array<uint8_t,4096> buf;
        const uint64_t limit=n-buf.size();
        std::array<uint64_t,4> offsets{65536, 393216, std::min<uint64_t>(limit,3u<<20),limit/2};
        std::map<size_t,std::array<uint64_t,4>> votes;
        std::map<size_t,size_t> counts;
        for (unsigned i=0;i<offsets.size();++i) {
            bool distinct=true;
            for (unsigned k=0;k<i;++k)
                if (std::max(offsets[k],offsets[i])-std::min(offsets[k],offsets[i])<buf.size()) distinct=false;
            if (!distinct) continue;
            in.seekg(std::streamoff(offsets[i]));
            if (!in.read(reinterpret_cast<char*>(buf.data()),buf.size())) break;
            bytes+=buf.size();
            auto h=marker(buf);
            if (h==UINT64_MAX) continue;
            auto [it,added]=owners.emplace(std::make_pair(i,h),id);
            if (added) continue;
            auto old=it->second;
            auto& seen=votes[old];auto& count=counts[old];
            if (std::find(seen.begin(),seen.begin()+count,h)==seen.begin()+count) seen[count++]=h;
            if (count>=2) {
                plan[old].matched=item.matched=true;
                item.root=plan[old].root;
                break;
            }
        }
    }
    // Sort compact keys only. The original ordinal gives stable order
    // within a family, and each filesystem path moves at most once.
    std::vector<std::pair<size_t,size_t>> order;
    order.reserve(files.size());
    for (size_t i=0;i<files.size();++i) order.emplace_back(plan[files[i].entry_index].root,i);
    if (!std::is_sorted(order.begin(),order.end())) {
        std::sort(order.begin(),order.end());
        Files grouped;grouped.reserve(files.size());
        for (auto [root,i]:order) grouped.push_back(std::move(files[i]));
        files.swap(grouped);
    }
    return plan;
}

// Source locations live only during this compression. A cold read has to
// reproduce the original digest; a changed source can never become a base.
struct ColdFrame {
    const std::filesystem::path* source;
    uint32_t chunk;
    uint32_t length;
    Sha256Digest digest;
    Bytes fetch(uint64_t offset) const {
        std::ifstream input(*source,std::ios::binary);
        input.seekg(std::streamoff(offset));
        Bytes data(length);
        if (!input.read(reinterpret_cast<char*>(data.data()),length) || sha256(data)!=digest) return {};
        return data;
    }
};
inline unsigned aligned(ByteView x,ByteView y) {
    if (x.size()<4096 || y.size()<4096) return 0;
    unsigned same=0;
    const size_t span=std::min(x.size(),y.size())-32;
    for (size_t i=0;i<24;++i) {
        auto off=span*i/23;
        same+=!std::memcmp(x.data()+off,y.data()+off,32);
    }
    return same;
}
} // namespace ac::autolayout
