// Build as a standalone unit against ac_core. "write DIR" emits frozen
// payload fixtures and "verify DIR" checks their exact bytes and decoding.
#include "ac/registry.hpp"
#include "ac/hash.hpp"
#include "../src/codecs/entropy_budget.hpp"
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
namespace ac { void register_cm_codec(); }
namespace fs = std::filesystem;
using namespace ac;
// Frozen legacy encoder (6b55642d CLI build) payload SHA-256s in case order.
static constexpr const char* legacy_sha[] = {
    "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc", // cm.v1-0.bin
    "a4c6736a32abfc3d30213d6444992aa922907de70d5f267a4d60da51c944ee92", // cm.v1-1.bin
    "ab7ae8a4677d6872ead41ef3b4ea7199779e3ba0fdb2681440fa0622036b9c2d", // cm.v1-735.bin
    "e2af8cd5faecc61f309c8c452112459e8d9b7e966c13c00c794204f1c9544c74", // cm.v1-65536.bin
    "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc", // cm.v2-0.bin
    "a4c6736a32abfc3d30213d6444992aa922907de70d5f267a4d60da51c944ee92", // cm.v2-1.bin
    "77438a2af1805dc1fbe80e6cebc271eb9622bb4ef430e59c74a4de61e6a4350f", // cm.v2-735.bin
    "50dccd3465847f6125612b50c18f93afe7c34e2b80d9e2b05eb09490057dd649", // cm.v2-65536.bin
    "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc", // cmchunk.v1-0.bin
    "fb0e32a78f18e7f437b74fe558467aafc55dfea9d9b6357173d602a0a9fa2fa1", // cmchunk.v1-1.bin
    "85d08836f1a479f4897f4e756ac64e96773010bd7f6ec2fc4c300807e584e879", // cmchunk.v1-735.bin
    "06066064ba1cc9fd473a146752a26823e4d18dffc5fa835a2bec11dfa6457ee5", // cmchunk.v1-65536.bin
    "85b89981b58e1d4af3f8140f7ff217720a75346a025b33aa5a44e5b46561f947", // cmchunk.v1-33554561.bin
};
static Bytes make_data(size_t n) {
    Bytes b(n);
    uint32_t seed=0xc7a1;
    for(size_t i=0;i<n;++i) {
        seed=1664525u*seed+1013904223u;
        b[i]= n>(1u<<20) ? uint8_t(i%73) : (i%3==0 ? uint8_t(seed>>24) : uint8_t(i%127));
    }
    return b;
}
static void must_reject(ICodec& codec, const Bytes& payload) {
    try { (void)codec.decode(payload,{},{}); }
    catch(const ac::Error&) { return; }
    throw std::runtime_error("malformed CM chunk unexpectedly decoded");
}
int main(int argc,char**argv) {
    try {
        register_cm_codec();
        const bool writing=argc==3 && std::string_view(argv[1])=="write";
        if(argc>1 && !writing && !(argc==3 && std::string_view(argv[1])=="verify")) return 2;
        auto& reg=CodecRegistry::instance();
        size_t checks=0,rejections=0;
        for(const char* id:{"cm.v1","cm.v2","cmchunk.v1"}) {
            auto& c=reg.require(id);
            for(size_t n:std::array<size_t,5>{0,1,735,65536,(32u<<20)+129}) {
                if(n> (1u<<20) && std::string_view(id)!="cmchunk.v1") continue;
                const auto raw=make_data(n); const auto r=c.encode(raw,{});
                if (sha256_hex(sha256(r.data)) != legacy_sha[checks]) { std::cerr << "payload drift: " << id << " " << n << "\n"; return 7; }
                if(!r.metadata.empty() || c.decode(r.data,r.metadata,{}).data!=raw) return 3;
                if(argc==3) {
                    auto path=fs::path(argv[2])/(std::string(id)+"-"+std::to_string(n)+".bin");
                    if(writing) {
                        std::ofstream f(path,std::ios::binary);
                        f.write(reinterpret_cast<const char*>(r.data.data()),std::streamsize(r.data.size()));if(!f)return 4;
                    } else {
                        std::ifstream f(path,std::ios::binary); if(!f)return 5;
                        Bytes old{std::istreambuf_iterator<char>(f),std::istreambuf_iterator<char>()};
                        if(r.data!=old || c.decode(old,{},{}).data!=raw) return 6;
                    }
                }
                if(n>(1u<<20)) {
                    EntropyBudget parallel(4);
                    const auto concurrent=c.encode(raw,{});
                    if(concurrent.data!=r.data || c.decode(r.data,{},{}).data!=raw) return 8;
                    // Last segment fails inside a worker, after the verified length table.
                    auto corrupt=r.data;corrupt.back()^=1;must_reject(c,corrupt);++rejections;
                }
                ++checks;
                if(std::string_view(id)=="cmchunk.v1" && n==735) {
                    Bytes b=r.data;
                    for(size_t p:{size_t(0),size_t(3),size_t(8),size_t(13),r.data.size()-1}) {
                        b.assign(r.data.begin(),r.data.begin()+p);must_reject(c,b);++rejections;
                    }
                    for(auto i:{0,4,8,12}) {
                        b=r.data;b[i]^=1;must_reject(c,b);++rejections;
                    }
                    b=r.data;b.push_back(123);must_reject(c,b);++rejections;
                    b=r.data;b[15]=0x70;must_reject(c,b);++rejections;
                }
            }
        }
        std::cout<<"exact_cases="<<checks<<" malformed_refused="<<rejections<<"\n";
        return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<"\n"; return 1;}
}
