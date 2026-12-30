// Binary stdin: little-endian uint32 length followed by raw bytes per example.
#include "ac/block_model.hpp"
#include "ac/registry.hpp"
#include <chrono>
#include <iostream>
#include <iomanip>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
#include <cstdlib>
#include <new>
// Single-threaded measurement worker only. Count simultaneously live ordinary
// C++ allocations, excluding the input and allocations live at trial start.
namespace {
struct alignas(std::max_align_t) Header { std::size_t bytes; };
std::size_t live = 0, high = 0;
}
void* operator new(std::size_t n) {
    if (n > SIZE_MAX - sizeof(Header)) throw std::bad_alloc();
    auto p = static_cast<Header*>(std::malloc(n + sizeof(Header)));
    if (!p) throw std::bad_alloc();
    p->bytes = n;
    live += n;
    if (live > high) high = live;
    return p+1;
}
void operator delete(void* p) noexcept {
    if (!p) return;
    auto h = static_cast<Header*>(p)-1;
    live -= h->bytes;
    std::free(h);
}
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }

using namespace ac;
using Clock = std::chrono::steady_clock;

int main(int argc, char** argv) try {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
#endif
    register_builtin_codecs();
    const auto& chains = model_chains();
    std::cout << std::setprecision(17);
    if (argc == 2) {
        BlockModel model(argv[1]);
        Signals x{};
        while (std::cin >> x[0]) {
            for (unsigned i = 1; i < x.size(); ++i)
                if (!(std::cin >> x[i])) fail("short feature vector");
            for (unsigned k = 0; k < 10; ++k)
                for (auto y : model.predict(k, x)) std::cout << y << ' ';
            std::cout << '\n';
        }
        return 0;
    }
    for (unsigned row = 0;; ++row) {
        unsigned char header[4];
        if (!std::cin.read(reinterpret_cast<char*>(header), 4)) {
            if (std::cin.eof() && !std::cin.gcount()) break;
            fail("truncated frame");
        }
        unsigned size = header[0] | header[1]<<8 | header[2]<<16 | unsigned(header[3])<<24;
        if (!size || size > (4u<<20)) fail("invalid size");
        Bytes raw(size);
        if (!std::cin.read(reinterpret_cast<char*>(raw.data()), size)) fail("short input");
        for (auto x : block_signals(raw, analyze(raw))) std::cout << x << ',';
        std::vector<std::array<long long,4>> results(chains.size());
        for (unsigned i = 0; i < chains.size(); ++i) {
            auto k = (row+i) % chains.size();
            const auto& chain = chains[k];
            const auto baseline = high = live;
            auto start = Clock::now();
            auto out = encode_chain(chain, raw);
            auto mid = Clock::now();
            const auto peak = high - baseline;
            auto restored = decode_chain(chain, out.data, out.node_metadata);
            auto end = Clock::now();
            if (restored != raw) fail("roundtrip mismatch");
            using Ns = std::chrono::nanoseconds;
            results[k] = {static_cast<long long>(out.data.size()+serialize_metadata(out.node_metadata).size()),
                std::chrono::duration_cast<Ns>(mid-start).count(),
                std::chrono::duration_cast<Ns>(end-mid).count(), static_cast<long long>(peak)};
        }
        for (unsigned i = 0; i < results.size(); ++i) {
            auto [bytes, enc, dec, peak] = results[i];
            if (i) std::cout << ',';
            std::cout << bytes << ',' << enc << ',' << dec << ',' << peak;
        }
        std::cout << '\n';
    }
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
