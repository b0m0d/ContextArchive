#pragma once
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ac::profile {
// One CLI invocation per process. Worker durations can overlap.
inline const bool enabled=[] {
    auto p=std::getenv("AC_PROFILE");
    return p && std::strcmp(p,"1")==0;
}();
using Clock=std::chrono::steady_clock;
enum Stage { scan, analyze, encode, pack, checksum, load, read, decode, crc,
             create, write, close, publish, hash, plan, probe, full,
             startup, input, feature, restore, command, count };
inline std::atomic<long long> ns[count]{}, calls[count]{};
struct Timer {
    Stage stage;
    Clock::time_point start{};
    explicit Timer(Stage s):stage(s) { if(enabled) start=Clock::now(); }
    ~Timer() {
        if(!enabled) return;
        ns[stage].fetch_add(std::chrono::duration_cast<std::chrono::nanoseconds>(
            Clock::now()-start).count(),std::memory_order_relaxed);
        calls[stage].fetch_add(1,std::memory_order_relaxed);
    }
};
inline std::atomic<long long> probe_bytes{},full_bytes{},discarded_bytes{},stores{};
inline std::atomic<long long> frame_swaps{},store_moves{},input_moves{};
struct Report {
    ~Report() {
        if(!enabled) return;
        constexpr const char* names[]={"scan","analyze","encode","pack","checksum","load",
            "read","decode","crc","create","write","close","publish","hash","plan","probe","full",
            "startup","input","feature","restore","command"};
        static_assert(sizeof(names)/sizeof(*names)==count);
        std::fprintf(stderr,"PROFILE {");
        for(int i=0;i<count;++i)
            std::fprintf(stderr,"%s\"%s_ms\":%.4f,\"%s_calls\":%lld",i?",":"",
                names[i],ns[i].load()/1e6,names[i],calls[i].load());
        std::fprintf(stderr,",\"input_moves\":%lld,\"frame_swaps\":%lld,\"store_moves\":%lld",
            input_moves.load(),frame_swaps.load(),store_moves.load());
        std::fprintf(stderr,",\"probe_bytes\":%lld,\"full_bytes\":%lld,\"discarded_bytes\":%lld,\"stores\":%lld}\n",
            probe_bytes.load(),full_bytes.load(),discarded_bytes.load(),stores.load());
    }
};
}
