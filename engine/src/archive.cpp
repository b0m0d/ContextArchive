#include "ac/profile.hpp"
#include "ac/archive.hpp"
#include "ac/dynamic_rank_model.hpp"
#include "ac/routes.hpp"
#include "ac/unified.hpp"
#include "ac/frozen_graph_language.hpp"
#include "ac/course_layout_v2.hpp"
#include "ac/archive_cost.hpp"
#include "codecs/entropy_budget.hpp"

#include "ac/hash.hpp"
#include "ac/registry.hpp"
#ifdef AC_WITH_ZSTD
#include <zdict.h>
#include <zstd.h>
#endif
#include "ac/patch.hpp"
#include "verified_history.hpp"
#include "auto_family_layout.hpp"
#include "ac/cluster.hpp"
#include "archive_budget_stage9.hpp"
#include "joint_directory_stage10.hpp"
#include "container_object_pool.hpp"
#include "object_archive.hpp"

#include <algorithm>
#include <atomic>
#include <array>
#include <map>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <mutex>
#include <queue>
#include <random>
#include <cstdlib>
#include <system_error>
#include <thread>
#include <vector>
#include <unordered_map>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace ac {
namespace {

std::string route_json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size()+8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c<0x20) {
                    char escaped[8];
                    std::snprintf(escaped,sizeof(escaped),"\\u%04X",unsigned(c));
                    out += escaped;
                } else out += char(c);
        }
    }
    return out;
}

struct RouteTraceSink {
    std::mutex mutex;
    std::ofstream output;
    std::uint64_t sequence=0;
    std::uint64_t blocks=0, profile_bytes=0, probe_calls=0, probe_input_bytes=0;
    std::uint64_t baseline_sample_bytes=0, baseline_validation_bytes=0;
    std::uint64_t high_entropy_sparse=0, full_guard_blocks=0;
    std::uint64_t verified_blocks=0, baseline_blocks=0, no_budget_blocks=0;
};

bool looks_like_zip_source(const fs::path& source) {
    std::ifstream input(source,std::ios::binary);
    unsigned char sig[4]{};
    input.read(reinterpret_cast<char*>(sig),4);
    return input.gcount()==4 && sig[0]=='P' && sig[1]=='K' &&
           ((sig[2]==3 && sig[3]==4) || (sig[2]==5 && sig[3]==6) ||
            (sig[2]==7 && sig[3]==8));
}

// ── layout v2 (Part 2): graph-family byte-rate samples ──────────────────────
// K stands for the small candidate family used only for *pricing* layout edges;
// it is not the search domain (the chosen blocks are still searched by v2).
std::vector<GraphChain> course_layout_v2_graphs(const CourseSearchConfig& course) {
    // Price mature layouts with the same configured terminals, not legacy LZ77H.
    bool mature=false;
    for (const auto& t:course.terminals) if (t.rfind("zstd.v1",0)==0 || t.rfind("lzma2.xz.v1",0)==0) mature=true;
    if (mature) {
        std::vector<GraphChain> out;
        out.push_back(parse_chain("store.v1"));
        for(const auto& t:course.terminals) {
            if(t=="store.v1") continue;
            out.push_back(parse_chain(t));
            for(const auto& tr:course.transforms) {
                if(out.size()>=8) break;
                out.push_back(parse_chain(tr+"->"+t));
            }
        }
        return out;
    }
    static const std::vector<GraphChain> graphs = [] {
        std::vector<GraphChain> out;
        for (const char* text : {"lz77h.v1(level=6)", "rans.v2", "store.v1",
                                 "delta.v1(width=1)->lz77h.v1(level=6)",
                                 "delta.v1(width=4)->lz77h.v1(level=6)",
                                 "bitshuffle.v1->lz77h.v1(level=6)",
                                 "delta.v1(width=4)->rans.v2",
                                 "stride.v1->lz77h.v1(level=6)"}) {
            try { out.push_back(parse_chain(text)); } catch (...) {}
        }
        return out;
    }();
    return graphs;
}

Bytes course_layout_v2_sample(ByteView raw, std::size_t slice) {
    if (raw.size() <= slice * 3) return Bytes(raw.begin(), raw.end());
    Bytes out;
    out.reserve(slice * 3);
    out.insert(out.end(), raw.begin(), raw.begin() + slice);
    const std::size_t mid = (raw.size() - slice) / 2;
    out.insert(out.end(), raw.begin() + mid, raw.begin() + mid + slice);
    out.insert(out.end(), raw.begin() + raw.size() - slice, raw.end());
    return out;
}

// One-scale graph-family byte-rate estimate per (unit, graph): encode the unit
// sample once and take (payload + node metadata) / sample bytes. A two-scale
// slope (short prefix vs full sample) was tried first and systematically
// under-estimated LZ cost on low-entropy units (it missed the zero-run cuts),
// so the cheaper one-scale rate is used; the fixed chunk-table + graph entry
// is charged per segment on top. The estimate stays a ranking signal: a DP
// plan is adopted only when its predicted saving clears the margin.
void course_layout_v2_measure(const std::vector<Bytes>& samples,
                              std::vector<std::vector<double>>& rate,
                              std::vector<double>& fixed, const CourseSearchConfig& course) {
    const auto graphs = course_layout_v2_graphs(course);
    const std::size_t K = graphs.size();
    const std::size_t n = samples.size();
    rate.assign(n, std::vector<double>(K, 2.0));
    for (std::size_t k = 0; k < n; ++k) {
        const Bytes& s = samples[k];
        if (s.size() < 64) continue;
        for (std::size_t g = 0; g < K; ++g) {
            try {
                const auto e = encode_chain(graphs[g], ByteView(s));
                const double v = double(e.data.size() + e.total_metadata_bytes);
                double r = v / double(s.size());
                if (!std::isfinite(r) || r < 0.0) r = 0.0;
                if (r > 2.0) r = 2.0;
                rate[k][g] = r;
            } catch (...) {
                rate[k][g] = 2.0;
            }
        }
    }
    fixed.assign(K, 0.0);
    for (std::size_t g = 0; g < K; ++g)
        fixed[g] = double(kChunkTableFixedBytes) + double(graph_entry_bytes(graphs[g]));
}

// Sample-level materialisation check for an adopted plan: concatenate the unit
// samples of each segment, encode with the K pricing graphs, keep the best.
// This is deliberately *not* a full-block materialisation; it is the same
// sample evidence the DP used, only now comparing the baseline partition and
// the candidate partition end to end. It exists because the independent
// per-unit rates cannot see cross-unit shared context (fixture C: 8 similar
// small files; the DP once split them into 8 groups and grew 1,424 -> 3,139 B).
std::uint64_t course_layout_v2_sample_cost(const std::vector<Bytes>& samples,
                                           const std::vector<std::size_t>& ends, const CourseSearchConfig& course) {
    const auto graphs = course_layout_v2_graphs(course);
    std::uint64_t total = 0;
    std::size_t prev = 0;
    for (std::size_t e : ends) {
        Bytes merged;
        for (std::size_t k = prev; k < e; ++k)
            merged.insert(merged.end(), samples[k].begin(), samples[k].end());
        std::uint64_t best = UINT64_MAX;
        for (const auto& g : graphs) {
            try {
                const auto enc = encode_chain(g, ByteView(merged));
                best = std::min(best, std::uint64_t(enc.data.size() + enc.total_metadata_bytes));
            } catch (...) {
            }
        }
        if (best == UINT64_MAX) best = merged.size();
        total += best;
        prev = e;
    }
    return total;
}

std::vector<std::size_t> course_layout_v2_region_lengths(ByteView raw, CompressReport& report, const CourseSearchConfig& course) {
    constexpr std::size_t unit = 64u << 10;
    const std::size_t n = (raw.size() + unit - 1) / unit;
    if (n < 2) return {std::size_t(raw.size())};
    CourseLayoutV2Config cfg;
    std::vector<CourseUnit> prof;
    std::vector<std::uint64_t> bytes;
    std::vector<Bytes> samples;
    prof.reserve(n); bytes.reserve(n); samples.reserve(n);
    for (std::size_t off = 0; off < raw.size(); off += unit) {
        const auto u = raw.subspan(off, std::min(unit, raw.size() - off));
        bytes.push_back(u.size());
        prof.push_back(course_profile(u));
        // 3 x 8 KiB samples: a 2 KiB sample over-estimates LZ rates by 1.5-2x
        // on 64 KiB units; 24 KiB tracks the real unit rate much closer while
        // still being far cheaper than encoding every candidate edge.
        samples.push_back(course_layout_v2_sample(u, 8192));
    }
    const auto change = course_layout_v2_change_points(prof, cfg.changeThreshold);
    const auto anchors = course_layout_v2_region_anchors(raw, unit, cfg.anchorRunBytes);
    std::vector<std::vector<double>> rate;
    std::vector<double> fixed;
    course_layout_v2_measure(samples, rate, fixed, course);
    auto res = course_layout_v2_solve(bytes, rate, fixed, change, anchors,
                                      {bytes.size()}, 1ull << 20, cfg);
    if (res.adopted) {
        const std::uint64_t measured_base = course_layout_v2_sample_cost(samples, {bytes.size()}, course);
        const std::uint64_t measured_cand = course_layout_v2_sample_cost(samples, res.ends, course);
        const std::uint64_t verify_margin = std::max<std::uint64_t>(32, measured_base / 500);
        if (!(measured_cand + verify_margin < measured_base)) {
            res.adopted = false;
            res.ends = {bytes.size()};
            ++report.layout_v2_verify_rejected;
        }
    }
    if (std::getenv("AC_LAYOUT_V2_DEBUG")) {
        std::fprintf(stderr, "[layout-v2 region] raw=%zu n=%zu change=%zu anchors=%zu base=%.0f best=%.0f adopted=%d ends=",
                     raw.size(), n, res.change_points, res.anchors, res.baseline_cost, res.best_cost,
                     int(res.adopted));
        for (std::size_t e : res.ends) std::fprintf(stderr, "%zu,", e);
        std::fprintf(stderr, " chg=");
        for (std::size_t k : change) std::fprintf(stderr, "%zu,", k);
        std::fprintf(stderr, " anc=");
        for (std::size_t k : anchors) std::fprintf(stderr, "%zu,", k);
        std::fprintf(stderr, " fixed lz=%.0f rans=%.0f store=%.0f | rate lz/rans per unit: ",
                     fixed.empty()?0:fixed[0], fixed.size()>1?fixed[1]:0, fixed.size()>2?fixed[2]:0);
        for (std::size_t k = 0; k < n; ++k)
            std::fprintf(stderr, "%.3f/%.3f ", rate[k][0], rate.size()>1?rate[k][1]:0.0);
        std::fprintf(stderr, "\n");
    }
    ++report.layout_v2_region_runs;
    report.layout_v2_change_points += res.change_points;
    report.layout_v2_anchors += res.anchors;
    if (res.adopted) {
        ++report.layout_v2_region_adopted;
        report.layout_v2_predicted_saving +=
            static_cast<std::int64_t>(std::llround(res.baseline_cost - res.best_cost));
    }
    std::vector<std::size_t> lengths;
    std::size_t prev = 0;
    for (std::size_t e : res.ends) {
        std::uint64_t sum = 0;
        for (std::size_t k = prev; k < e; ++k) sum += bytes[k];
        lengths.push_back(static_cast<std::size_t>(sum));
        prev = e;
    }
    if (lengths.empty()) lengths.push_back(raw.size());
    return lengths;
}

// Each writer owns a directory reserved atomically on the destination volume.
bool studio_cancel_requested(bool enabled) {
#ifdef _WIN32
    if (enabled) {
        DWORD available = 0;
        return !PeekNamedPipe(GetStdHandle(STD_INPUT_HANDLE), nullptr, 0, nullptr,
                              &available, nullptr) || available != 0;
    }
#else
    (void)enabled;
#endif
    return false;
}

class StagedFile {
public:
    explicit StagedFile(const fs::path& target, bool archive = false) {
        const char* token = archive ? std::getenv("AC_STUDIO_TASK") : nullptr;
        std::string id = token ? token : "";
        if (id.size() != 16 || id.find_first_not_of("0123456789abcdef") != std::string::npos) {
            std::random_device random;
            id = std::to_string(random()) + "-" + std::to_string(random());
        }
        directory_ = target.parent_path() / (".ac-stage-" + id);
#ifdef _WIN32
        // The user's target can be valid (< MAX_PATH) while appending our own
        // staging suffix crosses the Win32 directory limit. Prefix only our
        // private staging path, never reinterpret the user-supplied output.
        // This does not change registry settings or the public path contract.
        auto full_stage=fs::absolute(directory_).lexically_normal().make_preferred();
        const auto& s=full_stage.native();
        if(s.size()+8>=248 && s.size()>=3 && s[1]==L':' && s[2]==L'\\' &&
           ((s[0]>=L'A' && s[0]<=L'Z') || (s[0]>=L'a' && s[0]<=L'z')))
            directory_=fs::path(std::wstring(L"\\\\?\\")+s);
#endif
        path = directory_ / "payload";
        std::error_code error;
        const bool created = fs::create_directory(directory_, error);
        if (error == std::errc::permission_denied)
            fail("无法在目标父目录创建临时数据：访问被拒绝。请选择可写目录。");
        if (error)
            fail("无法在目标父目录创建临时数据：" + error.message());
        if (!created) fail("输出临时目录冲突");
    }

    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;
    ~StagedFile() {
        std::error_code ignored;
        fs::remove(path, ignored);
        fs::remove(directory_, ignored);
    }

    fs::path path;
private:
    fs::path directory_;
};


// 有界任务线程池：只用于“压缩块”这一纯计算阶段，归档写入仍由主线程顺序完成，
// 因此 chunk 表、graph 表与输出偏移保持确定性。
// Admission snapshot, not an OS reservation. Protect 3 GiB plus writer scratch;
 // a mature encoder can briefly hold a high-level LZMA dictionary as well as
 // candidate graphs and the resident input. The byte queue is an additional,
 // independent limit. Under extreme memory pressure only serial work is allowed.
int admitted_workers(int wanted, uint64_t per_lane) {
    if(wanted<=1)return 1;
    uint64_t avail=0;
#ifdef _WIN32
    MEMORYSTATUSEX mem{};mem.dwLength=sizeof(mem);
    if(GlobalMemoryStatusEx(&mem))avail=mem.ullAvailPhys;
#elif defined(__linux__)
    std::ifstream mem("/proc/meminfo");
    std::string key,line;
    while(mem >> key) {
        if(key=="MemAvailable:"){ uint64_t kb=0;if(mem>>kb)avail=kb*1024;break; }
        std::getline(mem,line);
    }
#endif
    constexpr uint64_t reserve=(3ull<<30)+(256ull<<20);
    const int cap=avail ? static_cast<int>(std::min<uint64_t>(8,avail>reserve?(avail-reserve)/per_lane:0)) : 2;
    return std::clamp(wanted,1,std::max(1,cap));
}
class ThreadPool {
public:
    explicit ThreadPool(std::size_t workers) {
        if (workers == 0) workers = 1;
        try {
            for (std::size_t i = 0; i < workers; ++i)
                threads_.emplace_back([this] { worker(); });
        } catch (...) {
            stop();
            throw;
        }
    }

    ~ThreadPool() { stop(); }
    size_t peak() const { return peak_.load(std::memory_order_relaxed); }

    void stop() {
        {
            std::lock_guard<std::mutex> guard(mutex_);
            stopping_ = true;
        }
        wake_.notify_all();
        for (std::thread& thread : threads_) {
            if (thread.joinable()) thread.join();
        }
    }

    template <typename Function>
    auto submit(Function&& function) -> std::future<decltype(function())> {
        using Result = decltype(function());
        auto task = std::make_shared<std::packaged_task<Result()>>(
            std::forward<Function>(function));
        std::future<Result> future = task->get_future();
        {
            std::lock_guard<std::mutex> guard(mutex_);
            if (stopping_) fail("线程池已停止");
            tasks_.emplace([task] { (*task)(); });
        }
        wake_.notify_one();
        return future;
    }

private:
    void worker() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                wake_.wait(lock, [this] { return stopping_ || !tasks_.empty(); });
                if (stopping_ && tasks_.empty()) return;
                task = std::move(tasks_.front());
                tasks_.pop();
            }
            if (profile::enabled) {
                const auto n=active_.fetch_add(1,std::memory_order_relaxed)+1;
                auto p=peak_.load(std::memory_order_relaxed);
                while(p<n && !peak_.compare_exchange_weak(p,n,std::memory_order_relaxed)) {}
                task();
                active_.fetch_sub(1,std::memory_order_relaxed);
            } else task();
        }
    }

    std::atomic<size_t> active_{0},peak_{0};
    std::vector<std::thread> threads_;
    std::queue<std::function<void()>> tasks_;
    std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_ = false;
};

struct ParallelChunk {
    std::shared_ptr<BlockCompressResult> free_fast;
    Bytes history_input; // only for eligible blocks; consumed in archive order
    uint32_t patch_base=kNoChunk;
    uint32_t exact_base=kNoChunk;
    GraphChain chain;
    Bytes payload;
    std::vector<Bytes> metadata;
    std::uint32_t raw_size = 0;
    std::uint32_t crc32c = 0;
};

void store_u16(Bytes& buffer, std::size_t offset, std::uint16_t value) {
    buffer[offset] = static_cast<std::uint8_t>(value & 0xFFu);
    buffer[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
}

void store_u32(Bytes& buffer, std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        buffer[offset + static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFu);
    }
}

void store_u64(Bytes& buffer, std::size_t offset, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        buffer[offset + static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFu);
    }
}

std::uint16_t load_u16(ByteView buffer, std::size_t offset) {
    return static_cast<std::uint16_t>(buffer[offset] | (buffer[offset + 1] << 8));
}

std::uint32_t load_u32(ByteView buffer, std::size_t offset) {
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(buffer[offset + static_cast<std::size_t>(i)])
                 << (8 * i);
    }
    return value;
}

std::uint64_t load_u64(ByteView buffer, std::size_t offset) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(buffer[offset + static_cast<std::size_t>(i)])
                 << (8 * i);
    }
    return value;
}
// Experimental ACP v6 metadata wire envelope. Payload graphs, chunk table
// semantics, and backward references are unchanged. Version 6 is activated
// only by an explicit encoder option and strict complete-section net savings.
// The smaller cap applies to the entire v6 decoder before any semantic parse.
constexpr std::uint64_t kCompactSectionLimit=32u<<20;
constexpr std::uint64_t kCompactTotalLimit=64u<<20;
constexpr std::size_t kCompactEnvelopeBytes=16;
constexpr std::uint32_t kCompactEntryLimit=262144;
constexpr std::uint32_t kCompactChunkLimit=262144;
constexpr std::uint32_t kCompactGraphLimit=16384;
// Mature new writers never serialize shared dictionaries. Prohibiting
// them in v6 also prevents compressed metadata from magnifying a large
// dictionary through many @d substitutions during graph table parsing.
constexpr std::uint32_t kCompactDictionaryLimit=0;

Bytes compact_metadata_blob(ByteView raw) {
    if(raw.empty() || raw.size()>kCompactSectionLimit)fail("invalid compact metadata input");
    Bytes best;
    uint32_t codec=0;
#ifdef AC_WITH_ZSTD
    // Two real frame sizes, no guesses. Max-level pass is limited to 1 MiB
    // of metadata per section; v6 targets fragmented small-file archives.
    if(raw.size()>=64) {
        for(int level:{3,19}) {
            if(level==19 && raw.size()>(1u<<20))continue;
            Bytes trial(ZSTD_compressBound(raw.size()));
            const auto n=ZSTD_compress(trial.data(),trial.size(),raw.data(),raw.size(),level);
            if(ZSTD_isError(n))fail("compact metadata Zstd encode failed");
            if(n<raw.size() && (!codec || n<best.size())) {
                trial.resize(n);best=std::move(trial);codec=1;
            }
        }
    }
#endif
    const ByteView payload=codec==0 ? raw : ByteView(best);
    Bytes wire;
    wire.reserve(kCompactEnvelopeBytes+payload.size());
    put_u32(wire,codec); // 0 raw, 1 single Zstd frame, other values reserved
    put_u64(wire,raw.size());
    put_u32(wire,crc32c(raw));
    wire.insert(wire.end(),payload.begin(),payload.end());
    return wire;
}

Bytes expand_metadata_blob(ByteView wire,std::uint64_t& total) {
    if(wire.size()<kCompactEnvelopeBytes || wire.size()>kCompactSectionLimit+kCompactEnvelopeBytes)
        fail("invalid compact metadata physical length");
    const auto codec=load_u32(wire,0);
    const auto raw_size=load_u64(wire,4);
    const auto wanted_crc=load_u32(wire,12);
    const auto payload=wire.subspan(kCompactEnvelopeBytes);
    if(!raw_size || raw_size>kCompactSectionLimit || total>kCompactTotalLimit || raw_size>kCompactTotalLimit-total)
        fail("compact metadata decoded size exceeds bounded limit");
    Bytes raw;
    if(codec==0) {
        if(payload.size()!=raw_size)fail("compact raw metadata length mismatch");
        raw.assign(payload.begin(),payload.end());
    } else if(codec==1) {
#ifdef AC_WITH_ZSTD
        // Unknown/oversized content, concatenated frames and trailing data
        // are rejected before allocating the declared decoded buffer.
        if(payload.empty() || ZSTD_getFrameContentSize(payload.data(),payload.size())!=raw_size)
            fail("compact metadata Zstd declared frame size mismatch");
        const auto frame=ZSTD_findFrameCompressedSize(payload.data(),payload.size());
        if(ZSTD_isError(frame) || frame!=payload.size())
            fail("compact metadata invalid or trailing Zstd frame");
        std::unique_ptr<ZSTD_DCtx,decltype(&ZSTD_freeDCtx)> ctx(ZSTD_createDCtx(),ZSTD_freeDCtx);
        if(!ctx || ZSTD_isError(ZSTD_DCtx_setParameter(ctx.get(),ZSTD_d_windowLogMax,25)))
            fail("compact metadata decoder resource limit unavailable");
        raw.resize(static_cast<size_t>(raw_size));
        const auto n=ZSTD_decompressDCtx(ctx.get(),raw.data(),raw.size(),payload.data(),payload.size());
        if(ZSTD_isError(n) || n!=raw.size())fail("compact metadata decoded length mismatch");
#else
        fail("compact metadata requires Zstd support");
#endif
    } else fail("unknown compact metadata codec or reserved bits");
    if(crc32c(raw)!=wanted_crc)fail("compact metadata decoded CRC32C mismatch");
    total+=raw_size;
    return raw;
}


std::uint64_t file_mtime_ms(const fs::path& path) {
    std::error_code error;
    const fs::file_time_type time = fs::last_write_time(path, error);
    if (error) return 0;
#if defined(__cpp_lib_chrono) && __cpp_lib_chrono >= 201907L
    const auto system_time = std::chrono::clock_cast<std::chrono::system_clock>(time);
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(system_time.time_since_epoch())
            .count());
#else
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count());
#endif
}

#ifdef _WIN32
// Set the timestamp while the private staging handle is still open. Reopening
// each just-written file for attributes can serialize thousands of small I/Os.
class StagedOutput {
    HANDLE handle_;
    bool ok_;
public:
    explicit StagedOutput(const fs::path& path) {
        profile::Timer timer(profile::create);
        handle_=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL,nullptr);
        ok_=handle_!=INVALID_HANDLE_VALUE;
    }
    StagedOutput(const StagedOutput&)=delete;
    StagedOutput& operator=(const StagedOutput&)=delete;
    ~StagedOutput() { if (handle_!=INVALID_HANDLE_VALUE) CloseHandle(handle_); }
    explicit operator bool() const { return ok_; }
    void write(const char* data,std::streamsize n) {
        profile::Timer timer(profile::write);
        while (ok_ && n>0) {
            const auto want=static_cast<DWORD>(std::min<std::streamsize>(n,16u<<20));
            DWORD done=0;
            ok_=WriteFile(handle_,data,want,&done,nullptr) && done;
            if (!ok_) return;
            data+=done;
            n-=done;
        }
    }
    void close(uint64_t milliseconds) {
        profile::Timer timer(profile::close);
        // Same best-effort timestamp policy as the portable filesystem path.
        constexpr uint64_t epoch=11644473600000ull;
        if (milliseconds && milliseconds<=UINT64_MAX/10000-epoch) {
            const auto ticks=(milliseconds+epoch)*10000;
            const FILETIME stamp{DWORD(ticks),DWORD(ticks>>32)};
            SetFileTime(handle_,nullptr,nullptr,&stamp);
        }
        ok_=CloseHandle(handle_) && ok_;
        handle_=INVALID_HANDLE_VALUE;
    }
};
#else
void set_file_mtime(const fs::path& path, std::uint64_t milliseconds) {
    if (milliseconds == 0) return;
#if defined(__cpp_lib_chrono) && __cpp_lib_chrono >= 201907L
    const auto system_time = std::chrono::system_clock::time_point(
        std::chrono::milliseconds(static_cast<std::int64_t>(milliseconds)));
    const auto file_time = std::chrono::clock_cast<std::chrono::file_clock>(system_time);
    std::error_code error;
    fs::last_write_time(path, file_time, error);
#else
    (void)path;
    (void)milliseconds;
#endif
}

#endif

// G4.2 P2 experiment: TSV of <raw-block SHA-256>\t<serial chain>. The default
// archive path never calls this loader; --graph-plan is opt-in and checked
// against every raw block in BlockCompressor.
std::map<std::string, GraphChain> load_graph_plan_file(const std::string& path) {
    std::ifstream input(path_from_utf8(path), std::ios::binary);
    if (!input) fail("无法读取实验 graph-plan: " + path);
    std::map<std::string, GraphChain> plan;
    std::string line;
    std::size_t lineno = 0;
    while (std::getline(input, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const auto tab = line.find('\t');
        if (tab == std::string::npos) fail("graph-plan 第 " + std::to_string(lineno) + " 行缺少 TAB");
        const auto digest = line.substr(0, tab);
        if (digest.size() != 64 ||
            !std::all_of(digest.begin(), digest.end(), [](unsigned char c) { return std::isxdigit(c); }))
            fail("graph-plan 第 " + std::to_string(lineno) + " 行 SHA-256 非法");
        if (plan.count(digest)) fail("graph-plan 重复块: " + digest);
        plan.emplace(digest, graph_from_text(line.substr(tab + 1)));
    }
    if (plan.empty()) fail("实验 graph-plan 为空: " + path);
    return plan;
}

// G4.2 P2-A experiment: read verified winner payload + serialized node
// metadata pairs named <raw-block SHA-256>.payload / .meta. Only enabled by
// the opt-in --graph-payload-dir; the default writer path never calls this.
// Trusted local experiment only: size guards bound serialized input, not peak
// decode memory or arbitrary per-codec allocations. Never accept remote sidecars.
Bytes read_payload_file(const fs::path& path, std::size_t limit) {
    std::ifstream input(path, std::ios::binary);
    if (!input) fail("无法读取实验 payload 文件: " + path_to_utf8(path));
    input.seekg(0, std::ios::end);
    const auto end = input.tellg();
    if (end < 0) fail("无法获取实验 payload 长度: " + path_to_utf8(path));
    input.seekg(0, std::ios::beg);
    if (static_cast<std::uint64_t>(end) > limit) fail("graph-plan sidecar exceeds experiment limit");
    Bytes out(static_cast<std::size_t>(end));
    if (!out.empty()) input.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (!input && !out.empty()) fail("无法读取实验 payload 文件: " + path_to_utf8(path));
    return out;
}

std::map<std::string, PlannedPayload> load_graph_payloads(
        const std::string& directory, const std::map<std::string, GraphChain>& plan) {
    const fs::path root = path_from_utf8(directory);
    std::map<std::string, PlannedPayload> out;
    // The opt-in writer preloads all sidecars. Cap their serialized size, not process RSS.
    std::size_t remaining = 256u << 20;
    for (const auto& [digest, chain] : plan) {
        const auto payload_path = root / (digest + ".payload");
        const auto meta_path = root / (digest + ".meta");
        Bytes payload = read_payload_file(payload_path, std::min<std::size_t>(remaining, 128u << 20));
        remaining -= payload.size();
        Bytes meta = read_payload_file(meta_path, std::min<std::size_t>(remaining, 8u << 20));
        remaining -= meta.size();
        auto metadata = deserialize_metadata(ByteView(meta), chain.size());
        out.emplace(digest, PlannedPayload{chain, std::move(payload), std::move(metadata)});
    }
    if (out.empty()) fail("实验 graph-payload-dir 为空: " + directory);
    return out;
}

} // namespace

std::string normalize_archive_path(std::string path) {
    std::replace(path.begin(), path.end(), '\\', '/');
    while (path.size() >= 2 && path[0] == '.' && path[1] == '/') path.erase(0, 2);
    std::string result;
    result.reserve(path.size());
    bool previous_slash = false;
    for (const char character : path) {
        if (character == '/') {
            if (result.empty() || previous_slash) continue;
            previous_slash = true;
            result.push_back('/');
        } else {
            previous_slash = false;
            result.push_back(character);
        }
    }
    while (!result.empty() && result.back() == '/') result.pop_back();
    return result;
}

std::string join_archive_path(const std::string& parent, const std::string& child) {
    if (parent.empty()) return normalize_archive_path(child);
    return normalize_archive_path(parent + "/" + child);
}

fs::path safe_relative_path(const std::string& archive_path) {
    if (!archive_path.empty() && (archive_path.front()=='/' || archive_path.front()=='\\'))
        fail("归档内路径不允许绝对路径");
    const std::string text = normalize_archive_path(archive_path);
    if (text.empty()) fail("归档内路径为空");
    if (text.find('\0') != std::string::npos) fail("归档路径包含非法字符");
    if (text.front() == '/') fail("归档路径不允许绝对路径: " + text);
    if (text.size() >= 2 && text[1] == ':') fail("归档路径不允许包含盘符: " + text);

    fs::path result;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t end = text.find('/', start);
        const std::string segment =
            text.substr(start, end == std::string::npos ? std::string::npos : end - start);
#ifdef _WIN32
        if (segment.find(':')!=std::string::npos ||
            (!segment.empty() && segment!="." && (segment.back()==' ' || segment.back()=='.')))
            fail("Windows 归档路径含歧义字符: "+text);
#endif
        if (segment == "..") fail("归档路径不允许包含 ..: " + text);
        if (!segment.empty() && segment != ".") result /= path_from_utf8(segment);
        if (end == std::string::npos) break;
        start = end + 1;
    }
    if (result.empty()) fail("归档路径无效: " + text);
    return result;
}

// V8 has strict canonical paths and independent file reconstruction.
// Unlike legacy compatibility readers, reject Windows aliases/devices and
// file/parent conflicts up front, before any output path is created.
static bool valid_container_paths(const std::vector<ArchiveEntry>& entries) {
#ifdef _WIN32
    struct Ordinal {
        bool operator()(const std::wstring& a,const std::wstring& b)const{
            return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_LESS_THAN;
        }
    };
    std::map<std::wstring,EntryType,Ordinal> names;
    auto same=[](const std::wstring& a,const std::wstring& b){
        return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;
    };
#else
    std::map<std::string,EntryType> names;
#endif
    for(const auto& entry:entries){
        const auto relative=safe_relative_path(entry.path);
        const auto generic=relative.generic_u8string();
        if(std::string(generic.begin(),generic.end())!=entry.path)return false;
#ifdef _WIN32
        for(const auto& c:relative){
            const auto n=c.native();
            if(n.empty()||n.back()==L'.'||n.back()==L' '||
               n.find_first_of(L"<>:\"/\\|?*")!=std::wstring::npos||
               std::any_of(n.begin(),n.end(),[](wchar_t ch){return ch<32;}))return false;
            auto stem=n.substr(0,n.find(L'.'));
            while(!stem.empty()&&stem.back()==L' ')stem.pop_back();
            for(auto dev:{L"CON",L"PRN",L"AUX",L"NUL",L"CONIN$",L"CONOUT$"})if(same(stem,dev))return false;
            if(stem.size()==4&&(same(stem.substr(0,3),L"COM")||same(stem.substr(0,3),L"LPT"))&&
               ((stem.back()>=L'0'&&stem.back()<=L'9')||stem.back()==0xb9||stem.back()==0xb2||stem.back()==0xb3))
                return false;
        }
#endif
        if(!names.emplace(relative.native(),entry.type).second)return false;
    }
    for(const auto& entry:entries){
        auto parent=safe_relative_path(entry.path).parent_path();
        while(!parent.empty()){
            auto it=names.find(parent.native());
            if(it!=names.end()&&it->second!=EntryType::Directory)return false;
            parent=parent.parent_path();
        }
    }
    return true;
}
static void reject_v8_reparse(const fs::path& root,const fs::path& relative){
    auto current=root;
    for(const auto& component:relative){
        current/=component;
#ifdef _WIN32
        const auto attrs=GetFileAttributesW(current.c_str());
        if(attrs!=INVALID_FILE_ATTRIBUTES && (attrs&FILE_ATTRIBUTE_REPARSE_POINT))
            fail("V8 extraction refuses a reparse point below output directory");
#else
        std::error_code error;
        if(fs::is_symlink(fs::symlink_status(current,error)))fail("V8 extraction refuses a symlink below output directory");
#endif
    }
}

// ---------------------------------------------------------------- writer
ArchiveWriter::ArchiveWriter(std::string archive_path, CompressOptions options, bool overwrite)
    : archive_path_(std::move(archive_path)), options_(options), overwrite_(overwrite) {
    if (options_.chunk_size < 4096) options_.chunk_size = 4096;
    if (options_.chunk_size > 128u * 1024u * 1024u) options_.chunk_size = 128u * 1024u * 1024u;
    if (options_.level < 1) options_.level = 1;
    if (options_.level > 9) options_.level = 9;

    if (!overwrite_ && fs::exists(path_from_utf8(archive_path_))) {
        fail("归档文件已存在: " + archive_path_ + "（使用 --force 覆盖）");
    }
}

ArchiveWriter::~ArchiveWriter() = default;

void ArchiveWriter::add_path(const fs::path& source) {
    profile::Timer timer(profile::scan);
    std::error_code error;
    if (!fs::exists(source, error)) {
        fail("输入路径不存在: " + path_to_utf8(source));
    }
    std::string root = path_to_utf8(source.filename());
    if (root.empty()) root = "root";
    scan_path(source, root);

    ArchiveProgress progress;
    progress.stage = "scan";
    for (const ArchiveEntry& entry : entries_) {
        if (entry.type == EntryType::File) {
            progress.total_bytes += entry.size;
            ++progress.files_total;
        }
    }
    emit_progress(progress);
}

void ArchiveWriter::set_progress_callback(ProgressCallback callback) {
    progress_ = std::move(callback);
}

void ArchiveWriter::check_cancel() const {
    if (!finished_ && studio_cancel_requested(cancel_on_stdin_))
        fail("工作台已请求取消压缩，未发布新归档");
}

void ArchiveWriter::emit_progress(const ArchiveProgress& progress) const {
    if (!finished_) {
        check_cancel();
        check_deadline(options_.deadline);
    }
    if (progress_) progress_(progress);
}

void ArchiveWriter::scan_path(const fs::path& source, const std::string& archive_path) {
    check_cancel();
    check_deadline(options_.deadline);
    const std::string normalized = normalize_archive_path(archive_path);
    if (normalized.empty()) fail("归档内路径为空");
    (void)safe_relative_path(normalized);

    std::error_code error;
    // MinGW filesystem timestamps can lose fractional seconds. Read regular
    // file type, exact size and FILETIME together, leaving links to the
    // existing non-following path below.
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA attr{};
    const bool regular=GetFileAttributesExW(source.c_str(),GetFileExInfoStandard,&attr) &&
        !(attr.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE));
    const auto status=regular ? fs::file_status(fs::file_type::regular) : fs::symlink_status(source,error);
#else
    const auto status=fs::symlink_status(source,error);
#endif
    if (error) fail("无法读取路径状态: " + path_to_utf8(source) + ": " + error.message());

    const auto existing = imported_entries_.find(normalized);
    const bool already_present = existing != imported_entries_.end();
    if (!already_present && !archive_paths_.insert(normalized).second) {
        fail("归档内路径重复: " + normalized);
    }

    if (fs::is_directory(status)) {
        if (!already_present) {
            entries_.push_back(ArchiveEntry{normalized, EntryType::Directory, 0,
                                            file_mtime_ms(source), 0, 0});
        }
        std::vector<fs::directory_entry> children;
        for (const auto& child : fs::directory_iterator(
                 source, fs::directory_options::skip_permission_denied, error)) {
            children.push_back(child);
        }
        if (error) fail("无法遍历目录: " + path_to_utf8(source) + ": " + error.message());
        std::sort(children.begin(), children.end(),
                  [](const fs::directory_entry& a, const fs::directory_entry& b) {
                      return path_to_utf8(a.path().filename()) <
                             path_to_utf8(b.path().filename());
                  });
        for (const auto& child : children) {
            const std::string name = path_to_utf8(child.path().filename());
            if (name.empty()) continue;
            scan_path(child.path(), normalized + "/" + name);
        }
    } else if (fs::is_regular_file(status)) {
        uint64_t size,mtime;
#ifdef _WIN32
        if (regular) {
            size=(uint64_t(attr.nFileSizeHigh)<<32)|attr.nFileSizeLow;
            const auto stamp=attr.ftLastWriteTime;
            const uint64_t ticks=(uint64_t(stamp.dwHighDateTime)<<32)|stamp.dwLowDateTime;
            const uint64_t ms=ticks/10000;
            mtime=ms>=11644473600000ull ? ms-11644473600000ull : 0;
        } else
#endif
        {
            size=fs::file_size(source,error);
            if (error) fail("无法读取文件大小: " + path_to_utf8(source) + ": " + error.message());
            mtime=file_mtime_ms(source);
        }
        if (already_present) {
            const ArchiveEntry& old = existing->second;
            if (old.type != EntryType::File) {
                fail("追加时路径类型已变化: " + normalized);
            }
            const bool unchanged =
                old.size == size && (old.mtime_ms == 0 || old.mtime_ms == mtime);
            if (unchanged && base_reader_->matches_file(imported_entry_indices_.at(normalized), source)) return; // 复用旧条目与旧数据块
            // 安全覆盖：复用旧条目下标，旧块在 finish 时被回收。
            const std::size_t entry_index = imported_entry_indices_.at(normalized);
            ArchiveEntry& replacement = entries_[entry_index];
            replacement.type = EntryType::File;
            replacement.size = static_cast<std::uint64_t>(size);
            replacement.mtime_ms = mtime;
            replacement.first_chunk = 0;
            replacement.chunk_count = 0;
            replacement.solid_offset = 0;
            pending_files_.push_back(PendingFile{source, entry_index});
            return;
        }
        entries_.push_back(ArchiveEntry{normalized, EntryType::File,
                                        static_cast<std::uint64_t>(size), mtime, 0, 0});
        pending_files_.push_back(PendingFile{source, entries_.size() - 1});
    } else {
        std::fprintf(stderr, "警告: 跳过非常规文件 (%s)\n", path_to_utf8(source).c_str());
    }
}

void ArchiveWriter::import_archive(const std::string& archive_path) {
    if (finished_) fail("归档已经完成写入，不能追加");
    if (!entries_.empty() || !pending_files_.empty()) {
        fail("import_archive 必须在 add_path 之前调用");
    }
    base_reader_ = std::make_unique<ArchiveReader>(archive_path);
    ArchiveReader& base = *base_reader_;
    if (!base.verify_archive_checksum()) {
        fail("待追加归档校验失败，拒绝在损坏归档上追加: " + archive_path);
    }
    const ArchiveSummary& summary = base.summary();
    if(summary.version==object_archive::kVersion)fail("append is unsupported for V9 unified objects; create a new archive");
    if(summary.version==8)fail("append of V8 container recipes is not supported; create a new archive");
    if (summary.entries.empty()) fail("待追加的归档没有条目");
    entries_ = summary.entries;
    for (std::size_t index = 0; index < entries_.size(); ++index) {
        const ArchiveEntry& entry = entries_[index];
        archive_paths_.insert(entry.path);
        imported_entries_[entry.path] = entry;
        imported_entry_indices_[entry.path] = index;
    }
    imported_source_path_ = archive_path;
    imported_data_offset_ = summary.data_offset;
    imported_data_size_ = summary.data_size;
    imported_chunks_ = summary.chunks;

    std::map<std::uint32_t, std::uint32_t> graph_ids;
    for (const GraphInfo& graph : summary.graphs) {
        graph_ids[graph.id] = register_graph(graph.chain);
    }
    for (ChunkInfo& chunk : imported_chunks_) {
        const auto iterator = graph_ids.find(chunk.graph_id);
        if (iterator == graph_ids.end()) fail("旧归档引用了未知计算图");
        chunk.graph_id = iterator->second;
    }
    imported_ = true;
}

std::uint32_t ArchiveWriter::register_graph(const GraphChain& chain) {
    const std::string key = chain_key(chain);
    const auto iterator = graph_ids_.find(key);
    if (iterator != graph_ids_.end()) return iterator->second;
    const std::uint32_t id = static_cast<std::uint32_t>(graphs_.size());

    GraphChain stored = chain;
    for (GraphNode& node : stored) {
        if (node.codec != "dict.v1" && node.codec != "zstd.v1") continue;
        const auto dictionary = node.params.values().find("dict");
        if (dictionary == node.params.values().end() || dictionary->second.empty()) continue;
        auto existing = dictionary_ids_.find(dictionary->second);
        std::uint32_t dictionary_id = 0;
        if (existing == dictionary_ids_.end()) {
            dictionary_id = static_cast<std::uint32_t>(dictionaries_.size());
            dictionaries_.push_back(base64_decode(dictionary->second));
            dictionary_ids_.emplace(dictionary->second, dictionary_id);
        } else {
            dictionary_id = existing->second;
        }
        std::map<std::string, std::string> values = node.params.values();
        values["dict"] = "@d" + std::to_string(dictionary_id);
        node.params = CodecParams(std::move(values));
    }

    graphs_.push_back(GraphInfo{id, std::move(stored)});
    graph_ids_.emplace(key, id);
    return id;
}

void ArchiveWriter::group_schema(std::vector<PendingFile>& files) const {
    std::map<std::string,uint32_t> clusters;
    std::array<uint8_t,8192> sample{};
    for (auto& f:files) {
        check_deadline(options_.deadline);
        std::ifstream input(f.source,std::ios::binary);
        if (!input) fail("无法采样固实输入文件");
        input.read(reinterpret_cast<char*>(sample.data()),sample.size());
        auto key=layout_key(ByteView(sample.data(),static_cast<size_t>(input.gcount())));
        f.cluster=clusters.try_emplace(key,static_cast<uint32_t>(clusters.size())).first->second;
    }
    std::stable_sort(files.begin(),files.end(),[](const auto& a,const auto& b){
        return a.cluster<b.cluster;
    });
}

Layout ArchiveWriter::automatic_layout() const {
    std::vector<FileSignal> files;
    for (const auto& f:pending_files_)
        files.push_back({entries_[f.entry_index].size,path_to_utf8(f.source.extension()),f.entry_index});
    return plan_layout(files,entries_.size(),options_.chunk_size);
}
std::vector<ArchiveWriter::PreviewFile> ArchiveWriter::preview_files() const {
    auto layout=automatic_layout();
    std::vector<PreviewFile> files;
    for (const auto& f:pending_files_) {
        const auto i=f.entry_index;
        files.push_back({path_to_utf8(f.source),entries_[i].size,layout.groups[i],layout.references[i]});
    }
    return files;
}

std::string ArchiveWriter::scanned_input_metadata_id() const {
    // Keep the additional work bounded; no extra stat or source-file reads.
    constexpr std::size_t limit = 8u << 20;
    constexpr std::size_t fixed = 3 * sizeof(std::uint64_t) + 1;
    Bytes encoded{1}; // Version of this in-memory comparison encoding.
    for (const ArchiveEntry& entry : entries_) {
        if (encoded.size() + fixed > limit || entry.path.size() > limit - encoded.size() - fixed)
            return {};
        put_u64(encoded, static_cast<std::uint64_t>(entry.path.size()));
        encoded.insert(encoded.end(), entry.path.begin(), entry.path.end());
        put_u8(encoded, static_cast<std::uint8_t>(entry.type));
        put_u64(encoded, entry.size);
        // Directory membership is represented by the paths/types; ignore
        // directory timestamps, which can change without changing the inputs.
        put_u64(encoded, entry.type == EntryType::File ? entry.mtime_ms : 0);
    }
    return sha256_hex(sha256(ByteView(encoded)));
}

// Read one prefix per fixed block or group. Never create an archive during preview.
Forecast ArchiveWriter::forecast() const {
    const BlockModel model(options_.route_model,true);
    Forecast result;
    result.bytes=128+8+4+12+4+8;
    std::set<std::string> graphs;
    std::vector<PendingFile> small;
    auto estimate=[&](ByteView prefix,size_t length) {
        auto choice=select_routes(prefix,&model,options_.route_goal,false,length);
        result.samples+=prefix.size();
        result.trials+=choice.candidates.size();
        result.blocks++;
        result.bytes+=36+static_cast<uint64_t>(choice.bytes+.5);
        result.encode_ms+=choice.encode_ns/1e6;
        result.decode_ms+=choice.decode_ns/1e6;
        const auto& likely=choice.candidates.back();
        if (graphs.insert(chain_key(likely.chain)).second) result.bytes+=likely.graph_bytes;
    };
    for (const auto& e:entries_) result.bytes+=36+e.path.size()+8;
    Bytes prefix(16384);
    for (const auto& file:pending_files_) {
        const auto size=entries_[file.entry_index].size;
        ++result.files;
        result.raw+=size;
        if (!size) continue;
        if (size<=options_.solid_threshold) { small.push_back(file); continue; }
        std::ifstream input(file.source,std::ios::binary);
        for (uint64_t pos=0;pos<size;) {
            check_deadline(options_.deadline);
            auto n=std::min(size-pos,options_.chunk_size);
            const auto take=std::min<uint64_t>(prefix.size(),n);
            input.seekg(pos);
            if (!input.read(reinterpret_cast<char*>(prefix.data()),take)) fail("预估读取失败");
            if (size-pos>n && table_prefix(ByteView(prefix.data(),take))) {
                Bytes record(n);
                std::copy_n(prefix.data(),take,record.data());
                if (n>take && !input.read(reinterpret_cast<char*>(record.data()+take),n-take))
                    fail("预估记录边界读取失败");
                n=record_boundary(record);
            }
            estimate(ByteView(prefix.data(),std::min(n,take)),n);
            pos+=n;
        }
    }
    if (options_.schema_groups) group_schema(small);
    const auto limit=std::max(options_.solid_threshold,options_.solid_group_size ?
                              options_.solid_group_size : 1u<<20);
    uint32_t last=0;
    size_t length=0;
    for (const auto& file:small) {
        const auto n=entries_[file.entry_index].size;
        if (length && (last!=file.cluster || length+n>limit)) {
            estimate(ByteView(prefix.data(),std::min(length,prefix.size())),length);
            length=0;
        }
        last=file.cluster;
        if (length<prefix.size()) {
            std::ifstream input(file.source,std::ios::binary);
            if (!input.read(reinterpret_cast<char*>(prefix.data()+length),
                            std::min<uint64_t>(n,prefix.size()-length))) fail("预估采样失败");
        }
        length+=n;
    }
    if (length) estimate(ByteView(prefix.data(),std::min(length,prefix.size())),length);
    return result;
}

// Experimental whole-archive portfolio. Unlike trusting an estimated
// grouping score, all arms have the same input/codec/search budget settings.
// Each archive must decode to the original members before competing on bytes.
// The two balanced trials can contain the same large independent literal. Reuse
// only whole terminal-only literals: no referenced chunks, offsets, block IDs,
// partial windows, dependencies or unverified source identities are cached.
struct ArchiveWriter::BudgetCache {
    struct Entry { Bytes source; BlockCompressResult result; };
    std::map<size_t,Entry> saved;
    std::vector<uint8_t> eligible;
    uint64_t retained=0,hits=0,hit_bytes=0;
    BlockCompressResult run(size_t key,ByteView src,const BlockCompressor& codec,uint32_t block,bool writing){
        auto it=saved.find(key);
        if(!writing && it!=saved.end() && it->second.source.size()==src.size() &&
           !std::memcmp(it->second.source.data(),src.data(),src.size())){
            ++hits;hit_bytes+=src.size();return it->second.result;
        }
        auto r=codec.compress(src,block);
        if(writing && saved.size()<32 && it==saved.end() && r.chain.size()==1){
            auto charge=uint64_t(src.size())+r.payload.size()+8192+chain_key(r.chain).size();
            for(const auto& m:r.metadata)charge+=m.size()+64;
            if(r.free_fast){
                charge+=r.free_fast->payload.capacity()+graph_entry_bytes(r.free_fast->chain)+sizeof(BlockCompressResult);
                for(const auto& m:r.free_fast->metadata)charge+=m.capacity()+64;
            }
            if(charge<=Limit-retained){
                saved.emplace(key,Entry{Bytes(src.begin(),src.end()),r});
                retained+=charge;
            }
        }
        return r;
    }
    static constexpr uint64_t Limit=8u<<20;
};

CompressReport ArchiveWriter::finish_order_portfolio() {
    if (!options_.mature_backend || imported_ || options_.no_auto_layout ||
        !options_.solid_threshold || options_.solid_cluster || options_.schema_groups ||
        options_.mst || options_.solid_dp || options_.partition_steps)
        fail("solid order portfolio requires mature solid layout");
    const auto target=path_from_utf8(archive_path_);
    const auto trace_target=path_from_utf8(options_.route_trace_path);
    const auto model_target=path_from_utf8(options_.dynamic_model_path);
    auto aliases=[](const fs::path& a,const fs::path& b) {
        if(a.empty()||b.empty())return false;
        std::error_code ec;
        if(fs::equivalent(a,b,ec))return true;
        return fs::absolute(a).lexically_normal()==fs::absolute(b).lexically_normal();
    };
    if(aliases(target,trace_target) || aliases(target,model_target) || aliases(trace_target,model_target))
        fail("solid order portfolio output, trace, and model must be distinct paths");
    for(const auto& f:pending_files_)
        if(aliases(f.source,target)||aliases(f.source,trace_target))
            fail("solid order portfolio cannot overwrite an input file");
    const bool streaming=options_.stream_layout_guard;
    constexpr uint64_t StreamTotal=512u<<20, StreamFrame=4u<<20;
    if(streaming && (pending_files_.size()>4096 || entries_.size()>8192 || options_.threads!=1 ||
        options_.dedup || options_.solid_dp || options_.chunk_size>StreamFrame ||
        options_.solid_group_size>StreamFrame || options_.solid_threshold>StreamFrame))
        fail("stream layout guard: input/count/frame/worker limit");
    const uint64_t total_limit=streaming?StreamTotal:16u<<20;
    std::uint64_t total=0;
    std::size_t small=0;
    for (const auto& f:pending_files_) {
        const auto n=entries_[f.entry_index].size;
        if(n>total_limit-total){total=total_limit+1;break;}
        total+=n;
        small+=n>0 && n<=options_.solid_threshold;
    }
    const bool access=options_.access_archive_budget;
    // The access planner deliberately keeps completed candidates until selection. Bound
    // input, candidate count, and disk footprint; larger directories need a streaming gate.
    if(access && (total>(16u<<20) || pending_files_.size()>128 || small<2))
        fail("archive-budget access needs 2 small members, <=128 files, <=16 MiB; use quality or balanced outside this scope");
    if(access){
        std::error_code ec;
        auto avail=fs::space(fs::absolute(target).parent_path(),ec);
        if(ec || avail.available<4*total+(32u<<20))fail("access planner: insufficient free staging space");
    }
    uint64_t access_frame=0;
    if(access){
        std::vector<uint64_t> sizes;
        for(const auto& f:pending_files_)if(entries_[f.entry_index].size)sizes.push_back(entries_[f.entry_index].size);
        std::sort(sizes.begin(),sizes.end());
        // Compact nearby tiny members, isolate members larger than the local
        // frame. The real complete candidate, not this size heuristic, decides.
        access_frame=std::clamp<uint64_t>(8*sizes[(sizes.size()-1)/4],4096,65536);
    }
    stage9_budget::Audit budget;
    if(options_.balanced_archive_budget)
        budget=stage9_budget::plan(pending_files_,entries_,total,[&]{check_deadline(options_.deadline);check_cancel();});
    std::shared_ptr<BudgetCache> shared_budget_cache;
    if(budget.cap==2 && options_.threads==1 && options_.route_trace_path.empty()){
        shared_budget_cache=std::make_shared<BudgetCache>();
        shared_budget_cache->eligible=budget.floor;
    }
    auto stamp_budget=[&](CompressReport& r){
        if(shared_budget_cache){
            r.budget_cache_hits=shared_budget_cache->hits;
            r.budget_cache_input_bytes=shared_budget_cache->hit_bytes;
            r.budget_cache_charge=shared_budget_cache->retained;
        }
        r.budget_decision=budget.reason;r.budget_candidate_cap=budget.cap;
        r.budget_probe_bytes=budget.bytes;r.budget_dense_bytes=budget.dense;
        r.budget_related_bytes=budget.related;r.budget_probe_us=budget.us;
    };
    // Limit extra full archive work and O(N^2) signature comparisons.
    if(streaming && (total>StreamTotal || pending_files_.size()<2 || small<2))
        fail("stream layout guard: requires >=2 small members, <=512 MiB input");
    if (!streaming && (total>(16u<<20) || pending_files_.size()>128 || (!budget.cap && small<(options_.layout_search?2u:4u)))) {
        options_.solid_order_search.clear();
        options_.layout_search=false;
        auto base=finish();
        stamp_budget(base);
        base.solid_order_baseline=base.compressed_bytes;
        return base;
    }
    if (!target.parent_path().empty()) fs::create_directories(target.parent_path());
    // Snapshot signatures hold only 1MiB chunk hashes, never the complete source.
    auto snapshot=[&](){
        std::vector<Sha256Digest> stamps;
        if(!streaming)return stamps;
        Bytes b(1u<<20);
        for(const auto& f:pending_files_){
            std::ifstream in(f.source,std::ios::binary);if(!in)fail("stream guard source open failed");
            uint64_t left=entries_[f.entry_index].size;
            Bytes list;
            while(left){
                check_deadline(options_.deadline);check_cancel();
                size_t n=size_t(std::min<uint64_t>(left,b.size()));
                if(!in.read(reinterpret_cast<char*>(b.data()),std::streamsize(n)))fail("stream guard source changed");
                auto h=sha256(ByteView(b.data(),n));list.insert(list.end(),h.bytes.begin(),h.bytes.end());left-=n;
            }
            if(in.peek()!=std::char_traits<char>::eof()||in.bad())fail("stream guard source changed");
            put_u64(list,entries_[f.entry_index].size);stamps.push_back(sha256(list));
        }
        return stamps;
    };
    if(streaming){
        std::error_code ec;auto space=fs::space(fs::absolute(target).parent_path(),ec);
        if(ec || space.available<2*total+(32u<<20))fail("stream guard insufficient stage disk reserve");
    }
    const auto source_stamps=snapshot();
    struct Trial {
        std::unique_ptr<StagedFile> archive,trace;
        CompressReport report;
        std::string strategy;
        uint64_t max_read_ppm=0;
    };
    std::vector<Trial> trials;
    size_t stream_best=0;
    uint64_t stream_peak=0;
    std::string stream_receipt;
    auto verify=[&](Trial& t) {
        ArchiveReader ar(path_to_utf8(t.archive->path));
        if(streaming)ar.set_verify_cache_limit(StreamFrame);
        if (!ar.verify_archive_checksum()) fail("solid order trial checksum mismatch");
        const auto& m=ar.summary().entries;
        if(access) {
            // Count each decoded chunk once per cold member read, including patch
            // bases. Exact aliases have no payload of their own. This is logical
            // decoder amplification, not a model of cache or elapsed time.
            const auto& chunks=ar.summary().chunks;
            std::vector<uint32_t> seen(chunks.size(),0);
            uint32_t generation=0;
            for(const auto& e:m) {
                if(e.type!=EntryType::File || !e.size)continue;
                ++generation;
                uint64_t bytes=0;
                for(size_t j=0;j<e.chunk_count;++j) {
                    size_t id=size_t(e.first_chunk)+j;
                    while(id<chunks.size() && seen[id]!=generation){
                        seen[id]=generation;
                        const auto& c=chunks[id];
                        if(c.flags!=kChunkFlagReference)bytes+=c.raw_size;
                        if(!c.flags)break;
                        if(c.ref_chunk>=id)fail("access planner invalid backward dependency");
                        id=c.ref_chunk;
                    }
                }
                // Inputs <=16 MiB, amplification expressed in millionths.
                t.max_read_ppm=std::max(t.max_read_ppm,(bytes*1000000+e.size-1)/e.size);
            }
        }
        if (m.size()!=entries_.size()) fail("solid order trial entry count mismatch");
        for (size_t i=0;i<m.size();++i)
            if (m[i].path!=entries_[i].path || m[i].size!=entries_[i].size || m[i].type!=entries_[i].type)
                fail("solid order trial manifest mismatch");
        for (const auto& f:pending_files_) {
            check_deadline(options_.deadline); check_cancel();
            if (!ar.matches_file(f.entry_index,f.source)) fail("solid order trial source bytes changed");
        }
    };
    std::map<size_t,uint32_t> anchor_groups;
    uint64_t verified_anchor_bytes=0,anchor_cohorts=0,anchor_trials=0,anchor_min_bytes=0;
    std::string anchor_decisions;
    auto pack=[&](std::string strategy) {
        check_deadline(options_.deadline); check_cancel();
        ArchiveProgress event;
        event.stage="compress"; event.current_path="solid order: "+strategy;
        event.total_bytes=total; event.files_total=pending_files_.size();
        emit_progress(event);
        Trial t;
        t.strategy=strategy;
        t.archive=std::make_unique<StagedFile>(target);
        auto opt=options_;
        opt.stream_layout_guard=false;
        opt.balanced_archive_budget=false;
        opt.access_archive_budget=false;
        opt.bounded_stream_payload=streaming;
        auto started=std::chrono::steady_clock::now();
        opt.solid_order_search.clear();
        opt.layout_search=false;
        if(strategy=="exact-dedup")opt.dedup=true;
        if(strategy=="terminal-floor" || strategy=="access-frame" || strategy=="access-independent"){opt.dynamic_graph=false;opt.dynamic_quality=false;opt.dynamic_quality_portfolio=false;opt.dynamic_factorized_full=false;opt.dynamic_model_path.clear();opt.dynamic_beam=false;opt.dynamic_grade_marginal=false;opt.dynamic_deflate=false;}
        if(strategy=="separate" || strategy=="access-independent"){opt.solid_threshold=0;opt.no_auto_layout=true;}
        if(strategy=="access-frame"){opt.solid_threshold=std::min<uint64_t>(opt.solid_threshold,access_frame);opt.solid_group_size=access_frame;}
        opt.max_archive_bytes=0;
        opt.max_ratio_percent=0;
        if (!opt.route_trace_path.empty()) {
            auto trace_path=path_from_utf8(opt.route_trace_path);
            t.trace=std::make_unique<StagedFile>(trace_path);
            opt.route_trace_path=path_to_utf8(t.trace->path);
        }
        ArchiveWriter child(path_to_utf8(t.archive->path),opt,false);
        child.entries_=entries_;
        child.pending_files_=pending_files_;
        if(strategy.rfind("anchor-",0)==0)
            for(auto& f:child.pending_files_)f.cluster=anchor_groups.at(f.entry_index);
        child.archive_paths_=archive_paths_;
        child.order_strategy_=(strategy=="original" || strategy=="exact-dedup" ? "" : strategy);
        if(shared_budget_cache && (strategy=="terminal-floor" || strategy=="budget-selective")){
            child.budget_cache_=shared_budget_cache;
            child.budget_cache_write_=(strategy=="terminal-floor");
        }
        if(strategy=="budget-selective"){
            child.budget_floor_members_=budget.floor;
            child.order_strategy_.clear();
        }
        child.rank_model_=rank_model_;
        child.cancel_on_stdin_=cancel_on_stdin_;
        t.report=child.finish();
        const auto packed=std::chrono::steady_clock::now();
        verify(t);
        const auto verified=std::chrono::steady_clock::now();
        t.report.layout_pack_us=std::chrono::duration_cast<std::chrono::microseconds>(packed-started).count();
        t.report.layout_verify_us=std::chrono::duration_cast<std::chrono::microseconds>(verified-packed).count();
        if(streaming){
            const auto n=fs::file_size(t.archive->path);
            if(n!=t.report.compressed_bytes)fail("stream guard report/file discrepancy");
            if(snapshot()!=source_stamps)fail("stream guard source signature changed");
            const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started).count();
            stream_receipt+=strategy+"="+std::to_string(n)+","+std::to_string(ms)+"ms;";
            stream_peak=std::max<uint64_t>(stream_peak,n+(trials.empty()?0:trials[stream_best].report.compressed_bytes));
            if(trials.empty()||n<trials[stream_best].report.compressed_bytes){
                if(!trials.empty()){trials[stream_best].archive.reset();trials[stream_best].trace.reset();}
                stream_best=trials.size();
            }else{t.archive.reset();t.trace.reset();}
        }
        trials.push_back(std::move(t));
    };
    if(access){
        pack("terminal-floor");
        pack("access-frame");
        pack("access-independent");
    }else if(budget.cap){
        // The measured floor archive is kept intact; never re-encode the winner.
        pack("terminal-floor");
        if(budget.cap==2)pack("budget-selective");
    }else pack("original");
    if(!budget.cap && streaming){
        pack("terminal-floor");
        pack("separate");
    }else if(!access && !budget.cap && options_.layout_search) {
        // All costs are completed archives including manifest, graph table and history.
        // A mixed directory may need independent graphs even when a solid sample wins.
        pack("terminal-floor");
        pack("separate");
        pack("cluster");
        // If the DP changed a true boundary, measure the identical content
        // order without cuts too. Isolate ordering from grouping.
        if(trials.back().report.layout_cluster_cuts)pack("content");
        // Hash only candidate size buckets and only if explicit dedup was
        // not already in the baseline. At most the 16MiB portfolio budget.
        bool duplicates=false;
        if(!options_.dedup) {
            std::map<std::uint64_t,std::vector<const PendingFile*>> by_size;
            for(const auto& f:pending_files_) {
                const auto n=entries_[f.entry_index].size;
                if(n)by_size[n].push_back(&f);
            }
            for(const auto& [n,fs]:by_size) {
                if(fs.size()<2)continue;
                std::set<Sha256Digest> digests;
                for(const auto* f:fs) {
                    check_deadline(options_.deadline);check_cancel();
                    Bytes b(static_cast<size_t>(n));
                    std::ifstream in(f->source,std::ios::binary);
                    in.read(reinterpret_cast<char*>(b.data()),b.size());
                    if(!in||in.peek()!=std::char_traits<char>::eof())fail("dedup preflight source changed");
                    if(!digests.insert(sha256(b)).second){duplicates=true;break;}
                }
                if(duplicates)break;
            }
        }
        if(duplicates)pack("exact-dedup");
        // A high-entropy prefix cannot disprove a cross-file repeat. Index sparse
        // anchors of earlier files and roll through *every byte* of the next one,
        // so insertions/deletions do not require equal sizes or aligned sectors.
        // This evidence proposes a layout only; all references still use the
        // ordinary encoder and the staged archive is decoded against each file.
        // Limits: 16MiB input, 128 members, 4 postings/key, 8x byte-comparison work.
        constexpr size_t W=32, hop=256;
        struct Posting {size_t member,offset;};
        std::unordered_map<uint64_t,std::vector<Posting>> index;
        std::vector<Bytes> sources;
        std::vector<size_t> parents;
        uint64_t work=0,power=1;
        for(size_t j=1;j<W;++j)power*=257;
        auto initial=[&](const Bytes& x,size_t pos){
            uint64_t h=0;for(size_t j=0;j<W;++j)h=h*257+x[pos+j];return h;
        };
        for(size_t i=0;i<pending_files_.size();++i){
            const auto& f=pending_files_[i];
            const size_t n=size_t(entries_[f.entry_index].size);
            parents.push_back(i);sources.emplace_back(n);
            auto& x=sources.back();std::ifstream in(f.source,std::ios::binary);
            if(n)in.read(reinterpret_cast<char*>(x.data()),std::streamsize(n));
            if(!in||in.peek()!=std::char_traits<char>::eof())fail("anchor scan source changed");
            check_deadline(options_.deadline);check_cancel();
            if(n<W)continue;
            size_t pos=0;uint64_t h=initial(x,0);
            std::map<size_t,size_t> covered;
            while(pos+W<=n && work<8*total){
                if((pos&65535)==0){check_deadline(options_.deadline);check_cancel();}
                size_t best_len=0,base=0;auto it=index.find(h);
                if(it!=index.end())for(auto e:it->second){
                    const auto& ref=sources[e.member];work+=W;
                    if(std::memcmp(x.data()+pos,ref.data()+e.offset,W)!=0)continue;
                    size_t k=W,end=std::min(n-pos,ref.size()-e.offset);
                    while(k<end&&x[pos+k]==ref[e.offset+k])++k;
                    work+=k-W+1;
                    if(k>best_len){best_len=k;base=e.member;}
                }
                if(best_len){
                    covered[base]+=best_len;pos+=best_len;
                    if(pos+W<=n)h=initial(x,pos);
                }else{
                    if(pos+W==n)break;
                    h=(h-uint64_t(x[pos])*power)*257+x[pos+W];++pos;
                }
            }
            auto base=std::max_element(covered.begin(),covered.end(),[](auto a,auto b){return a.second<b.second;});
            if(base!=covered.end() && base->second>=std::max<size_t>(256,std::min(n,sources[base->first].size())/16)){
                verified_anchor_bytes+=base->second;parents[i]=parents[base->first];
            }
            for(size_t j=0;j+W<=n;j+=hop){
                auto& postings=index[initial(x,j)];
                if(postings.size()<4)postings.push_back({i,j});
            }
        }
        std::set<size_t> roots(parents.begin(),parents.end());
        std::map<size_t,size_t> population;
        for(auto root:parents)++population[root];
        for(auto [root,count]:population)anchor_cohorts+=count>1;
        if(roots.size()>1 && roots.size()<parents.size()){
            std::map<uint32_t,uint64_t> group_size;
            for(size_t i=0;i<parents.size();++i){
                auto id=population.at(parents[i])>1?uint32_t(parents[i]+1):0;
                anchor_groups[pending_files_[i].entry_index]=id;
                if(id)group_size[id]+=entries_[pending_files_[i].entry_index].size;
            }
            // Unrelated members stay independent. Start with each confirmed
            // group sharing its own solid stream, then compare physical
            // archives after releasing one group to ordinary blocks + history.
            // Keep only improvements, so different groups can finish with
            // different sharing policies in one archive (bounded coordinate search).
            index.clear();sources.clear();
            auto started=std::chrono::steady_clock::now();
            pack("anchor-groups");
            const auto elapsed=[](auto begin){return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();};
            ++anchor_trials;anchor_min_bytes=trials.back().report.compressed_bytes;
            anchor_decisions="solid_groups="+std::to_string(anchor_min_bytes)+";solid_ms="+std::to_string(elapsed(started));
            for(auto [group,charge]:group_size)
                anchor_decisions+=";group"+std::to_string(group)+"_raw="+std::to_string(charge);
            std::vector<std::pair<uint32_t,uint64_t>> order(group_size.begin(),group_size.end());
            std::stable_sort(order.begin(),order.end(),[](auto a,auto b){return a.second>b.second;});
            for(auto [group,charge]:order){
                if(anchor_trials>=4 || group_size.size()<2)break;
                auto previous=anchor_groups;
                for(auto& [entry,label]:anchor_groups)if(label==group)label=0;
                started=std::chrono::steady_clock::now();
                pack("anchor-release-"+std::to_string(group));
                ++anchor_trials;
                auto bytes=trials.back().report.compressed_bytes;
                const bool accept=bytes<anchor_min_bytes;
                anchor_decisions+=";release"+std::to_string(group)+"="+std::to_string(bytes)+(accept?"(accepted)":"(rejected)");
                anchor_decisions+=";release"+std::to_string(group)+"_ms="+std::to_string(elapsed(started));
                if(accept)anchor_min_bytes=bytes;
                else anchor_groups=std::move(previous);
            }
        }
    }
    if(options_.solid_order_search=="extension" || options_.solid_order_search=="both")pack("extension");
    if(options_.solid_order_search=="content" || options_.solid_order_search=="both")pack("content");
    auto best=std::min_element(trials.begin(),trials.end(),[](const Trial& a,const Trial& b) {
        return a.report.compressed_bytes<b.report.compressed_bytes;
    });
    const auto min_size=best->report.compressed_bytes,min_amp=best->max_read_ppm;
    std::string access_trials;
    if(access) {
        uint64_t limit=min_size+min_size/200;
        if(options_.max_archive_bytes)limit=std::min(limit,options_.max_archive_bytes);
        for(auto it=trials.begin();it!=trials.end();++it){
            access_trials+=it->strategy+"="+std::to_string(it->report.compressed_bytes)+":"+std::to_string(it->max_read_ppm)+";";
            if(it->report.compressed_bytes>limit)continue;
            if(options_.max_ratio_percent>0 && 100.0*it->report.compressed_bytes/total>options_.max_ratio_percent)continue;
            if(it->max_read_ppm<best->max_read_ppm ||
               (it->max_read_ppm==best->max_read_ppm && it->report.compressed_bytes<best->report.compressed_bytes))best=it;
        }
    }
    auto report=best->report;
    stamp_budget(report);
    if(access){report.access_best_size=min_size;report.access_floor_ppm=min_amp;
        report.access_chosen_ppm=best->max_read_ppm;report.access_receipt=std::move(access_trials);
        report.budget_decision="access-within-half-percent";report.budget_candidate_cap=3;}

    report.layout_pack_us=0;report.layout_verify_us=0;
    for(const auto& t:trials){
        ++report.layout_pack_trials;report.layout_pack_input_bytes+=total;
        report.layout_pack_us+=t.report.layout_pack_us;report.layout_verify_us+=t.report.layout_verify_us;
        report.layout_all_search_full+=t.report.search_full_trials;
        report.layout_all_floor_attempts+=t.report.floor_encode_attempts;
        report.layout_all_probe_bytes+=t.report.search_probe_input_bytes;
    }
    report.solid_order_winner=best->strategy;
    report.layout_shared_anchor_bytes=verified_anchor_bytes;
    report.layout_anchor_groups=anchor_cohorts;report.layout_anchor_trials=anchor_trials;report.layout_anchor_best=anchor_min_bytes;
    report.layout_anchor_decisions=std::move(anchor_decisions);
    // Recheck both contestant and baseline against the same current bytes;
    // a mutation during a long encode cannot masquerade as a better order.
    if(streaming){
        if(snapshot()!=source_stamps)fail("stream guard final signature changed");
        verify(*best);
        report.stream_trials=trials.size();report.stream_peak_staged_bytes=stream_peak;
        report.stream_payload_limit=StreamFrame;report.stream_trial_receipt=std::move(stream_receipt);
    }else{
        verify(trials.front());
        if(best!=trials.begin())verify(*best);
    }
    for(const auto& t:trials) {
        const auto n=t.report.compressed_bytes;
        if(t.strategy=="original")report.solid_order_baseline=n;
        else if(t.strategy=="extension")report.solid_order_extension=n;
        else if(t.strategy=="content")report.solid_order_content=n;
        else if(t.strategy=="cluster") {
            report.layout_cluster_bytes=n;
            report.layout_sample_base=t.report.layout_sample_base;
            report.layout_sample_dp=t.report.layout_sample_dp;
            report.layout_cluster_cuts=t.report.layout_cluster_cuts;
            if(!report.layout_cluster_cuts)report.solid_order_content=n;
        }
        else if(t.strategy=="exact-dedup")report.layout_dedup_bytes=n;
        else if(t.strategy=="separate")report.layout_separate_bytes=n;
        else if(t.strategy=="terminal-floor")report.layout_terminal_bytes=n;
    }
    if(options_.max_archive_bytes && report.compressed_bytes>options_.max_archive_bytes)
        fail("solid order portfolio cannot satisfy --max-bytes");
    if(options_.max_ratio_percent>0 && (!report.raw_bytes ||
       100.0*report.compressed_bytes/report.raw_bytes>options_.max_ratio_percent))
        fail("solid order portfolio cannot satisfy --max-ratio");
    check_deadline(options_.deadline); check_cancel();
    if(best->trace)publish_file(best->trace->path,path_from_utf8(options_.route_trace_path),true);
    publish_file(best->archive->path,target,overwrite_);
    finished_=true;
    ArchiveProgress done;
    done.stage="done"; done.processed_bytes=done.total_bytes=report.raw_bytes;
    done.files_done=done.files_total=report.files;
    done.chunks=report.chunks; done.compressed_bytes=report.compressed_bytes;
    emit_progress(done);
    return report;
}

void ArchiveWriter::order_small_files(std::vector<PendingFile>& files, CompressReport& report) const {
    if(order_strategy_.rfind("anchor-",0)==0){
        std::stable_sort(files.begin(),files.end(),[](const auto& a,const auto& b){return a.cluster<b.cluster;});
        return;
    }
    if(order_strategy_=="extension") {
        std::stable_sort(files.begin(),files.end(),[](const auto& a,const auto& b){
            return a.source.extension()<b.source.extension();
        });
        return;
    }
    if((order_strategy_!="content" && order_strategy_!="cluster") || files.size()<2)return;
    std::vector<Sketch> sketches;
    // Three short windows capture both header and body similarity, no file
    // names, format parsers or full archive scans required.
    for(const auto& f:files) {
        check_deadline(options_.deadline); check_cancel();
        const auto size=entries_[f.entry_index].size;
        const auto width=static_cast<size_t>(std::min<std::uint64_t>(size,1365));
        Bytes sample;
        std::ifstream in(f.source,std::ios::binary);
        for(auto at:{std::uint64_t(0),(size-width)/2,size-width}) {
            in.seekg(static_cast<std::streamoff>(at));
            const auto prev=sample.size();
            sample.resize(prev+width);
            if(width)in.read(reinterpret_cast<char*>(sample.data()+prev),width);
            if(!in)fail("solid order sample read failed");
        }
        sketches.push_back(sketch_block(sample));
    }
    std::vector<bool> seen(files.size(),false);
    std::vector<PendingFile> ordered; ordered.reserve(files.size());
    size_t last=0;
    for(size_t i=0;i<files.size();++i) {
        seen[last]=true; ordered.push_back(files[last]);
        size_t best=files.size(); unsigned high=0;
        for(size_t j=0;j<files.size();++j)if(!seen[j]) {
            const auto score=matching_buckets(sketches[last],sketches[j]);
            if(best==files.size() || score>high){best=j;high=score;}
        }
        last=best;
    }
    files=std::move(ordered);
    if(order_strategy_!="cluster")return;
    // A bounded DP over the content-neighbour order. Sample nearly the same
    // fraction (1/32) from each file, preserving its relative weight; scale
    // packed sample bytes back to the logical span. These are estimates only.
    // Fixed 36-byte records + real graph entry/metadata are priced explicitly.
    const GraphChain cheap=parse_chain("zstd.v1(level=3)");
    std::vector<Bytes> samples;
    std::vector<std::uint64_t> sizes{0};
    for(const auto& f:files){
        const auto n=entries_[f.entry_index].size;
        const auto width=static_cast<size_t>(std::min<std::uint64_t>(n,std::max<std::uint64_t>(16,n/96)));
        std::ifstream in(f.source,std::ios::binary);
        Bytes sample;
        for(const auto at:{std::uint64_t(0),(n-width)/2,n-width}) {
            in.seekg(static_cast<std::streamoff>(at));
            const size_t old=sample.size();sample.resize(old+width);
            in.read(reinterpret_cast<char*>(sample.data()+old),width);
            if(!in)fail("layout cost sample read failed");
        }
        samples.push_back(std::move(sample));sizes.push_back(sizes.back()+n);
    }
    const auto wire=graph_entry_bytes(cheap)+kChunkTableFixedBytes;
    auto price=[&](ByteView sample,std::uint64_t logical){
        auto y=encode_chain(cheap,sample);
        return std::min<std::uint64_t>(logical, (logical*y.data.size()+sample.size()-1)/sample.size())
            +wire+serialize_metadata(y.node_metadata).size();
    };
    const size_t count=files.size();
    const auto cap=std::max<std::uint64_t>(options_.solid_threshold,options_.solid_group_size ? options_.solid_group_size : (1u<<20));
    std::vector<std::uint64_t> dp(count+1,UINT64_MAX);
    std::vector<size_t> prev(count+1,0);
    dp[0]=0;
    // At most 12 nearby files per candidate span (1536 trial encodes).
    // The 16MiB preflight bounds total samples (<0.6MiB).
    for(size_t i=0;i<count;++i) {
        check_deadline(options_.deadline);check_cancel();
        Bytes sample;
        for(size_t j=i;j<std::min(count,i+12);++j) {
            const auto logical=sizes[j+1]-sizes[i];
            if(logical>cap && j>i)break;
            sample.insert(sample.end(),samples[j].begin(),samples[j].end());
            const auto c=price(sample,logical);
            if(dp[i]+c<dp[j+1]){dp[j+1]=dp[i]+c;prev[j+1]=i;}
        }
    }
    // Compare the DP's estimate to the uncut content-neighbour layout. This
    // prevents the finite span width (12) from forcing gratuitous boundaries.
    // The original order remains a separately measured full ACP.
    std::uint64_t uncut=0,start=0;
    Bytes sample;
    for(size_t i=0;i<count;++i){
        if(i>start && sizes[i+1]-sizes[start]>cap){
            uncut+=price(sample,sizes[i]-sizes[start]);sample.clear();start=i;
        }
        sample.insert(sample.end(),samples[i].begin(),samples[i].end());
    }
    uncut+=price(sample,sizes[count]-sizes[start]);
    report.layout_sample_base=uncut;
    report.layout_sample_dp=dp[count];
    if(dp[count]+uncut/200>=uncut)return; // require >0.5% predicted gain
    std::vector<size_t> ends;
    for(size_t n=count;n;n=prev[n]){if(prev[n]>=n)fail("invalid layout partition");ends.push_back(n);}
    report.layout_cluster_cuts=ends.size()-1;
    size_t i=0;
    uint32_t cluster=1;
    for(auto it=ends.rbegin();it!=ends.rend();++it,++cluster)
        for(;i<*it;++i)files[i].cluster=cluster;
}

void ArchiveWriter::prepare_auto_archive_layout(std::vector<PendingFile>& files,CompressReport& report) const {
    if(!options_.auto_archive_budget||files.empty())return;
    const bool layout=files.size()>16;
    const bool price_layout=layout && files.size()<=4096;
    std::set<size_t> isolate;
    // Key extraction belongs in the linear pass, not the sort comparator.
    struct Trait {fs::path extension;unsigned kind=0;uint64_t marker=0;};
    std::vector<Trait> traits(layout?entries_.size():0);
    std::set<size_t> aliases;
    std::map<std::pair<uint64_t,Sha256Digest>,size_t> complete;
    std::map<size_t,Bytes> windows,held;
    auto original=price_layout ? files : std::vector<PendingFile>{};

    for(auto& f:files){
        check_deadline(options_.deadline);check_cancel();
        std::ifstream in(f.source,std::ios::binary);
        unsigned char b[1024]{};
        if(!layout){
            // Tiny groups still retain their member offsets for container graphs.
            const size_t n=std::min<uint64_t>(16,entries_[f.entry_index].size);
            if(n<16)continue;
            if(!in.read(reinterpret_cast<char*>(b),n))fail("cannot sample solid member");
            report.budget_probe_bytes+=n;
            if(!std::memcmp(b,"SQLite format 3\0",16))isolate.insert(f.entry_index);
            continue;
        }
        const size_t n=std::min<uint64_t>(sizeof b,entries_[f.entry_index].size);
        if(!in.read(reinterpret_cast<char*>(b),n))fail("cannot sample solid member");
        report.budget_probe_bytes+=n;
        const auto id=f.entry_index;
        const auto bytes=entries_[id].size;
        auto& t=traits[id];t.extension=f.source.extension();
        const std::string_view head(reinterpret_cast<const char*>(b),n);
        const bool pages=n>=16 && !std::memcmp(b,"SQLite format 3\0",16);
        if(pages)isolate.insert(id);
        if(head.starts_with("PK\003\004"))t.kind=1;
        else if(head.starts_with("%PDF-"))t.kind=2;
        else if(head.starts_with("\377\330\377") || head.starts_with("\211PNG"))t.kind=3;
        else if(head.starts_with("MZ") || head.starts_with("\177ELF"))t.kind=4;
        else if(head.starts_with("RIFF") || (n>=8 && head.substr(4,4)=="ftyp"))t.kind=5;
        if(price_layout){
            t.marker=autolayout::marker(ByteView(b,n));
            // Do not learn a preferred layout from repeated complete inputs
            // which will disappear before submitting any compression job.
            if(bytes==n && !complete.emplace(std::make_pair(bytes,sha256(ByteView(b,n))),id).second)
                aliases.insert(id);
        }
        size_t printable=0,zero=0,braces=0,tags=0;
        for(size_t i=0;i<n;++i){
            printable+=(b[i]>=32 && b[i]<127)||b[i]==9||b[i]==10||b[i]==13;
            zero+=!b[i];braces+=b[i]=='{';tags+=b[i]=='<';
        }
        if(price_layout){
            windows.emplace(f.entry_index,Bytes(b,b+n));
            auto size=entries_[f.entry_index].size;
            if(size>n){
                auto take=std::min<uint64_t>(n,size-n);
                in.seekg(std::streamoff(size-take));
                if(!in.read(reinterpret_cast<char*>(b),take))fail("layout validation read failed");
                held.emplace(f.entry_index,Bytes(b,b+take));
                report.budget_probe_bytes+=take;
            }else held.emplace(f.entry_index,Bytes{});
        }
        f.cluster=printable*10>=9*n ? (tags>3?1:braces>3?2:3) : (zero*16>n?4:5);
    }
    if(layout){
        // One bounded signature per member. Keep similar records contiguous
        // without pairwise comparisons. A suffix only breaks ties.
        std::stable_sort(files.begin(),files.end(),[&](const auto& a,const auto& b){
            if(a.cluster!=b.cluster)return a.cluster<b.cluster;
            const auto& x=traits[a.entry_index];const auto& y=traits[b.entry_index];
            if(!price_layout && x.kind!=y.kind)return x.kind<y.kind;
            return x.extension<y.extension;
        });
        // Only separate text from binary. Avoid tiny groups for sparse subclasses.
        for(auto& f:files)f.cluster=f.cluster<=3?1:2;
#ifdef AC_WITH_ZSTD
        if(price_layout){
            // Price independently reset contexts at the same boundaries as the writer.
            // The probe is a ranking heuristic, not a bound on the final backend.
            auto price=[&](const auto& order,const auto& views){
                Bytes buf;
                uint64_t cost=0,raw=0;
                auto flush=[&]{
                    if(buf.empty())return;
                    Bytes temp(ZSTD_compressBound(buf.size()));
                    auto n=ZSTD_compress(temp.data(),temp.size(),buf.data(),buf.size(),3);
                    if(ZSTD_isError(n))fail("layout sample compression failed");
                    cost+=std::min(n,buf.size())+48;
                    buf.clear();raw=0;
                };
                unsigned last=0;
                for(const auto& f:order){
                    if(aliases.contains(f.entry_index))continue;
                    auto size=entries_[f.entry_index].size;
                    if(f.cluster!=last || raw+size>options_.solid_group_size || isolate.contains(f.entry_index))flush();
                    const auto& x=views.at(f.entry_index);
                    buf.insert(buf.end(),x.begin(),x.end());
                    last=f.cluster;raw+=size;
                    if(isolate.contains(f.entry_index))flush();
                }
                flush();return cost;
            };
            auto best=price(files,windows);
            auto validation=price(files,held);
            auto select=[&](auto& order,const char* tag){
                check_deadline(options_.deadline);check_cancel();
                auto c=price(order,windows);
                if(c+std::max<uint64_t>(64,best/100)<best){
                    // Headers alone overfit common copyright and file signatures.
                    auto v=price(order,held);
                    if(v+std::max<uint64_t>(64,validation/100)>=validation)return;
                    validation=v;
                    files.swap(order);best=c;report.budget_decision=tag;
                }
            };
            auto similar=files;
            std::stable_sort(similar.begin(),similar.end(),[&](const auto& a,const auto& b){
                if(a.cluster!=b.cluster)return a.cluster<b.cluster;
                if(a.cluster==1)return false; // preserve source context
                const auto& x=windows.at(a.entry_index);
                const auto& y=windows.at(b.entry_index);
                return std::lexicographical_compare(x.begin(),x.end(),y.begin(),y.end());
            });
            select(similar,"auto-prefix");
            // Preserve the text/binary boundary on mixed inputs: a cheaper
            // prefix estimate must not suppress a separate structured stream.
            std::map<size_t,unsigned> groups;
            for(auto& f:files)groups.emplace(f.entry_index,f.cluster);
            for(auto& f:original)f.cluster=groups.at(f.entry_index);
            std::stable_sort(original.begin(),original.end(),[](const auto& x,const auto& y){return x.cluster<y.cluster;});
            auto first_binary=std::find_if(original.begin(),original.end(),[](auto& f){return f.cluster==2;});
            std::copy_n(files.begin(),first_binary-original.begin(),original.begin());
            select(original,"auto-path");
            auto family_order=files;
            std::stable_sort(family_order.begin(),family_order.end(),[&](const auto& a,const auto& b){
                if(a.cluster!=b.cluster)return a.cluster<b.cluster;
                const auto& x=traits[a.entry_index];const auto& y=traits[b.entry_index];
                if(x.kind!=y.kind)return x.kind<y.kind;
                if(x.extension!=y.extension)return x.extension<y.extension;
                return x.marker<y.marker;
            });
            select(family_order,"auto-family");
        }
#endif
    }
    if(!isolate.empty()){
        // Keep independently addressable siblings adjacent so their literal
        // stays in the bounded history. Sparse unrelated members remain solid.
        std::uint32_t unique=1024;
        for(auto& f:files)if(isolate.contains(f.entry_index)){
            f.cluster=unique++;
        }
    }
}

CompressReport ArchiveWriter::finish() {
    if (finished_) fail("归档已经完成写入");
    if (entries_.empty()) fail("没有可压缩的条目");

    if (!options_.dynamic_model_path.empty() && !rank_model_) {
        if (!options_.mature_backend || !options_.dynamic_graph)
            fail("dynamic rank model requires enabled mature dynamic compression");
        rank_model_=load_dynamic_rank_model(path_from_utf8(options_.dynamic_model_path));
        if(!rank_model_)fail("dynamic rank model did not load");
    }
    if(!options_.explicit_graph.empty())validate_chain(options_.explicit_graph);
    if(!options_.legacy_research_writer) {
        if(imported_)fail("V9 does not support append; create a new archive");
        if(options_.chunker!=ChunkerKind::Fixed || options_.mode==CompressionMode::Dense ||
           options_.similar || options_.solid_dp || options_.mst || options_.joint ||
           options_.solid_cluster || options_.schema_groups || options_.adaptive_search ||
           options_.beam_width || options_.partition_steps || !options_.course.kind.empty() ||
           options_.course_stats_dp || !options_.block_model.empty() || !options_.second_model.empty() ||
           options_.model_turbo || !options_.graph_policy.empty() || options_.graph_online ||
           !options_.graph_plan_path.empty() || !options_.graph_payload_dir.empty() ||
           !options_.dictionary_b64.empty() || options_.auto_dict_size || !options_.auto_policy_path.empty() ||
           options_.compact_metadata || options_.auto_small_metadata || options_.stream_layout_guard ||
           !options_.solid_order_search.empty() || options_.decode_slack ||
           options_.dynamic_quality || options_.dynamic_quality_portfolio ||
           options_.dynamic_beam || options_.dynamic_deflate || options_.dynamic_factorized_full ||
           options_.dynamic_grade_marginal || options_.unified_full_guard ||
           (!options_.route_model.empty()&&options_.route_model!="unified"))
            fail("historical research options not implemented by the V9 writer");
        if(!options_.explicit_graph.empty()&&(options_.mode==CompressionMode::Store||
           options_.adaptive_zstd||!options_.dynamic_graph||!options_.dynamic_model_path.empty()||
           (options_.custom_group_member&&options_.solid_threshold)||options_.custom_group_capacity))
            fail("explicit graph conflicts with graph/backend or solid layout constraint");
        if(options_.dedup&&(!options_.block_history||options_.no_container_pool))
            fail("dedup conflicts with disabled sharing");
        return finish_unified_objects();
    }
    // Auto is a wall-budgeted user entry point, not the unrestricted audit.
    // The raw byte count is available before any block is probed or encoded.
    uint64_t auto_raw=0;
    for(const auto& e:entries_) if(e.type==EntryType::File) {
        if(e.size>UINT64_MAX-auto_raw)fail("archive raw size overflow");
        auto_raw+=e.size;
    }
    const bool budget_auto=false; // legacy explicit research writer, never an automatic route
    check_deadline(options_.deadline);
    if((options_.compact_metadata || options_.auto_small_metadata || options_.joint_small_metadata) && (!options_.mature_backend || imported_ || options_.route_model!="unified"))
        fail("compact metadata requires a new mature archive");
    if(options_.stream_layout_guard || options_.layout_search || !options_.solid_order_search.empty())return finish_order_portfolio();

    const fs::path final_path = path_from_utf8(archive_path_);

    std::error_code error;
    if (!final_path.parent_path().empty()) fs::create_directories(final_path.parent_path());
    base_reader_.reset(); // Release the old file before an in-place append on Windows.
    StagedFile stage(final_path, true);
    fs::path temporary = stage.path;
    std::unique_ptr<StagedFile> speed_stage;

    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output) fail("无法创建归档文件: " + path_to_utf8(temporary));

    auto write_archive = [&](const char* data, std::streamsize length) {
        profile::Timer timer(profile::write);
        output.write(data, length);
    };

    Bytes header(kArchiveHeaderSize, 0);
    write_archive(reinterpret_cast<const char*>(header.data()),
                 static_cast<std::streamsize>(header.size()));
    if (!output) fail("写入归档头失败");

    std::uint64_t written = kArchiveHeaderSize;
    const std::uint64_t data_offset = kArchiveHeaderSize;

    // 追加/覆盖前压缩旧块：只保留仍被清单条目（及其去重引用）使用的块，
    // 被替换文件留下的旧块不再写入新归档。
    if (imported_ || !imported_chunks_.empty()) {
        const std::size_t old_count = imported_chunks_.size();
        std::vector<char> keep(old_count, 0);
        for (const ArchiveEntry& entry : entries_) {
            if (entry.chunk_count == 0) continue;
            if (entry.first_chunk >= old_count ||
                entry.first_chunk + entry.chunk_count > old_count) {
                fail("旧归档条目的数据块范围越界");
            }
            for (std::uint32_t i = 0; i < entry.chunk_count; ++i) {
                keep[entry.first_chunk + i] = 1;
            }
        }
        bool changed = true;
        while (changed) {
            changed = false;
            for (std::size_t i = 0; i < old_count; ++i) {
                if (!keep[i]) continue;
                const ChunkInfo& chunk = imported_chunks_[i];
                if ((chunk.flags & (kChunkFlagReference | kChunkFlagDelta | kChunkFlagPatch)) == 0) continue;
                if (chunk.ref_chunk >= old_count) fail("旧归档引用下标越界");
                if (!keep[chunk.ref_chunk]) {
                    keep[chunk.ref_chunk] = 1;
                    changed = true;
                }
            }
        }

        std::vector<std::uint32_t> mapping(old_count, kNoChunk);
        std::vector<ChunkInfo> compacted;
        for (std::size_t i = 0; i < old_count; ++i) {
            if (!keep[i]) continue;
            ChunkInfo chunk = imported_chunks_[i];
            mapping[i] = static_cast<std::uint32_t>(compacted.size());
            if ((chunk.flags & (kChunkFlagReference | kChunkFlagDelta | kChunkFlagPatch)) != 0) {
                if (chunk.ref_chunk >= old_count ||
                    mapping[chunk.ref_chunk] == kNoChunk) {
                    fail("旧归档引用块未被保留");
                }
                chunk.ref_chunk = mapping[chunk.ref_chunk];
            }
            if (chunk.flags != kChunkFlagReference) {
                const std::uint64_t end =
                    chunk.data_offset + chunk.compressed_size;
                if (end > imported_data_size_) fail("旧归档块偏移越界");
                // 保留旧偏移，稍后流式复制数据。
            }
            compacted.push_back(std::move(chunk));
        }

        for (ArchiveEntry& entry : entries_) {
            if (entry.chunk_count == 0) continue;
            std::uint32_t new_first = kNoChunk;
            std::uint32_t new_count = 0;
            for (std::uint32_t i = 0; i < entry.chunk_count; ++i) {
                const std::uint32_t mapped = mapping[entry.first_chunk + i];
                if (mapped == kNoChunk) continue;
                if (new_first == kNoChunk) new_first = mapped;
                ++new_count;
            }
            if (new_first == kNoChunk) fail("旧归档条目的数据块全部丢失");
            entry.first_chunk = new_first;
            entry.chunk_count = new_count;
        }
        if (!compacted.empty()) {
            if (imported_source_path_.empty()) fail("缺少旧归档源路径");
            std::ifstream base_input(path_from_utf8(imported_source_path_),
                                     std::ios::binary);
            if (!base_input) fail("无法重新打开旧归档: " + imported_source_path_);
            for (ChunkInfo& chunk : compacted) {
                if ((chunk.flags & kChunkFlagReference) != 0) continue;
                if (chunk.compressed_size == 0) continue;
                Bytes payload(chunk.compressed_size);
                base_input.clear();
                base_input.seekg(static_cast<std::streamoff>(
                    imported_data_offset_ + chunk.data_offset));
                base_input.read(reinterpret_cast<char*>(payload.data()),
                                static_cast<std::streamsize>(payload.size()));
                if (!base_input) fail("读取旧归档数据块失败");
                chunk.data_offset = written - data_offset;
                write_archive(reinterpret_cast<const char*>(payload.data()),
                             static_cast<std::streamsize>(payload.size()));
                if (!output) fail("写入旧归档数据块失败");
                written += payload.size();
            }
        }
        imported_chunks_ = std::move(compacted);
    }

    CompressReport report;

    // ---- Part 3 cheap joint gate (opt-in): --course-joint-policy evidence ----
    // Decision unit is the archive (one input bucket). Evidence is local and
    // cheap: files that share an exact size are fully hashed (exact duplicates)
    // and sampled at 64 aligned positions (near-duplicate / version pairs).
    // Shifted anchors, adjacency-gain ordering and online backoff are not
    // modelled here; an explicit --dedup / --similar is never disabled.
    if (options_.course_joint_evidence) {
        report.joint_scanned_files = pending_files_.size();
        std::map<std::uint64_t, std::vector<std::size_t>> by_size;
        for (std::size_t i = 0; i < pending_files_.size(); ++i) {
            const auto size = entries_[pending_files_[i].entry_index].size;
            if (size >= 256 && size <= (16ull << 20)) by_size[size].push_back(i);
        }
        constexpr std::size_t kSamples = 64;
        for (auto& [size, indices] : by_size) {
            if (indices.size() < 2) continue;
            report.joint_pair_files += indices.size();
            std::vector<std::array<unsigned char, kSamples>> samples(indices.size());
            std::map<Sha256Digest, std::size_t> digest_count;
            for (std::size_t q = 0; q < indices.size(); ++q) {
                const auto& path = pending_files_[indices[q]].source;
                std::ifstream in(path, std::ios::binary);
                if (!in) fail("无法读取联合证据输入: " + path_to_utf8(path));
                Bytes data(static_cast<std::size_t>(size));
                in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size));
                if (!in || static_cast<std::size_t>(in.gcount()) != size ||
                    in.peek() != std::char_traits<char>::eof())
                    fail("联合证据输入已变化: " + path_to_utf8(path));
                ++digest_count[sha256(ByteView(data))];
                for (std::size_t k = 0; k < kSamples; ++k)
                    samples[q][k] = data[(size - 1) * static_cast<std::uint64_t>(k) / (kSamples - 1)];
            }
            for (const auto& [digest, count] : digest_count) {
                if (count > 1) {
                    ++report.joint_exact_dup_groups;
                    report.joint_exact_dup_files += count;
                }
            }
            // Near-duplicate evidence only counts files that will remain normal
            // blocks: a file pulled into a solid group is already covered there.
            std::vector<std::size_t> normal;
            for (std::size_t q = 0; q < indices.size(); ++q)
                if (options_.solid_threshold == 0 || size > options_.solid_threshold) normal.push_back(q);
            for (std::size_t a = 0; a < normal.size(); ++a)
                for (std::size_t b = a + 1; b < normal.size(); ++b) {
                    ++report.joint_same_size_pairs;
                    std::size_t matches = 0;
                    for (std::size_t k = 0; k < kSamples; ++k)
                        matches += samples[normal[a]][k] == samples[normal[b]][k];
                    if (matches * 2 >= kSamples) ++report.joint_aligned_pairs;
                }
        }
        // Related-file evidence: reuse the existing MinHash sketch (8-byte
        // shingles, bottom-128) over normal-block files only. This catches
        // shifted / size-different versions and insertion-style edits that the
        // same-size aligned sampling cannot see (e.g. a near file is base with
        // one byte prepended, so its size differs and shingles at fixed
        // offsets are misaligned). Threshold 0.4 is the first-round constant.
        {
            std::vector<fs::path> normal_paths;
            for (const PendingFile& pending : pending_files_) {
                const auto size = entries_[pending.entry_index].size;
                if (size < 256 || size > (16ull << 20)) continue;
                if (options_.solid_threshold != 0 && size <= options_.solid_threshold) continue;
                normal_paths.push_back(pending.source);
            }
            report.joint_normal_files = normal_paths.size();
            if (normal_paths.size() >= 2) {
                try {
                    ClusterOptions related_options;
                    related_options.threshold = 0.4;
                    const auto related = cluster_files(fs::path("."), normal_paths, related_options);
                    report.joint_minhash_pairs = related.total_pairs;
                    for (const auto& group : related.groups)
                        if (group.members.size() > 1) ++report.joint_minhash_groups;
                } catch (...) {
                    // Evidence is best-effort; a failed sketch falls back to the
                    // same-size aligned evidence only.
                }
            }
        }
        report.joint_dedup = report.joint_exact_dup_groups > 0;
        report.joint_similar = report.joint_aligned_pairs > 0 || report.joint_minhash_pairs > 0;
        if (report.joint_dedup) options_.dedup = true;
        if (report.joint_similar) options_.similar = true;
    }

    SearchStats stats;
    PlannerConfig compressor_config;
    compressor_config.stats = &stats;
    compressor_config.course = options_.course;
    if (!options_.course.kind.empty() && (options_.graph_online || !options_.graph_plan_path.empty() ||
        !options_.graph_payload_dir.empty() || !options_.route_model.empty() ||
        !options_.explicit_graph.empty() || options_.auto_dict_size || !options_.dictionary_b64.empty() ||
        !options_.graph_policy.empty() || !options_.block_model.empty() || !options_.second_model.empty() ||
        options_.partition_steps || options_.solid_dp || imported_))
        fail("course search cannot mix with a competing planner or append");
    if (options_.graph_online) {
        if (!CodecRegistry::instance().find("zstd.v1") || options_.chunker != ChunkerKind::Fixed ||
            options_.chunk_size > frozen8::max_block_bytes || options_.dedup || options_.similar ||
            options_.solid_threshold || options_.joint || options_.partition_steps ||
            !options_.route_model.empty() || !options_.explicit_graph.empty() ||
            !options_.graph_plan_path.empty() || !options_.graph_payload_dir.empty() ||
            !options_.dictionary_b64.empty() || options_.auto_dict_size ||
            !options_.graph_policy.empty() || options_.adaptive_zstd ||
            !options_.block_model.empty() || !options_.second_model.empty() || !imported_chunks_.empty())
            fail("graph-online requires Zstd and independent fixed blocks <= 1 MiB; cannot mix with other search/layout modes");
        compressor_config.graph_online = true;
        compressor_config.graph_online_single = options_.graph_online_single;
    }
    if (options_.course_stats_dp && (
        options_.chunker!=ChunkerKind::Fixed || options_.solid_dp || options_.partition_steps ||
        options_.graph_online || !options_.route_model.empty() || options_.no_auto_layout ||
        options_.solid_threshold>(1u<<20) || options_.solid_group_size>(1u<<20) ||
        !options_.course_dp_max_span || options_.course_dp_max_span>4096 ||
        !std::isfinite(options_.course_dp_penalty) || options_.course_dp_penalty<0))
        fail("invalid or conflicting course stats_dp layout settings");
    const bool unified=options_.route_model=="unified";
    if (options_.no_auto_layout && (!unified || options_.solid_threshold ||
        options_.partition_steps || options_.similar || options_.dedup ||
        options_.chunker != ChunkerKind::Fixed))
        fail("no-auto-layout requires unified with independent fixed blocks");
    const bool global=unified && !options_.no_auto_layout && !options_.solid_threshold && !options_.partition_steps &&
        !options_.similar && options_.chunker==ChunkerKind::Fixed;
    Layout layout;
    if (global) layout=automatic_layout();
    const bool mature_history = options_.mature_backend && options_.block_history;
    // Never let the old pre-encode heuristic create a second dependency on a
    // block that the ordered mature writer has represented as a patch.
    const bool reuse=!mature_history && (options_.route_model=="reuse" || layout.has_references);
    const bool regions=options_.route_model=="regions";
    compressor_config.route_model=(!unified && (reuse || regions)) ? "adaptive" : options_.route_model;
    compressor_config.route_goal=options_.route_goal;
    compressor_config.free_decode_tolerance_bp=options_.free_decode_tolerance_bp;
    compressor_config.mature_backend=options_.mature_backend;
    compressor_config.auto_archive_budget=options_.auto_archive_budget;
    compressor_config.archive_fast_budget_bytes=false?std::max<uint64_t>(1,auto_raw):0;
    if(false){
        auto b=std::make_shared<ArchiveThroughputBudget>();
        b->total=std::max<uint64_t>(1,auto_raw);b->many=false;
        b->members_total=pending_files_.size();
        b->started=options_.auto_archive_started==Deadline::max()?std::chrono::steady_clock::now():options_.auto_archive_started;
        b->deadline=options_.deadline;
        b->workers=static_cast<unsigned>(std::clamp(admitted_workers(options_.threads,
            (768ull<<20)+8*std::min<uint64_t>(options_.chunk_size,128ull<<20)),1,4));
        compressor_config.archive_throughput=std::move(b);
    }
    const auto throughput=compressor_config.archive_throughput;
    compressor_config.free_search_audit=options_.free_search_audit ||
        (budget_auto && options_.mode==CompressionMode::Extreme && !false && auto_raw<=(8ull<<20));
    if(options_.auto_archive_budget){
        report.budget_decision=false?"auto-throughput-fast":
            false?"auto-throughput-bulk":
            false?"auto-throughput-many-files":
            false?"auto-throughput-balanced":"auto-content-groups";
        options_.bounded_stream_payload=true;
    }
    compressor_config.dynamic_graph=options_.dynamic_graph;
    compressor_config.generic_search=options_.mature_backend;
    if(options_.dynamic_quality && (!unified || !options_.mature_backend || !options_.dynamic_graph))
        fail("experimental quality search requires enabled mature dynamic search");
    if(options_.dynamic_quality_portfolio && (!unified || !options_.mature_backend || !options_.dynamic_graph))
        fail("experimental dynamic quality portfolio requires enabled mature dynamic search");
    compressor_config.dynamic_quality=options_.dynamic_quality || options_.dynamic_quality_portfolio;
    compressor_config.dynamic_quality_portfolio=options_.dynamic_quality_portfolio;
    if(options_.dynamic_factorized_full && (!unified || !options_.mature_backend || !options_.dynamic_graph ||
       !compressor_config.dynamic_quality))
        fail("factorized full search requires enabled mature quality mode");
    compressor_config.dynamic_factorized_full=options_.dynamic_factorized_full;
    if(options_.dynamic_grade_marginal && (!unified || !options_.mature_backend || !options_.dynamic_graph ||
       !compressor_config.dynamic_quality))
        fail("sampled grade ranking requires enabled mature quality mode");
    compressor_config.dynamic_grade_marginal=options_.dynamic_grade_marginal;
    if(options_.dynamic_beam && (!unified || !options_.mature_backend || !options_.dynamic_graph))
        fail("experimental dynamic beam requires enabled mature dynamic search");
    compressor_config.dynamic_beam=options_.dynamic_beam;
    if(options_.dynamic_deflate && (!unified || !options_.mature_backend || !options_.dynamic_graph))
        fail("experimental DEFLATE transform requires enabled mature dynamic search");
    compressor_config.dynamic_deflate=options_.dynamic_deflate;
    if (!options_.dynamic_model_path.empty()) {
        if (!options_.mature_backend || !options_.dynamic_graph || !unified)
            fail("dynamic rank model requires enabled mature dynamic compression");
        compressor_config.dynamic_model=rank_model_;
    }
    compressor_config.unified_full_guard=options_.unified_full_guard;
    std::shared_ptr<RouteTraceSink> trace_sink;
    if (!options_.route_trace_path.empty() || options_.unified_stats) {
        if (options_.route_model!="unified")
            fail("--route-trace/--unified-stats 仅支持 --routes unified");
        trace_sink=std::make_shared<RouteTraceSink>();
        if (!options_.route_trace_path.empty()) {
            trace_sink->output.open(path_from_utf8(options_.route_trace_path),
                                    std::ios::binary|std::ios::trunc);
            if (!trace_sink->output) fail("无法写入路由追踪文件: "+options_.route_trace_path);
        }
        // Completion order is intentionally not a scheduling contract; the
        // sequence field records the synchronized write order only.
        compressor_config.route_trace=[trace_sink](const UnifiedTrace& trace) {
            std::lock_guard<std::mutex> lock(trace_sink->mutex);
            if (!trace.decision.starts_with("dynamic_graph:")) {
                ++trace_sink->blocks;
                trace_sink->profile_bytes+=trace.profile_bytes;
                trace_sink->probe_calls+=trace.probe_calls;
                trace_sink->probe_input_bytes+=trace.probe_input_bytes;
                trace_sink->baseline_sample_bytes+=trace.baseline_sample_bytes;
                trace_sink->baseline_validation_bytes+=trace.baseline_validation_bytes;
                if (trace.decision=="profile.high-entropy.sparse") ++trace_sink->high_entropy_sparse;
                if (trace.decision.ends_with(".full-guard")) ++trace_sink->full_guard_blocks;
                if (trace.decision.ends_with(".verified")) ++trace_sink->verified_blocks;
                else if (trace.decision.find("baseline") != std::string::npos) ++trace_sink->baseline_blocks;
                else if (trace.decision.ends_with(".no-budget")) ++trace_sink->no_budget_blocks;
            }
            auto& out=trace_sink->output;
            if (!out.is_open()) return;
            out << "{\"sequence\":" << trace_sink->sequence++
                << ",\"block_bytes\":" << trace.block_bytes
                << ",\"decision\":\"" << route_json_escape(trace.decision)
                << "\",\"profile_bytes\":" << trace.profile_bytes
                << ",\"probe_budget_bytes\":" << trace.probe_budget_bytes
                << ",\"probe_calls\":" << trace.probe_calls
                << ",\"probe_input_bytes\":" << trace.probe_input_bytes
                << ",\"baseline_sample_bytes\":" << trace.baseline_sample_bytes
                << ",\"baseline_validation_bytes\":" << trace.baseline_validation_bytes
                << ",\"trials\":[";
            for (std::size_t i=0;i<trace.trials.size();++i) {
                const auto& trial=trace.trials[i];
                if (i) out << ',';
                out << "{\"id\":" << trial.id
                    << ",\"chain\":\"" << route_json_escape(trial.chain)
                    << "\",\"sample_input\":" << trial.sample_input
                    << ",\"sample_bytes\":" << trial.sample_bytes
                    << ",\"validation_bytes\":" << trial.validation_bytes
                    << ",\"admitted\":" << (trial.admitted?"true":"false")
                    << ",\"chosen\":" << (trial.chosen?"true":"false") << '}';
            }
            out << ']';
            if (!trace.stop_reason.empty())
                out << ",\"stop_reason\":\"" << route_json_escape(trace.stop_reason) << '"';
            if (!trace.candidates.empty()) {
                out << ",\"candidates\":[";
                for (std::size_t i=0;i<trace.candidates.size();++i) {
                    const auto& candidate=trace.candidates[i];
                    if (i) out << ',';
                    out << "{\"id\":" << candidate.id
                        << ",\"chain\":\"" << route_json_escape(candidate.chain)
                        << "\",\"disposition\":\"" << route_json_escape(candidate.disposition)
                        << "\",\"reason\":\"" << route_json_escape(candidate.reason)
                        << "\",\"sample_bytes\":" << candidate.sample_bytes
                        << ",\"validation_bytes\":" << candidate.validation_bytes
                        << ",\"validation_rank\":" << candidate.validation_rank
                        << ",\"full_bytes\":" << candidate.full_bytes << '}';
                }
                out << ']';
            }
            out << "}\n";
            out.flush();
        };
    }
    if (!options_.route_model.empty() && !CodecRegistry::instance().find("zstd.v1"))
        fail("图路由需要 Zstd 组件");
    compressor_config.adaptive_zstd = options_.adaptive_zstd;
    if (options_.adaptive_zstd && !CodecRegistry::instance().find("zstd.v1"))
        fail("--adaptive-zstd 需要带 Zstd 的版本");
    compressor_config.model_turbo = options_.model_turbo;
    if (options_.model_turbo && (options_.block_model.empty() ||
        !CodecRegistry::instance().find("zstd.v1"))) fail("加速模式需要块模型和 Zstd 组件");
    compressor_config.adaptive_search = options_.adaptive_search;
    compressor_config.deadline = options_.deadline;
    compressor_config.explicit_graph = options_.explicit_graph;
    if (!options_.graph_plan_path.empty()) {
        if (!options_.explicit_graph.empty()) fail("--graph 与 --graph-plan 不能同时使用");
        compressor_config.graph_plan = load_graph_plan_file(options_.graph_plan_path);
    }
    if (!options_.graph_payload_dir.empty()) {
        if (options_.graph_plan_path.empty()) fail("--graph-payload-dir 需要 --graph-plan");
        compressor_config.graph_payload_handoffs =
            load_graph_payloads(options_.graph_payload_dir, compressor_config.graph_plan);
    }
    compressor_config.graph_policy = options_.graph_policy;
    compressor_config.decode_slack = options_.decode_slack;
    compressor_config.beam_width = options_.beam_width;
    compressor_config.level = options_.level;
    compressor_config.mode = options_.mode;
    compressor_config.dictionary_b64 = options_.dictionary_b64;
    compressor_config.auto_policy_path = options_.auto_policy_path;
    if (options_.mode != CompressionMode::Dense && compressor_config.dictionary_b64.empty() && options_.auto_dict_size == 0 &&
        !dictionaries_.empty()) {
        // append 时默认复用旧归档的第一个字典，新块与旧块共享。
        compressor_config.dictionary_b64 = base64_encode(ByteView(dictionaries_.front()));
    }

    // 自动字典：从每个输入文件头部采样，拼成最多 auto_dict_size 字节的字典。
    // 采样而不是读取整个文件，避免压缩大目录时额外 IO 与内存开销。
    if (compressor_config.dictionary_b64.empty() && options_.auto_dict_size > 0 &&
        !pending_files_.empty()) {
        const std::size_t limit =
            std::min<std::size_t>(options_.auto_dict_size, 32000);
        const std::size_t quota =
            std::max<std::size_t>(512, limit / std::max<std::size_t>(1, pending_files_.size()));
        Bytes dictionary;
        dictionary.reserve(limit);
#ifdef AC_WITH_ZSTD
        // Sample across the directory, not only the first few files. The
        // generated dictionary is serialized once and shared by solid groups.
        if (options_.model_turbo && limit >= 1024 && pending_files_.size() >= 16) {
            Bytes samples;
            std::vector<std::size_t> sizes;
            const auto count = std::min<std::size_t>(1024, pending_files_.size());
            for (std::size_t i = 0; i < count; ++i) {
                check_deadline(options_.deadline);
                const auto& pending = pending_files_[i * pending_files_.size() / count];
                std::ifstream file(pending.source, std::ios::binary);
                char buffer[4096];
                file.read(buffer, sizeof(buffer));
                if (file.gcount() < 64) continue;
                sizes.push_back(static_cast<std::size_t>(file.gcount()));
                samples.insert(samples.end(), buffer, buffer + file.gcount());
            }
            if (sizes.size() >= 16 && samples.size() >= limit * 8) {
                dictionary.resize(limit);
                auto size = ZDICT_trainFromBuffer(dictionary.data(), limit, samples.data(),
                    sizes.data(), static_cast<unsigned>(sizes.size()));
                if (ZDICT_isError(size)) dictionary.clear();
                else dictionary.resize(size);
            }
        }
#endif
        if (dictionary.empty()) for (const PendingFile& pending : pending_files_) {
            if (dictionary.size() >= limit) break;
            std::ifstream input(pending.source, std::ios::binary);
            if (!input) continue;
            const std::size_t want = std::min(quota, limit - dictionary.size());
            Bytes sample(want);
            input.read(reinterpret_cast<char*>(sample.data()),
                       static_cast<std::streamsize>(sample.size()));
            const std::streamsize got = input.gcount();
            if (got > 0) {
                sample.resize(static_cast<std::size_t>(got));
                dictionary.insert(dictionary.end(), sample.begin(), sample.end());
            }
        }
        if (!dictionary.empty()) {
            compressor_config.dictionary_b64 = base64_encode(ByteView(dictionary));
            report.dictionary_bytes = dictionary.size();
        }
    }

    // A solid group may be the only dictionary consumer. Require one group
    // to recover the table cost. Otherwise amortize over the input files.
    if (options_.model_turbo && options_.auto_dict_size && report.dictionary_bytes) {
        const auto count = options_.solid_threshold ? 1u : std::max<std::size_t>(1, pending_files_.size());
        compressor_config.dictionary_charge = (report.dictionary_bytes + 64 + count - 1) / count;
    }
    // Compressed container files (ZIP/Office packages) keep the conservative
    // calibrated high-entropy gate. Other files use the original sparse fast
    // path selected by the planner. This context is encoder-only.
    PlannerConfig conservative_config=compressor_config;
    conservative_config.unified_conservative=true;
    compressor_config.unified_conservative=false;
    // Cross-block winner reuse is an ordered-encoder hint.  Keep it out of
    // parallel writers: the same archive must not depend on task order.
    const bool generic_cross_block = options_.threads <= 1 &&
        compressor_config.mature_backend && compressor_config.dynamic_graph &&
        compressor_config.generic_search;
    compressor_config.generic_cross_block = generic_cross_block;
    conservative_config.generic_cross_block = generic_cross_block;
    BlockCompressor compressor(compressor_config, options_.block_model, options_.model_speed, options_.model_memory,
                               options_.second_model);
    BlockCompressor conservative_compressor(conservative_config, options_.block_model,
                                            options_.model_speed, options_.model_memory,
                                            options_.second_model);
    std::unique_ptr<BlockCompressor> budget_floor;
    if(!budget_floor_members_.empty()){
        auto cfg=conservative_config;
        cfg.dynamic_graph=false;cfg.generic_cross_block=false;
        budget_floor=std::make_unique<BlockCompressor>(cfg,options_.block_model,options_.model_speed,options_.model_memory,options_.second_model);
    }
    if (report.dictionary_bytes == 0 && !compressor_config.dictionary_b64.empty()) {
        report.dictionary_bytes = base64_decode(compressor_config.dictionary_b64).size();
    }
    report.entries = entries_.size();
    for (const ArchiveEntry& entry : entries_) {
        if (entry.type == EntryType::File) {
            ++report.files;
            report.raw_bytes += entry.size;
        } else {
            ++report.directories;
        }
    }

    std::vector<ChunkInfo> chunks = std::move(imported_chunks_);
    // Never change planning/history costs in flight. Keep a bounded set of optional
    // fast payloads; missing, oversized or inapplicable alternatives mean strict.
    std::map<std::size_t,std::shared_ptr<BlockCompressResult>> free_alternatives;
    std::uint64_t free_alt_retained=0;
    auto remember_fast = [&](std::size_t id,const ChunkInfo& c,const std::shared_ptr<BlockCompressResult>& a){
        if(imported_ || !options_.free_decode_tolerance_bp || c.flags || !a || a->chain.empty()
           || free_alternatives.size()>=2048) return;
        for(const auto& n:a->chain)if(n.params.values().count("dict"))return;
        const std::uint64_t bytes=a->payload.capacity()+serialize_metadata(a->metadata).size()+graph_entry_bytes(a->chain)+256;
        constexpr std::uint64_t cap=64ull<<20;
        if(bytes>cap-free_alt_retained)return;
        if(free_alternatives.emplace(id,a).second)free_alt_retained+=bytes;
    };
    for (const ChunkInfo& chunk : chunks) {
        if ((chunk.flags & kChunkFlagReference) != 0) {
            ++report.dedup_chunks;
            if (chunk.ref_chunk < chunks.size()) {
                report.dedup_saved_bytes += chunks[chunk.ref_chunk].compressed_size;
            }
        } else {
            ++report.unique_chunks;
            report.chunks_per_graph[chunk.graph_id]++;
            report.bytes_per_graph[chunk.graph_id] += chunk.compressed_size;
        }
    }

    ArchiveProgress progress;
    progress.stage = "scan";
    progress.total_bytes = report.raw_bytes;
    progress.files_total = report.files;
    emit_progress(progress);

    std::uint64_t processed_bytes = 0;
    std::uint64_t files_done = 0;
    std::set<std::size_t> pooled_entries;
    size_t pool_first_frame=chunks.size(), pool_frame_end=pool_first_frame;
    std::unique_ptr<StagedFile> pool_control;
    std::optional<CompressReport> pool_control_report;
#ifdef AC_WITH_ZSTD
    // Compete only in the actual automatic mature archive path. Explicit
    // independent layouts/graphs, ordinary routes and audit are untouched.
    if(options_.no_container_pool)report.container_pool_reason="disabled";
    else if(options_.container_pool_custom_layout)report.container_pool_reason="custom-layout";
    else if(!budget_auto||!unified||!options_.mature_backend||!options_.dynamic_graph||imported_)
        report.container_pool_reason="non-auto-mature-route";
    else if(options_.no_auto_layout)report.container_pool_reason="independent-layout";
    else if(false||false)report.container_pool_reason="fast-or-many-files";
    else if(pending_files_.size()<2)report.container_pool_reason="fewer-than-two-files";
    else if(auto_raw>container_pool::max_cohort)report.container_pool_reason="archive-cohort-limit";
    else if(!container_pool::ample(options_.deadline,auto_raw*3))report.container_pool_reason="initial-budget";
    else if(!valid_container_paths(entries_))report.container_pool_reason="unsupported-paths";
    else {
        container_pool::Audit audit;
        std::vector<container_pool::Source> candidates;
        candidates.reserve(pending_files_.size());
        for(const auto& f:pending_files_)candidates.push_back({f.entry_index,f.source,entries_[f.entry_index].size});
        StagedFile trial(final_path);
        std::optional<container_pool::Result> pooled;
        try{
            pooled=container_pool::build(candidates,trial.path,auto_raw,options_.deadline,[&]{
                check_deadline(options_.deadline);check_cancel();
            },audit);
        }catch(const container_pool::Refused&){audit.reason="frame-limit";}
        report.container_pool_reason=audit.reason;
        report.container_pool_probe=std::move(audit.values);
        // Small cohorts can afford an actual same-options whole-archive floor.
        // Never repeat this on the GB-scale workloads the throughput path protects.
        if(pooled && auto_raw<=(16u<<20) && pending_files_.size()<=64 && options_.route_trace_path.empty()){
            if(options_.deadline!=Deadline::max() && options_.deadline-std::chrono::steady_clock::now()<std::chrono::seconds(30)){
                pooled.reset();report.container_pool_reason="small-control-budget";
            }
            else {
                pool_control=std::make_unique<StagedFile>(final_path);
                auto cfg=options_;cfg.no_container_pool=true;
                ArchiveWriter child(path_to_utf8(pool_control->path),cfg);
                child.entries_=entries_;child.pending_files_=pending_files_;child.archive_paths_=archive_paths_;
                child.cancel_on_stdin_=cancel_on_stdin_;
                pool_control_report=child.finish();
                if(pooled->charge+1024>=pool_control_report->compressed_bytes){
                    // Even the measured pool wire before the rest of the
                    // manifest/inputs cannot recover its added format cost.
                    check_deadline(options_.deadline);check_cancel();
                    output.close();
                    publish_file(pool_control->path,final_path,overwrite_);
                    finished_=true;
                    auto receipt=*pool_control_report;receipt.budget_decision+="+container-control-wins";
                    receipt.container_pool_reason="full-control-wins";
                    receipt.container_pool_probe=report.container_pool_probe;
                    ArchiveProgress done;
                    done.stage="done";done.total_bytes=done.processed_bytes=receipt.raw_bytes;
                    done.files_total=done.files_done=receipt.files;done.chunks=receipt.chunks;
                    done.compressed_bytes=receipt.compressed_bytes;emit_progress(done);
                    return receipt;
                }
            }
        }
        if(pooled){
            const auto& p=*pooled;
            // No physical data or manifest mutation before the cost gate.
            if(p.frames.size()>UINT32_MAX-chunks.size() || p.recipes.size()>UINT32_MAX-chunks.size()-p.frames.size())
                fail("container pool chunk count overflow");
            const uint32_t base=uint32_t(chunks.size());
            const uint32_t store_id=register_graph(GraphChain{GraphNode("store.v1",{})});
            const uint32_t zstd_id=register_graph(GraphChain{GraphNode("zstd.v1",{{"level","3"}})});
            std::ifstream input(trial.path,std::ios::binary);
            Bytes transfer(1u<<20);
            for(const auto& f:p.frames){
                check_deadline(options_.deadline);check_cancel();
                ChunkInfo chunk;
                chunk.graph_id=f.zstd?zstd_id:store_id;
                chunk.raw_size=f.raw;chunk.crc32c=f.crc;chunk.compressed_size=f.compressed;
                chunk.data_offset=written-data_offset;chunk.metadata={Bytes{}};
                input.clear();input.seekg(std::streamoff(f.wire));
                for(size_t left=f.compressed;left;){
                    size_t n=std::min(left,transfer.size());
                    if(!input.read(reinterpret_cast<char*>(transfer.data()),std::streamsize(n)))fail("container pool stage copy failed");
                    write_archive(reinterpret_cast<const char*>(transfer.data()),std::streamsize(n));
                    if(!output)fail("container pool archive write failed");
                    written+=n;left-=n;
                }
                ++report.unique_chunks;report.chunks_per_graph[chunk.graph_id]++;
                report.bytes_per_graph[chunk.graph_id]+=chunk.compressed_size;
                chunks.push_back(std::move(chunk));
            }
            pool_frame_end=chunks.size();
            for(const auto& r:p.recipes){
                ArchiveEntry& e=entries_.at(r.entry);
                if(e.size!=r.size || !pooled_entries.insert(r.entry).second)fail("invalid container pool membership");
                e.first_chunk=uint32_t(chunks.size());e.chunk_count=1;e.solid_offset=0;
                ChunkInfo chunk;
                chunk.graph_id=store_id;chunk.flags=kChunkFlagContainerRecipe;
                chunk.raw_size=r.size;chunk.crc32c=r.crc;
                for(auto part:r.refs)chunk.container_recipe.push_back({base+part.frame,part.offset,part.size});
                chunks.push_back(std::move(chunk));
                processed_bytes+=e.size;++files_done;
                if(throughput){throughput->committed.fetch_add(e.size);throughput->members_completed.fetch_add(1);}
                ArchiveProgress event;
                event.stage="compress";event.current_path=e.path;event.processed_bytes=processed_bytes;event.total_bytes=report.raw_bytes;
                event.files_done=files_done;event.files_total=report.files;event.chunks=chunks.size();emit_progress(event);
            }
            report.container_pool_files=p.recipes.size();report.container_pool_frames=p.frames.size();
            report.container_pool_raw=p.raw;report.container_pool_duplicates=p.duplicates;
            report.container_pool_duplicate_count=p.duplicate_count;
            report.container_pool_charge=p.charge;report.container_pool_direct_charge=p.baseline;
            report.container_pool_reason="selected";
            report.budget_decision+="+container-member-pool";
        }
    }
#endif

    // 去重索引：块 SHA-256 + 原始长度 -> 首个（规范）块下标。
    struct DedupKey {
        Sha256Digest digest;
        std::uint32_t size = 0;
        bool operator<(const DedupKey& other) const {
            if (digest != other.digest) return digest < other.digest;
            return size < other.size;
        }
    };
    std::map<DedupKey, std::uint32_t> dedup_index;
    // Retain only literals. Delta chains would amplify random access cost.
    struct Candidate { std::uint32_t index; Bytes bytes; Sketch sketch; };
    std::deque<Candidate> recent;
    const bool sparse=options_.similar && options_.route_model=="adaptive";
    SparseBases bases;
    std::size_t retained = 0;
    constexpr std::size_t budget = 128u << 20;
    // Paired minhash bands. Deque references remain stable until pop_front.
    std::unordered_map<std::uint64_t, std::vector<const Candidate*>> bands;
    auto visit_bands = [](const Sketch& sketch, auto visit) {
        for (unsigned i = 0; i < 32; i += 2) {
            if (sketch[i] == UINT32_MAX || sketch[i+1] == UINT32_MAX) continue;
            visit((std::uint64_t(i/2) << 54) | (std::uint64_t(sketch[i]) << 27) | sketch[i+1]);
        }
    };

    ChunkerOptions chunker_options;
    chunker_options.kind = options_.chunker;
    chunker_options.chunk_size = options_.chunk_size;
    if(options_.course_stats_dp) chunker_options.chunk_size=std::min<std::uint64_t>(chunker_options.chunk_size,1u<<20);
    chunker_options = normalize_chunker_options(chunker_options);

    const int allowed=options_.mature_backend
        ? admitted_workers(options_.threads,(768ull<<20)+8*std::min<uint64_t>(chunker_options.chunk_size,128ull<<20))
        : options_.threads;
    const bool parallel = allowed > 1 && !options_.similar;
    const std::size_t worker_count =
        parallel ? static_cast<std::size_t>(std::clamp(allowed, 2, 32)) : 0;
    std::unique_ptr<ThreadPool> pool;
    if (parallel) pool = std::make_unique<ThreadPool>(worker_count);
    // Queue by submitted bytes as well as worker count. Small blocks must not
    // idle 9–32 workers behind a fixed 8-job history cap. The ordered writer
    // still owns graph registration and reference decisions. Input retention
    // is counted once even when the history writer takes that same buffer.
    const std::size_t max_in_flight = worker_count * 2;
    struct RawQueueBudget {
        std::deque<std::pair<std::size_t,std::size_t>> charges;
        std::size_t raw=0, history=0, peak_raw=0, peak_history=0, peak_jobs=0;
        std::size_t history_ceiling=32u<<20;
        bool fits(std::size_t n,std::size_t h) const {
            return n<=(128u<<20)-raw && h<=history_ceiling-history;
        }
        void push(std::size_t n,std::size_t h) {
            charges.emplace_back(n,h);
            raw+=n; history+=h;
            peak_raw=std::max(peak_raw,raw); peak_history=std::max(peak_history,history);
            peak_jobs=std::max(peak_jobs,charges.size());
        }
        void pop() {
            raw-=charges.front().first; history-=charges.front().second;
            charges.pop_front();
        }
    } solid_budget, normal_budget;
    // --archive-budget auto keeps at most four raw 32 MiB frames in flight.
    // The queue accounting must allow all solid and normal jobs admitted by
    // that raw cap instead of serializing the directory behind one 32 MiB
    // history ceiling.  This changes only scheduling, never compressed bytes.
    if (pool && mature_history && options_.auto_archive_budget &&
        chunker_options.kind==ChunkerKind::Fixed && chunker_options.chunk_size==(32u<<20)) {
        const std::size_t ceiling=std::min<std::size_t>(worker_count,4)*(32u<<20);
        solid_budget.history_ceiling=ceiling;
        normal_budget.history_ceiling=ceiling;
    }
    bool multiple_chunks_possible = true; // finalized after layout, before workers start
    const char* vh_env=std::getenv("ACP_VERIFIED_HISTORY");
    const bool verified_history_on=mature_history && (options_.auto_archive_budget ||
        (vh_env && std::strcmp(vh_env,"1")==0));
    const size_t history_cap=options_.auto_archive_budget?(64u<<20):
        (options_.bounded_stream_payload?(4u<<20):(16u<<20));
    const size_t history_limit=options_.auto_archive_budget?(32u<<20):(4u<<20);
    auto eligible = [mature_history,verified_history_on,history_limit,&multiple_chunks_possible](std::size_t n) {
        return mature_history && multiple_chunks_possible && n >= (verified_history_on ? 1024u : 4096u) && n <= history_limit;
    };

    // V3 固实分组：把不超过 solid_threshold 的文件拼成最多 1 MB 的缓冲，
    // 作为单个块压缩；条目记录组内偏移，解压时按偏移切片。
    struct SolidGroup {
        Bytes raw;
        uint64_t planned_bytes=0;
        BlockCompressResult cached;
        std::vector<std::pair<std::size_t, std::uint64_t>> members;
    };
    std::vector<SolidGroup> solid_groups;
    std::vector<PendingFile> normal_files;
    std::vector<PendingFile> small_files;
    if (global) {
        for (auto pending:pending_files_) {
            pending.cluster=layout.groups[pending.entry_index];
            if (pending.cluster) small_files.push_back(pending);
            else normal_files.push_back(pending);
        }
        std::stable_sort(small_files.begin(),small_files.end(),
                         [](const auto& a,const auto& b){return a.cluster<b.cluster;});
        if (reuse) {
            // Keep version neighbours within the bounded history window.
            std::stable_sort(normal_files.begin(),normal_files.end(),[&](const auto& a,const auto& b) {
                return entries_[a.entry_index].size<entries_[b.entry_index].size;
            });
        }
    } else if (options_.solid_threshold > 0) {
        for (const PendingFile& pending : pending_files_) {
            const ArchiveEntry& entry = entries_[pending.entry_index];
            if (entry.size == 0 || entry.size > options_.solid_threshold ||
                (order_strategy_.rfind("anchor-",0)==0 && !pending.cluster)) {
                normal_files.push_back(pending);
            } else {
                small_files.push_back(pending);
            }
        }
    } else {
        normal_files = pending_files_;
    }

    if(!pooled_entries.empty()){
        std::erase_if(small_files,[&](const auto& f){return pooled_entries.contains(f.entry_index);});
        std::erase_if(normal_files,[&](const auto& f){return pooled_entries.contains(f.entry_index);});
    }
    order_small_files(small_files,report);
    // Huge file counts are I/O-limited, not block-search-limited. The source
    // traversal already orders neighboring files. Avoid an extra open/read
    // per member merely for a layout candidate that cannot recover its cost.
    if(!false && !false)prepare_auto_archive_layout(small_files,report);
    if(budget_floor)std::stable_partition(small_files.begin(),small_files.end(),[&](const auto& f){return budget_floor_members_[f.entry_index]!=0;});
    auto select_solid_encoder=[&](const SolidGroup& group)->const BlockCompressor& {
        return budget_floor && !group.members.empty() && budget_floor_members_[group.members.front().first] ? *budget_floor : compressor;
    };
    if (options_.schema_groups) group_schema(small_files);
    if (options_.mst) {
        auto reorder = [&](std::vector<PendingFile>& files) {
            if (files.size() < 2) return;
            std::vector<fs::path> paths;
            for (const auto& pending : files) paths.push_back(pending.source);
            auto tree = maximum_file_tree(paths, [&] { check_deadline(options_.deadline); });
            report.mst_edges += tree.edges.size();
            auto previous = std::move(files);
            files.clear();
            files.reserve(previous.size());
            for (auto index : tree.order) files.push_back(std::move(previous[index]));
        };
        reorder(normal_files);
        reorder(small_files);
    }
    // Group related small inputs without a quadratic similarity pass.
    if ((options_.model_turbo || options_.graph_policy==":swift:" || options_.mode == CompressionMode::Dense) &&
        !options_.solid_cluster && !options_.mst && !options_.solid_dp && !options_.course_stats_dp)
        std::stable_sort(small_files.begin(), small_files.end(), [](const auto& a, const auto& b) {
            return a.source.extension() < b.source.extension();
        });
    if (options_.mode == CompressionMode::Dense && !options_.solid_cluster && !options_.mst) {
        // Keep unrelated formats out of the same adaptive history.
        for (std::size_t i = 1; i < small_files.size(); ++i) {
            const auto& prev = small_files[i-1];
            small_files[i].cluster = prev.cluster +
                (small_files[i].source.extension() != prev.source.extension());
        }
    }
    if (options_.solid_cluster && small_files.size() > 1) {
        ClusterOptions cluster_options;
        cluster_options.threshold = options_.solid_cluster_threshold;
        std::vector<fs::path> paths;
        paths.reserve(small_files.size());
        for (const PendingFile& pending : small_files) paths.push_back(pending.source);
        const ClusterResult clusters = cluster_files(fs::path("."), paths, cluster_options);
        if (clusters.files.size() == small_files.size()) {
            for (std::size_t i = 0; i < small_files.size(); ++i) {
                small_files[i].cluster = clusters.files[i].cluster;
            }
            std::stable_sort(small_files.begin(), small_files.end(),
                             [](const PendingFile& a, const PendingFile& b) {
                                 return a.cluster < b.cluster;
                             });
        }
    }

    // Plan whole-file boundaries on metadata and short samples before reading
    // any solid payload. The normal ACP writer consumes these tags once.
    if(options_.course_stats_dp && options_.course_layout_version==1 && !small_files.empty()){
        std::vector<CourseUnit> units; units.reserve(small_files.size());
        for(std::size_t k=0;k<small_files.size();++k){
            check_deadline(options_.deadline);
            const auto& f=small_files[k]; const auto size=entries_[f.entry_index].size;
            std::ifstream in(f.source,std::ios::binary); if(!in) fail("cannot open course DP input");
            std::vector<Bytes> storage; std::vector<ByteView> pieces;
            auto read_sample=[&](std::uint64_t pos,std::size_t take){
                in.seekg(static_cast<std::streamoff>(pos));
                auto& buf=storage.emplace_back(take);
                in.read(reinterpret_cast<char*>(buf.data()),static_cast<std::streamsize>(take));
                if(static_cast<std::size_t>(in.gcount())!=take) fail("course DP input changed");
            };
            if(size<=3072)read_sample(0,static_cast<std::size_t>(size));
            else {read_sample(0,1024);read_sample((size-1024)/2,1024);read_sample(size-1024,1024);}
            for(const auto& s:storage)pieces.emplace_back(s);
            auto v=course_profile(pieces,size);
            v.hard_before=k && f.cluster!=small_files[k-1].cluster;
            units.push_back(v);
        }
        const auto cap=options_.solid_group_size ? std::max(options_.solid_threshold,options_.solid_group_size) : 1u<<20;
        auto plan=course_partition(units,options_.course_dp_max_span,cap,options_.course_dp_penalty,options_.course_dp_trace,"solid");
        report.solid_spans+=plan.tested;
        std::size_t a=0;std::uint32_t gid=0;
        for(auto e:plan.ends){++gid;for(;a<e;++a)small_files[a].cluster=gid;}
    }
    // ---- layout v2 small-file group DP (Part 2) ----
    // Units are whole small files in current order; features come from the same
    // short samples as the legacy DP. Change points are adjacent 6-D SSE
    // outliers, anchors are shared 16-byte prefixes; the capacity-fill greedy
    // partition is the baseline. A DP partition is used only when its predicted
    // saving clears the margin; otherwise the greedy baseline stands.
    bool course_v2_group_clusters = false;
    if (options_.course_stats_dp && options_.course_layout_version==2 &&
        !options_.course_layout_no_group_dp && !small_files.empty()) {
        CourseLayoutV2Config cfg;
        std::vector<CourseUnit> units;
        std::vector<std::uint64_t> sizes;
        std::vector<Bytes> samples;
        units.reserve(small_files.size());
        sizes.reserve(small_files.size());
        samples.reserve(small_files.size());
        for (std::size_t k = 0; k < small_files.size(); ++k) {
            check_deadline(options_.deadline);
            const auto& f = small_files[k];
            const auto size = entries_[f.entry_index].size;
            std::ifstream in(f.source, std::ios::binary);
            if (!in) fail("cannot open course layout input");
            Bytes sample;
            constexpr std::size_t kGroupSlice = 4096;
            if (size <= kGroupSlice * 3) {
                sample.resize(static_cast<std::size_t>(size));
                in.read(reinterpret_cast<char*>(sample.data()), static_cast<std::streamsize>(sample.size()));
                if (static_cast<std::size_t>(in.gcount()) != sample.size()) fail("course layout input changed");
            } else {
                sample.reserve(kGroupSlice * 3);
                for (std::uint64_t pos : {std::uint64_t(0), (size - kGroupSlice) / 2, size - kGroupSlice}) {
                    in.clear();
                    in.seekg(static_cast<std::streamoff>(pos));
                    Bytes piece(kGroupSlice);
                    in.read(reinterpret_cast<char*>(piece.data()), static_cast<std::streamsize>(piece.size()));
                    if (static_cast<std::size_t>(in.gcount()) != piece.size()) fail("course layout input changed");
                    sample.insert(sample.end(), piece.begin(), piece.end());
                }
            }
            // Mirror the legacy per-piece profiling so lag pairs never cross a
            // discontinuous head/middle/tail jump.
            std::vector<ByteView> pieces;
            if (size <= kGroupSlice * 3) pieces.push_back(ByteView(sample));
            else for (std::size_t p = 0; p + kGroupSlice <= sample.size(); p += kGroupSlice)
                pieces.push_back(ByteView(sample).subspan(p, kGroupSlice));
            units.push_back(course_profile(pieces, size));
            sizes.push_back(size);
            samples.push_back(std::move(sample));
        }
        const auto change = course_layout_v2_change_points(units, cfg.changeThreshold);
        const auto anchors = course_layout_v2_group_anchors(samples);
        const std::uint64_t cap = options_.solid_group_size > 0
            ? std::max<std::uint64_t>(options_.solid_threshold, options_.solid_group_size)
            : std::max<std::uint64_t>(options_.solid_threshold, 1u << 20);
        std::vector<std::size_t> baseline;
        {
            std::uint64_t used = 0;
            for (std::size_t k = 0; k < sizes.size(); ++k) {
                if (used && used + sizes[k] > cap) { baseline.push_back(k); used = 0; }
                used += sizes[k];
            }
            baseline.push_back(sizes.size());
        }
        std::vector<std::vector<double>> rate;
        std::vector<double> fixed;
        course_layout_v2_measure(samples, rate, fixed, options_.course);
        auto res = course_layout_v2_solve(sizes, rate, fixed, change, anchors, baseline, cap, cfg);
        if (res.adopted) {
            const std::uint64_t measured_base = course_layout_v2_sample_cost(samples, baseline, options_.course);
            const std::uint64_t measured_cand = course_layout_v2_sample_cost(samples, res.ends, options_.course);
            const std::uint64_t verify_margin = std::max<std::uint64_t>(32, measured_base / 500);
            if (!(measured_cand + verify_margin < measured_base)) {
                res.adopted = false;
                res.ends = baseline;
                ++report.layout_v2_verify_rejected;
            }
        }
        if (std::getenv("AC_LAYOUT_V2_DEBUG")) {
            std::fprintf(stderr, "[layout-v2 group] files=%zu change=%zu anchors=%zu base=%.0f best=%.0f adopted=%d baseline_ends=",
                         sizes.size(), res.change_points, res.anchors, res.baseline_cost, res.best_cost,
                         int(res.adopted));
            for (std::size_t e : baseline) std::fprintf(stderr, "%zu,", e);
            std::fprintf(stderr, " chosen=");
            for (std::size_t e : res.ends) std::fprintf(stderr, "%zu,", e);
            std::fprintf(stderr, "\n");
        }
        ++report.layout_v2_group_runs;
        report.layout_v2_change_points += res.change_points;
        report.layout_v2_anchors += res.anchors;
        if (res.adopted) {
            ++report.layout_v2_group_adopted;
            report.layout_v2_predicted_saving +=
                static_cast<std::int64_t>(std::llround(res.baseline_cost - res.best_cost));
            std::size_t a = 0;
            std::uint32_t gid = 0;
            for (std::size_t e : res.ends) {
                ++gid;
                for (; a < e; ++a) small_files[a].cluster = gid;
            }
            course_v2_group_clusters = true;
        }
    }

    std::vector<std::pair<std::size_t, std::size_t>> solid_duplicates;
    if (!small_files.empty()) {
        const std::uint64_t group_limit = global ? std::min<uint64_t>(options_.chunk_size,1u<<20) :
            options_.solid_group_size > 0
                ? std::max<std::uint64_t>(options_.solid_threshold,
                                          options_.solid_group_size)
                : std::max<std::uint64_t>(options_.solid_threshold, 1u << 20);
        struct SolidKey {
            Sha256Digest digest;
            std::uint64_t size = 0;
            bool operator<(const SolidKey& other) const {
                if (digest != other.digest) return digest < other.digest;
                return size < other.size;
            }
        };
        std::map<SolidKey, std::size_t> solid_dedup;
        SolidGroup current;
        std::uint32_t current_cluster = 0;
        auto flush_group = [&]() {
            if (!current.members.empty()) {
                solid_groups.push_back(std::move(current));
                current = SolidGroup{};
            }
        };
        for (const PendingFile& pending : small_files) {
            check_deadline(options_.deadline);
            const ArchiveEntry& entry = entries_[pending.entry_index];
            // v2 treats cluster tags as ordering hints only ("软聚类"): they
            // must not create a hard group boundary. The exception is a group
            // partition produced by the v2 DP itself (course_v2_group_clusters),
            // whose boundaries came from the change-point/anchor model.
            if(budget_floor && !current.members.empty() &&
               budget_floor_members_[pending.entry_index]!=budget_floor_members_[current.members.front().first])
                flush_group(); // a protected text/record stream must never inherit a media floor
            if (!options_.solid_dp && !current.members.empty() &&
                pending.cluster != current_cluster &&
                (options_.auto_archive_budget || options_.course_layout_version==1 || course_v2_group_clusters)) {
                flush_group();
            }
            current_cluster = pending.cluster;
            if(options_.bounded_stream_payload){
                // Keep only member IDs/offsets in the plan. Read one group when
                // the ordered writer reaches it, rather than buffering the directory.
                if(current.planned_bytes && current.planned_bytes+entry.size>group_limit)flush_group();
                current.members.emplace_back(pending.entry_index,current.planned_bytes);
                current.planned_bytes+=entry.size;
                if(current.planned_bytes>=group_limit)flush_group();
                continue;
            }
            std::ifstream input(pending.source, std::ios::binary);
            if (!input) fail("无法读取固实输入文件: " + entry.path);
            // Read directly into the solid group. Only dedup needs a scratch
            // copy, since rejecting a duplicate must not change group boundaries.
            auto flush_if_full=[&] {
                if (!options_.solid_dp && !current.raw.empty() &&
                    current.raw.size()+entry.size>group_limit) flush_group();
            };
            if (!options_.dedup) flush_if_full();
            Bytes scratch;
            auto& dest=options_.dedup ? scratch : current.raw;
            const auto start=dest.size();
            const auto size=static_cast<size_t>(entry.size);
            if (size>dest.max_size()-start) fail("固实组过大");
            dest.resize(start+size);
            input.read(reinterpret_cast<char*>(dest.data()+start),static_cast<std::streamsize>(size));
            if (!input || static_cast<size_t>(input.gcount())!=size || input.peek()!=std::char_traits<char>::eof())
                fail("读取固实输入文件失败: "+entry.path);
            if (options_.dedup) {
                const SolidKey key{sha256(ByteView(scratch)),size};
                const auto [it,added]=solid_dedup.emplace(key,pending.entry_index);
                if (!added) {
                    solid_duplicates.emplace_back(pending.entry_index,it->second);
                    continue;
                }
                flush_if_full();
                current.raw.insert(current.raw.end(),scratch.begin(),scratch.end());
            }
            current.members.emplace_back(pending.entry_index,current.raw.size()-size);
            if (!options_.solid_dp && current.raw.size() >= group_limit) flush_group();
        }
        if (options_.solid_dp && !current.members.empty()) {
            // Every file boundary is a vertex. For this fixed ordering consider
            // every feasible interval, including those spanning greedy groups.
            const auto n = current.members.size();
            std::vector<std::uint64_t> cost(n+1, UINT64_MAX);
            std::vector<std::size_t> prev(n+1);
            // A bounded cache of winning incoming edges. Reuse the *actual*
            // measured graph, including the outcome of speed tie-breaking.
            std::vector<BlockCompressResult> winners(n+1);
            size_t kept=0;
            const auto offset = [&](std::size_t i) {
                return i == n ? current.raw.size() : std::size_t(current.members[i].second);
            };
            cost[0] = 0;
            for (std::size_t j = 1; j <= n; ++j) {
                BlockCompressResult selected;
                std::vector<std::future<BlockCompressResult>> trials;
                if (options_.joint && pool) {
                    // Own the sample in each job, so exceptions cannot leave
                    // workers referencing the transient DP window.
                    for (auto i=j;i-- > 0 && j-i<=6;) {
                        if (offset(j)-offset(i)>group_limit) break;
                        Bytes slice(current.raw.begin()+offset(i),current.raw.begin()+offset(j));
                        trials.push_back(pool->submit([&compressor,slice=std::move(slice)] {
                            return compressor.compress(slice);
                        }));
                    }
                }
                for (auto i = j; i-- > 0;) {
                    // Joint mode keeps a bounded number of incoming edges.
                    // Exact --solid-dp is still available without this cap.
                    if (options_.joint && j-i>6) break;
                    const auto length = offset(j)-offset(i);
                    if (length > group_limit) break;
                    auto packed = trials.empty() ?
                        compressor.compress(ByteView(current.raw).subspan(offset(i), length)) :
                        trials.at(j-i-1).get();
                    ++report.solid_spans;
                    const auto candidate = cost[i] + 36 + packed.payload.size()
                        + serialize_metadata(packed.metadata).size();
                    if (candidate <= cost[j]) {
                        prev[j] = i;
                        cost[j] = candidate;
                        selected=std::move(packed);
                    }
                }
                const auto weight=selected.payload.size()+serialize_metadata(selected.metadata).size()
                                 +chain_key(selected.chain).size();
                if (weight <= (32u<<20)-kept) {
                    kept+=weight;
                    winners[j]=std::move(selected);
                }
                if (cost[j] == UINT64_MAX) fail("无法规划固实组");
            }
            std::vector<std::size_t> ends;
            for (auto j = n; j; j = prev[j]) ends.push_back(j);
            for (auto it = ends.rbegin(); it != ends.rend(); ++it) {
                SolidGroup group;
                group.cached=std::move(winners[*it]);
                const auto first = prev[*it];
                group.raw.assign(current.raw.begin()+offset(first), current.raw.begin()+offset(*it));
                for (auto i = first; i < *it; ++i)
                    group.members.emplace_back(current.members[i].first, offset(i)-offset(first));
                solid_groups.push_back(std::move(group));
            }
        } else flush_group();
    }

    // A single solid group, or one provably unpartitioned file that fits one
    // block, has no earlier/future base. Do not allocate/sign a useless copy.
    if (normal_files.empty() && solid_groups.size()<=1)
        multiple_chunks_possible=false;
    else if (solid_groups.empty() && normal_files.size()==1 && !regions &&
             !options_.partition_steps && !options_.course_stats_dp &&
             chunker_options.kind==ChunkerKind::Fixed) {
        const auto n=entries_[normal_files.front().entry_index].size;
        if (n<=chunker_options.chunk_size && (!global || n<(512u<<10)))
            multiple_chunks_possible=false;
    }

    // Apply history only after the best independent representation is known.
    // All decisions and dictionary updates occur on the ordered writer. Thus a
    // patch can reference only a previously emitted literal, never a future,
    // speculative, or nested patch; old ACP readers use their existing inverse.
    struct LiteralAnchor {
        std::uint32_t id, crc;
        Bytes data;
        std::array<std::uint32_t, 32> aligned;
        ReuseSignature sig;
        verified_history::Marks marks;
    };
    std::deque<LiteralAnchor> anchors;
    std::size_t anchor_bytes = 0;
    const GraphChain patch_store{GraphNode("store.v1")};
    const auto patch_key = chain_key(patch_store);
    const std::vector<Bytes> store_meta(1);
    const auto store_meta_cost = serialize_metadata(store_meta).size();
    auto consider_history = [&](ParallelChunk& out, ByteView input) {
        if (!eligible(input.size()) || out.patch_base != kNoChunk || out.exact_base != kNoChunk) return;
        const auto n = input.size();
        std::array<std::uint32_t, 32> sample{};
        for (size_t i=0;i<sample.size();++i)
            std::memcpy(&sample[i], input.data()+(n-4)*i/(sample.size()-1), 4);
        const bool large = n>=65536;
        const ReuseSignature sig = large ? reuse_signature(input.first(std::min<size_t>(n,4u<<20))) : ReuseSignature{};
        struct Hit { const LiteralAnchor* base=nullptr; unsigned score=0; };
        std::array<Hit,2> best{};
        // The reader permits exact aliases for large frames, but patch
        // targets are limited to 16 MiB. Keep larger literals as future bases.
        const bool can_patch=n<=(16u<<20);
        auto marks=verified_history_on && n<=(32u<<20) ? verified_history::sketch(input) : verified_history::Marks{};
        std::array<Hit,2> content_best{};
        for (auto it=anchors.rbegin();it!=anchors.rend();++it) {
            const auto m=it->data.size(), diff=n>m ? n-m : m-n;
            if (verified_history_on && can_patch) {
                Hit v{&*it,verified_history::evidence(it->data,it->marks,input,marks)};
                for(auto& slot:content_best) if(v.score>slot.score) std::swap(slot,v);
            }
            if (diff > n/8) continue;
            if (n==m && out.crc32c==it->crc &&
                std::memcmp(input.data(),it->data.data(),n)==0) {
                out.exact_base=it->id;
                ++report.history_exact;
                return;
            }
            if (!can_patch || n<4096 || m<4096) continue; // small opt-in blocks require exact or dispersed verified content
            unsigned aligned=0;
            for (std::size_t i=0;i<sample.size();++i) aligned+=it->aligned[i]==sample[i];
            unsigned shared=large && m>=65536 ? shared_fragments(sig,it->sig) : 0;
            if (aligned<8 && shared<12) continue;
            Hit hit{&*it, aligned*3+shared};
            for (auto& slot:best) if (hit.score>slot.score) std::swap(slot,hit);
        }
        // Both alternatives have the same fixed chunk record (including
        // ref_chunk), manifest, index and footer. Charge new store graph once;
        // deliberately give no credit for potentially avoiding a literal graph
        // as it could be required again later.
        std::uint64_t cost=out.payload.size()+serialize_metadata(out.metadata).size();
        const auto fixed=store_meta_cost+(graph_ids_.count(patch_key) ? 0 : graph_entry_bytes(patch_store));
        const auto literal_wire=cost;
        // Merge the aligned and shift-tolerant shortlists. A base nominated
        // twice gets one COPY search and both eligible terminal prices.
        auto price_patch=[&](const Hit& hit,bool aligned,bool content){
            if (!hit.base || cost<=2) return;
            ++report.history_probes;
            auto patch=make_patch(hit.base->data,input);
            const uint64_t gain=aligned?0:std::max<uint64_t>(128,n/32);
#ifdef AC_WITH_ZSTD
            if(content && patch.size()>=96){
                const GraphChain zip{GraphNode("zstd.v1",{{"level","3"}})};
                auto z=encode_chain(zip,patch);
                const auto zcost=z.data.size()+serialize_metadata(z.node_metadata).size()
                    +(graph_ids_.count(chain_key(zip))?0:graph_entry_bytes(zip));
                if(zcost<cost && zcost+gain<=literal_wire){
                    cost=zcost;out.patch_base=hit.base->id;out.chain=zip;
                    out.payload=std::move(z.data);out.metadata=std::move(z.node_metadata);
                }
            }
#else
            (void)content;
#endif
            if(patch.size()+fixed<cost && patch.size()+fixed+gain<=literal_wire){
                cost=patch.size()+fixed;out.patch_base=hit.base->id;out.chain=patch_store;
                out.metadata=store_meta;out.payload=std::move(patch);
            }
        };
        auto nominated=[](const auto& shortlist,const Hit& hit){
            return std::any_of(shortlist.begin(),shortlist.end(),[&](const Hit& x){return x.base==hit.base;});
        };
        for(const auto& hit:best)if(hit.base)price_patch(hit,true,nominated(content_best,hit));
        if(verified_history_on)
            for(const auto& hit:content_best)if(hit.base && !nominated(best,hit))price_patch(hit,false,true);
        if (out.patch_base!=kNoChunk) { ++report.history_patch; return; }
        while (anchors.size()>=64 || anchor_bytes+n>history_cap) {
            anchor_bytes-=anchors.front().data.size();
            anchors.pop_front();
        }
        // Transfer an already-owned in-flight buffer instead of making another
        // full literal copy. Synchronous solid-group buffers remain caller-owned.
        Bytes keep = input.data()==out.history_input.data() && n==out.history_input.size()
            ? std::move(out.history_input) : Bytes(input.begin(),input.end());
        anchors.push_back({static_cast<std::uint32_t>(chunks.size()),out.crc32c,
                           std::move(keep),sample,sig,std::move(marks)});
        anchor_bytes+=n;
        report.history_peak_bytes=std::max<std::uint64_t>(report.history_peak_bytes,anchor_bytes);
    };
    auto write_solid = [&](const SolidGroup& group, ParallelChunk outcome) {
        const std::uint32_t chunk_index = static_cast<std::uint32_t>(chunks.size());
        ChunkInfo chunk;
        consider_history(outcome,outcome.history_input.empty() ? ByteView(group.raw) : ByteView(outcome.history_input));
        if (outcome.exact_base!=kNoChunk) {
            const auto& orig=chunks.at(outcome.exact_base);
            chunk.graph_id=orig.graph_id;
            chunk.flags=kChunkFlagReference;
            chunk.ref_chunk=outcome.exact_base;
            chunk.raw_size=orig.raw_size;
            chunk.crc32c=orig.crc32c;
            ++report.dedup_chunks;
            report.dedup_saved_bytes+=orig.compressed_size;
        } else {
            if (outcome.patch_base!=kNoChunk) {
                chunk.flags=kChunkFlagPatch;
                chunk.ref_chunk=outcome.patch_base;
            }
            chunk.graph_id = register_graph(outcome.chain);
            chunk.data_offset = written - data_offset;
            chunk.raw_size = outcome.raw_size;
            chunk.compressed_size = static_cast<std::uint32_t>(outcome.payload.size());
            chunk.crc32c = outcome.crc32c;
            chunk.metadata = std::move(outcome.metadata);
            remember_fast(chunks.size(),chunk,outcome.free_fast);
            write_archive(reinterpret_cast<const char*>(outcome.payload.data()),
                         static_cast<std::streamsize>(outcome.payload.size()));
            if (!output) fail("写入固实压缩数据失败");
            written += outcome.payload.size();
            ++report.unique_chunks;
            report.chunks_per_graph[chunk.graph_id]++;
            report.bytes_per_graph[chunk.graph_id] += outcome.payload.size();
        }
        if(throughput){
            throughput->committed.fetch_add(chunk.raw_size);
            throughput->members_completed.fetch_add(group.members.size());
        }
        chunks.push_back(std::move(chunk));
        ++report.solid_groups;
        report.solid_files += group.members.size();
        for (const auto& member : group.members) {
            ArchiveEntry& entry = entries_[member.first];
            entry.first_chunk = chunk_index;
            entry.chunk_count = 1;
            entry.solid_offset = member.second;
            processed_bytes += entry.size;
            ++files_done;
            ArchiveProgress progress;
            progress.stage = "compress";
            progress.current_path = entry.path;
            progress.processed_bytes = processed_bytes;
            progress.total_bytes = report.raw_bytes;
            progress.files_done = files_done;
            progress.files_total = report.files;
            progress.chunks = chunks.size();
            emit_progress(progress);
        }
    };

    // Only hash lengths that recur. Drop aliases before submitting a group,
    // never after encoding. Both paths consume exactly the bytes they hashed.
    std::map<uint64_t,size_t> lengths;
    std::map<std::pair<uint64_t,Sha256Digest>,size_t> representatives;
    if(options_.auto_archive_budget && !false && !false)
        for(const auto& f:small_files)++lengths[entries_[f.entry_index].size];
    auto remove_aliases=[&](SolidGroup& group){
        if(!options_.auto_archive_budget || false || false)return;
        size_t pos=0,nkeep=0;
        for(auto [id,offset]:group.members){
            const size_t n=entries_[id].size;
            auto src=group.raw.data()+offset;
            // For a small all-text solid group repeated fragments are already
            // inexpensive and preserve context. Keep them unless shared across groups.
            const bool local_text=group.raw.size()<=(512u<<10) && solid_groups.size()==1 &&
                std::find(src,src+std::min<size_t>(n,512),uint8_t(0))==src+std::min<size_t>(n,512);
            if(lengths[n]>1 && !local_text){
                auto key=std::make_pair(uint64_t(n),sha256(ByteView(src,n)));
                auto [it,added]=representatives.emplace(key,id);
                if(!added){
                    solid_duplicates.emplace_back(id,it->second);
                    ++files_done;processed_bytes+=n;
                    continue;
                }
            }
            if(pos!=offset)std::memmove(group.raw.data()+pos,src,n);
            group.members[nkeep++]={id,pos};
            pos+=n;
        }
        group.members.resize(nkeep);group.raw.resize(pos);
        // An empty job never reaches the writer. Release capacity here,
        // including the all-duplicate directory case. Do not let a tiny
        // surviving slice pin a full 32 MiB window as a history anchor.
        if(!nkeep)Bytes().swap(group.raw);
        else if(group.raw.capacity()>pos+65536)Bytes(group.raw.begin(),group.raw.end()).swap(group.raw);
    };
    std::vector<const fs::path*> source_paths;
    if(options_.bounded_stream_payload){
        source_paths.resize(entries_.size());
        for(const auto& f:small_files)source_paths[f.entry_index]=&f.source;
    }
    auto read_solid=[&](SolidGroup& group){
        if(!options_.bounded_stream_payload)return;
        if(group.planned_bytes>(options_.auto_archive_budget?(32u<<20):(4u<<20)))fail("bounded solid frame exceeds limit");
        group.raw.resize(size_t(group.planned_bytes));
        // Different members occupy disjoint extents in the already bounded
        // output buffer. A few concurrent opens hide small-file latency without
        // creating one task per file or changing the logical archive order.
        const size_t readers=false && worker_count && group.members.size()>=64 ?
            std::min<size_t>(worker_count,8):1;
        std::atomic<bool> stop_read{false};
        auto read_range=[&](size_t first,size_t last,bool caller){
            try {
                for(size_t i=first;i<last && !stop_read.load();++i){
                    check_deadline(options_.deadline);if(caller)check_cancel();
                    const auto [id,offset]=group.members[i];
                    const auto n=entries_[id].size;
                    auto path=source_paths.at(id);
                    if(!path || offset>group.raw.size() || n>group.raw.size()-offset)fail("invalid solid member extent");
                    std::ifstream in(*path,std::ios::binary);
                    if(!in.read(reinterpret_cast<char*>(group.raw.data()+offset),std::streamsize(n)) ||
                        in.peek()!=std::char_traits<char>::eof() || in.bad())fail("bounded solid source changed");
                }
            } catch(...) {stop_read.store(true);throw;}
        };
        std::vector<std::future<void>> reads;
        for(size_t k=1;k<readers;++k) reads.push_back(std::async(std::launch::async,read_range,
            group.members.size()*k/readers,group.members.size()*(k+1)/readers,false));
        read_range(0,group.members.size()/readers,true);
        for(auto& f:reads)f.get();
        check_cancel();
    };
    if (pool && solid_groups.size() > 1) {
        std::deque<std::future<ParallelChunk>> in_flight;
        std::deque<const SolidGroup*> in_flight_groups;
        auto write_one = [&]() {
            ParallelChunk outcome = in_flight.front().get();
            in_flight.pop_front();
            const SolidGroup* group = in_flight_groups.front();
            in_flight_groups.pop_front();
            if (options_.mature_backend) solid_budget.pop();
            write_solid(*group, std::move(outcome));
        };
        for (SolidGroup& group : solid_groups) {
            // Bound memory before reading instead of after allocating the next group.
            if(options_.bounded_stream_payload && options_.mature_backend)
                while(!in_flight.empty() && !solid_budget.fits(group.planned_bytes,eligible(group.planned_bytes)?group.planned_bytes:0))write_one();
            read_solid(group);
            remove_aliases(group);
            if(group.members.empty())continue;
            const auto n=group.raw.size();
            const auto h=eligible(n)?n:0;
            if (options_.mature_backend)
                while (!in_flight.empty() && !solid_budget.fits(n,h)) write_one();
            const std::uint32_t block_id = static_cast<std::uint32_t>(chunks.size() + in_flight.size());
            Bytes raw = std::move(group.raw);
            auto encode_group =
                [encoder=&select_solid_encoder(group), members=options_.auto_archive_budget?group.members:decltype(group.members){},
                 track=h!=0, raw = std::move(raw), cached=std::move(group.cached), block_id]() mutable -> ParallelChunk {
                    ParallelChunk outcome;
                    outcome.raw_size = static_cast<std::uint32_t>(raw.size());
                    outcome.crc32c = crc32c(ByteView(raw));
                    BlockCompressResult result = cached.chain.empty() ?
                        encoder->compress_solid(ByteView(raw), block_id,members) : std::move(cached);
                    outcome.free_fast=std::move(result.free_fast);
                    outcome.chain = std::move(result.chain);
                    outcome.payload = std::move(result.payload);
                    outcome.metadata = std::move(result.metadata);
                    if (track) outcome.history_input=std::move(raw);
                    return outcome;
                };
            // A legacy oversized span remains one synchronous job rather than
            // silently changing its established boundary or exceeding the queue.
            if (options_.mature_backend && !solid_budget.fits(n,h)) {
                write_solid(group,encode_group());
            } else {
                if (options_.mature_backend) solid_budget.push(n,h);
                in_flight_groups.push_back(&group);
                in_flight.push_back(pool->submit(std::move(encode_group)));
                if (in_flight.size() >= max_in_flight) write_one();
            }
        }
        while (!in_flight.empty()) write_one();
    } else {
        for (SolidGroup& group : solid_groups) {
            read_solid(group);
            const std::uint32_t block_id = static_cast<std::uint32_t>(chunks.size());
            remove_aliases(group);
            if(group.members.empty())continue;
            BlockCompressResult result = group.cached.chain.empty() ?
                select_solid_encoder(group).compress_solid(ByteView(group.raw), block_id,group.members) : std::move(group.cached);
            ParallelChunk outcome;
            outcome.raw_size = static_cast<std::uint32_t>(group.raw.size());
            outcome.crc32c = crc32c(ByteView(group.raw));
            outcome.free_fast=std::move(result.free_fast);
            outcome.chain = std::move(result.chain);
            outcome.payload = std::move(result.payload);
            outcome.metadata = std::move(result.metadata);
            write_solid(group, std::move(outcome));
            if(options_.bounded_stream_payload)Bytes().swap(group.raw);
        }
    }

    for (const auto& [duplicate_index, representative_index] : solid_duplicates) {
        ArchiveEntry& duplicate = entries_[duplicate_index];
        const ArchiveEntry& representative = entries_[representative_index];
        duplicate.first_chunk = representative.first_chunk;
        duplicate.chunk_count = 1;
        duplicate.solid_offset = representative.solid_offset;
    }

    // Keep the ordered queue alive across file boundaries. Logical chunk
    // offsets include submitted work, even when its payload is not yet written.
    std::deque<std::future<ParallelChunk>> in_flight;
    struct HistoryFrame {
        uint32_t id,raw;
        ReuseSignature signature;
        Bytes bytes;
        bool decoded=false;
        std::shared_ptr<const Bytes> source;
    };
    std::deque<HistoryFrame> history;
    size_t history_bytes=0;
    const bool allow_transfer=unified && !options_.dedup &&
        !options_.similar && !options_.partition_steps && chunker_options.kind==ChunkerKind::Fixed;
    // The 128 MiB raw cap and 64 MiB published-anchor cap remain unchanged;
    // the per-queue history ceiling was aligned above so both solid and normal
    // directories can use the admitted workers.
    // Only the writer recycles buffers, after synchronous output completes.
    Bytes recycled;
    auto commit = [&](ParallelChunk outcome) {
        consider_history(outcome,ByteView(outcome.history_input));
        ChunkInfo chunk;
        if (outcome.exact_base!=kNoChunk) {
            const auto& original=chunks.at(outcome.exact_base);
            chunk.graph_id=original.graph_id;
            chunk.flags=kChunkFlagReference;
            chunk.ref_chunk=outcome.exact_base;
            chunk.raw_size=original.raw_size;
            chunk.crc32c=original.crc32c;
            report.dedup_saved_bytes+=original.compressed_size;
            ++report.dedup_chunks;
            if(throughput)throughput->committed.fetch_add(chunk.raw_size);
            chunks.push_back(std::move(chunk));
            return;
        }
        if (outcome.patch_base!=kNoChunk) {
            chunk.flags=kChunkFlagPatch;
            chunk.ref_chunk=outcome.patch_base;
        }
        chunk.graph_id = register_graph(outcome.chain);
        chunk.data_offset = written - data_offset;
        chunk.raw_size = outcome.raw_size;
        chunk.compressed_size = static_cast<std::uint32_t>(outcome.payload.size());
        chunk.crc32c = outcome.crc32c;
        chunk.metadata = std::move(outcome.metadata);
        remember_fast(chunks.size(),chunk,outcome.free_fast);

        write_archive(reinterpret_cast<const char*>(outcome.payload.data()),
                     static_cast<std::streamsize>(outcome.payload.size()));
        if (!output) fail("写入压缩数据失败");

        written += outcome.payload.size();
        ++report.unique_chunks;
        report.chunks_per_graph[chunk.graph_id]++;
        report.bytes_per_graph[chunk.graph_id] += outcome.payload.size();
        if (allow_transfer && (!reuse || pool) && outcome.payload.capacity()<=(5u<<20))
            recycled=std::move(outcome.payload);
        if (reuse && !pool && !chunk.flags) {
            // The main thread owns all index mutations. Publishing an older
            // result must not reinsert a frame already evicted by submission.
            for (auto it=history.rbegin();it!=history.rend();++it) {
                if (it->id<chunks.size()) break;
                if (it->id==chunks.size()) {
                    it->bytes=std::move(outcome.payload);
                    break;
                }
            }
        }
        if(throughput)throughput->committed.fetch_add(chunk.raw_size);
        chunks.push_back(std::move(chunk));
    };
    auto write_one = [&]() {
        ParallelChunk outcome = in_flight.front().get();
        in_flight.pop_front();
        if (options_.mature_backend) normal_budget.pop();
        commit(std::move(outcome));
    };

    auto find_patch = [&](ByteView block,uint32_t id,uint32_t& base,BlockCompressResult& prepared) -> Bytes {
        if (block.size()<65536 || block.size()>(4u<<20)) return {};
        const auto signature=reuse_signature(block);
        auto only_edges=[&](const HistoryFrame& h) {
            if (block.size()<384u*1024 || h.raw!=block.size() ||
                h.signature.head!=signature.head || h.signature.tail!=signature.tail) return false;
            const auto& a=signature.minima;
            const auto& b=h.signature.minima;
            for (size_t i=8;i<a.size();++i) if (a[i]==b[i]) return false;
            return std::equal(a.begin(),a.begin()+8,b.begin());
        };
        HistoryFrame* best=nullptr;
        unsigned high=2;
        for (auto it=history.rbegin();it!=history.rend();++it) {
            const size_t diff=it->raw>block.size()?it->raw-block.size():block.size()-it->raw;
            if (diff>block.size()/8) continue;
            const auto score=reuse_score(signature,it->signature);
            if (score<=high || only_edges(*it)) continue;
            if (score<6 && shared_fragments(signature,it->signature)<16) continue;
            best=&*it;
            high=score;
            if (score==13) break;
        }
        // Reordered or shifted content can cross the coarse window
        // boundaries. Bound secondary lookup independently of history size.
        if (!best) {
            unsigned common=5;
            for (size_t j=0;j<std::min<size_t>(history.size(),8);++j) {
                auto& h=history[history.size()-1-j];
                const auto score=shared_fragments(signature,h.signature);
                // Similar-sized blocks need stronger evidence: adjacent
                // pages with common vocabulary often share short minima.
                if (h.raw>=block.size()*7/8 && h.raw<=block.size()*9/8 && score<20)
                    continue;
                if (score>common && !only_edges(h)) { common=score; best=&h; }
            }
        }
        if (best) {
            ++report.lsh_candidates;
            // The worker and history share the immutable input allocation.
            // Exact matches need neither a compression cost nor a worker.
            if (best->source && high==13 && best->raw==block.size() &&
                !std::memcmp(best->source->data(),block.data(),block.size())) {
                base=best->id;
                return {};
            }
            // Wait only on a real dependency. Always consult the same frame
            // regardless of worker completion order.
            while (chunks.size()<=best->id) write_one();
            const auto& info=chunks[best->id];
            if (info.compressed_size>=info.raw_size/100 || high==13) {
                if (!best->source && !best->decoded) {
                    auto& chain=graphs_.at(info.graph_id).chain;
                    if (chain.size()!=1 || chain.front().codec!="store.v1")
                        best->bytes=decode_chain(chain,best->bytes,info.metadata);
                    if (best->bytes.size()!=info.raw_size || crc32c(best->bytes)!=info.crc32c)
                        fail("跨块复用基块校验失败");
                    best->decoded=true;
                }
                const auto& original=best->source ? *best->source : best->bytes;
                if (!best->source && high==13 && best->raw==block.size() &&
                    !std::memcmp(original.data(),block.data(),block.size())) {
                    base=best->id;
                    return {};
                }
                const auto cheap=std::min<size_t>(block.size()/8,info.compressed_size/3);
                const bool partial=shared_fragments(signature,best->signature)>=20 &&
                    best->raw>=block.size()*7/8 && best->raw<=block.size()*9/8;
                auto patch=reuse_patch(original,block,partial ? block.size()*2/3 : cheap);
                if (!patch.empty()) {
                    if (patch.size()<=cheap) {
                        base=best->id;
                        return patch;
                    }
                    // Only try a larger patch when a substantial portion
                    // was copied. Do not re-encode an accepted alternative.
                    auto alt=compressor.compress(patch);
                    uint64_t allowed=uint64_t(info.compressed_size)*block.size()*9/(10*best->raw);
                    if (alt.payload.size()+serialize_metadata(alt.metadata).size()+64<allowed) {
                        prepared=std::move(alt);
                        base=best->id;
                        return patch;
                    }
                }
            }
        }
        while (history.size()>=128 || history_bytes+block.size()>(64u<<20)) {
            history_bytes-=history.front().raw;
            history.pop_front();
        }
        history.push_back({id,uint32_t(block.size()),signature,{},false,{}});
        history_bytes+=block.size();
        report.index_peak=std::max<uint64_t>(report.index_peak,history.size());
        return {};
    };

    const bool plan_versions=options_.auto_archive_budget && mature_history && normal_files.size()>1;
    auto families=plan_versions ? autolayout::cluster(normal_files,entries_,report.budget_probe_bytes,[&]{
        check_deadline(options_.deadline);check_cancel();
    }) : std::vector<autolayout::Family>{};
    // Only retain the sparse address of the first literal per family and offset.
    // Source paths are stable from this point until finish() returns.
    std::map<std::pair<size_t,uint64_t>,autolayout::ColdFrame> cold;
    for (const PendingFile& pending : normal_files) {
        ArchiveEntry& entry = entries_[pending.entry_index];
        const bool compressed_container=!false && looks_like_zip_source(pending.source);
        const bool linked=!mature_history && (global ? layout.references[pending.entry_index] : reuse);
        const bool segment=global && !linked && !compressed_container && entry.size>=(512u<<10);
        report.linked_files+=linked;
        const BlockCompressor& active_compressor=
            (budget_floor && budget_floor_members_[pending.entry_index]) ? *budget_floor : (compressed_container ? conservative_compressor : compressor);
        entry.first_chunk = static_cast<std::uint32_t>(chunks.size() + in_flight.size());
        std::uint64_t current_file_bytes = 0;

        auto file_options = chunker_options;
        const auto family=plan_versions ? families[pending.entry_index] : autolayout::Family{};
        if (family.matched) {
            ++report.version_members;
            // A patch target may not exceed 16 MiB. Preserve the larger
            // window on unrelated files and non-recurring model shards.
            file_options.chunk_size=std::min<uint64_t>(file_options.chunk_size,16u<<20);
        }
        // Empty members emit no chunks. Do not allocate/zero a large fixed
        // or CDC window for every one; still open and read the source so
        // mutation, permission and final byte-count checks remain active.
        if (!entry.size) file_options={ChunkerKind::Fixed,1024,0,0,0};
        else if (file_options.kind == ChunkerKind::Fixed)
            file_options.chunk_size = std::min<std::uint64_t>(file_options.chunk_size,
                                                             std::max<std::uint64_t>(1024, entry.size));
        ChunkStream stream(pending.source, file_options);
        ByteView block, remaining;
        std::vector<std::size_t> lengths;
        std::vector<BlockCompressResult> planned;
        BlockCompressResult cached;
        std::size_t cursor = 0;
        auto next_block = [&]() {
            if (regions || segment || options_.course_stats_dp) {
                if (remaining.empty()) {
                    const auto bytes_left=entry.size>current_file_bytes ? entry.size-current_file_bytes : 0;
                    if (!stream.next(remaining,segment ? bytes_left : 0)) return false;
                    if (options_.course_stats_dp && options_.course_layout_version==2 &&
                        options_.course_layout_no_region_dp) {
                        // Ablation: no region DP -> baseline (no cut) per window.
                        lengths.assign(1, remaining.size());
                    } else lengths=options_.course_stats_dp ?
                        (options_.course_layout_version==2
                             // v2: change-point/anchor DP priced from unit
                             // samples; baseline (no cut) stays the default.
                             ? course_layout_v2_region_lengths(remaining, report, options_.course)
                             : course_region_lengths(remaining,options_.course_dp_max_span,options_.course_dp_penalty,
                                                     options_.course_dp_trace,pending.entry_index,current_file_bytes)) :
                        (segment ? plan_regions(remaining) : region_lengths(remaining));
                    if (lengths.size()>1) report.region_cuts+=lengths.size()-1;
                    cursor=0;
                }
                block=remaining.first(lengths.at(cursor++));
                remaining=remaining.subspan(block.size());
                return true;
            }
            if (!options_.partition_steps) {
                const auto left=options_.route_model.empty() || options_.route_model=="stride" || options_.route_model=="adaptive" || options_.route_model=="sampled" || options_.route_model=="anchors" || options_.route_model=="compact" || options_.route_model=="unified" || reuse || current_file_bytes>=entry.size ?
                    0 : entry.size-current_file_bytes;
                return stream.next(block,left);
            }
            if (remaining.empty()) {
                if (!stream.next(remaining)) return false;
                lengths = compressor.partition(remaining, options_.partition_steps, &planned);
                cursor = 0;
            }
            cached = planned.empty() ? BlockCompressResult{} : std::move(planned.at(cursor));
            block = remaining.first(lengths.at(cursor++));
            remaining = remaining.subspan(block.size());
            return true;
        };

        if (mature_history || allow_transfer || reuse || (pool && !options_.dedup)) {
            // 并行路径：主线程按文件顺序提交数据块，工作线程压缩；
            // 主线程按提交顺序取回结果并写归档，因此输出顺序完全确定。
            while (next_block()) {
                current_file_bytes += block.size();
                ArchiveProgress chunk_progress;
                chunk_progress.stage = "compress";
                chunk_progress.current_path = entry.path;
                chunk_progress.processed_bytes = processed_bytes + current_file_bytes;
                chunk_progress.total_bytes = report.raw_bytes;
                chunk_progress.files_done = files_done;
                chunk_progress.files_total = report.files;
                chunk_progress.chunks = chunks.size();
                emit_progress(chunk_progress);

                const uint32_t id=uint32_t(chunks.size()+in_flight.size());
                uint32_t base=kNoChunk;
                uint32_t crc=0;
                if(options_.auto_archive_budget && eligible(block.size())){
                    const auto offset=current_file_bytes-block.size();
                    const auto key=std::make_pair(family.root,offset);
                    auto prior=family.matched ? cold.find(key) : cold.end();
                    // Waiting is only necessary for a matching, unpublished
                    // address. Never take a dependency on a speculative result.
                    if(prior!=cold.end())
                        while(!in_flight.empty() && prior->second.chunk>=chunks.size())write_one();
                    uint32_t literal=kNoChunk;
                    ByteView candidate;
                    Bytes reread;
                    bool from_disk=false;
                    if(prior!=cold.end() && prior->second.chunk<chunks.size() &&
                       chunks[prior->second.chunk].flags==0){
                        const auto& desc=prior->second;
                        auto live=std::find_if(anchors.begin(),anchors.end(),[&](const auto& a){return a.id==desc.chunk;});
                        if(live!=anchors.end())candidate=live->data;
                        else {
                            if(desc.source)reread=desc.fetch(offset);
                            candidate=reread;from_disk=!candidate.empty();
                        }
                        if(!candidate.empty())literal=desc.chunk;
                    }
                    if(candidate.empty()){
                        // Ordinary independent files still get a zero-encode exact path.
                        for(auto it=anchors.rbegin();it!=anchors.rend();++it){
                            if(it->data.size()==block.size() &&
                               !std::memcmp(it->data.data(),block.data(),block.size())){
                                literal=it->id;candidate=it->data;break;
                            }
                        }
                    }
                    auto publish=[&](ParallelChunk ready){
                        // Preserve ordered commit even when the previous file
                        // is still in the worker queue.
                        while(!in_flight.empty())write_one();
                        if(from_disk)++report.history_cold_hits;
                        commit(std::move(ready));
                    };
                    if(literal!=kNoChunk && candidate.size()==block.size() &&
                       !std::memcmp(candidate.data(),block.data(),block.size())){
                        ParallelChunk ref;ref.exact_base=literal;
                        ++report.history_exact;publish(std::move(ref));continue;
                    }
#ifdef AC_WITH_ZSTD
                    if(literal!=kNoChunk && block.size()<=(16u<<20) &&
                       candidate.size()<=2*block.size() && block.size()<=3*candidate.size() &&
                       (autolayout::aligned(candidate,block)>=18 ||
                        (from_disk && verified_history::evidence(candidate,verified_history::sketch(candidate),
                                                                  block,verified_history::sketch(block))>=12))){
                        ++report.history_probes;
                        auto patch=make_patch(candidate,block);
                        if(patch.size()+128<block.size()/32){
                            // Only bypass the strong terminal for a dominant
                            // patch. Check the full fast reference and inverse.
                            const GraphChain zip{GraphNode("zstd.v1",{{"level","3"}})};
                            const auto bound=encode_chain(zip,block).data.size();
                            const auto fixed=store_meta_cost+(graph_ids_.count(patch_key)?0:graph_entry_bytes(patch_store));
                            ParallelChunk p;
                            size_t cost=patch.size()+fixed;
                            if(patch.size()>=96){
                                auto z=encode_chain(zip,patch);
                                const size_t wire=z.data.size()+serialize_metadata(z.node_metadata).size()+
                                    (graph_ids_.count(chain_key(zip))?0:graph_entry_bytes(zip));
                                if(wire<cost){p.chain=zip;p.payload=std::move(z.data);p.metadata=std::move(z.node_metadata);cost=wire;}
                            }
                            if(cost*4<bound){
                                auto rebuilt=apply_patch(candidate,patch,block.size());
                                if(rebuilt.size()!=block.size() || !std::equal(rebuilt.begin(),rebuilt.end(),block.begin()))
                                    fail("version patch failed inverse verification");
                                if(p.chain.empty()){p.chain=patch_store;p.payload=std::move(patch);p.metadata=store_meta;}
                                p.crc32c=crc32c(block);p.raw_size=uint32_t(block.size());p.patch_base=literal;
                                ++report.history_patch;++report.history_early_patches;
                                publish(std::move(p));continue;
                            }
                        }
                    }
#endif
                    if(family.matched && prior==cold.end() && cold.size()<8192){
                        autolayout::ColdFrame item{&pending.source,id,uint32_t(block.size()),{}};
                        // For small siblings a resident literal suffices. Save a
                        // digest only for files able to evict their own prefix.
                        if(entry.size>(32u<<20))item.digest=sha256(block);
                        else item.source=nullptr;
                        cold.emplace(key,std::move(item));
                    }
                }
                if (options_.dedup) {
                    crc=crc32c(block);
                    DedupKey key{sha256(block),uint32_t(block.size())};
                    auto [it,inserted]=dedup_index.emplace(key,id);
                    if (!inserted) {
                        while (!in_flight.empty()) write_one();
                        const auto& canonical=chunks.at(it->second);
                        if (canonical.crc32c==crc && (!mature_history || canonical.flags==0)) {
                            ChunkInfo ref;
                            ref.graph_id=canonical.graph_id;
                            ref.flags=kChunkFlagReference;
                            ref.ref_chunk=it->second;
                            ref.raw_size=canonical.raw_size;
                            ref.crc32c=crc;
                            report.dedup_saved_bytes+=canonical.compressed_size;
                            chunks.push_back(std::move(ref));
                            ++report.dedup_chunks;
                            continue;
                        }
                    }
                }
                const bool track=eligible(block.size());
                const std::size_t n=block.size(), h=track?n:0;
                if (pool && options_.mature_backend)
                    while (!in_flight.empty() && !normal_budget.fits(n,h)) write_one();
                const bool sync_oversized=pool && options_.mature_backend && !normal_budget.fits(n,h);
                // A short tail can still occupy a huge fixed input window.
                // Retaining that vector as a small anchor would defeat the raw
                // budget. Move only complete mature windows; tail uses a copy.
                const bool take=allow_transfer && !linked && (!segment || lengths.size()==1)
                    && stream.can_take_fixed()
                    && (!options_.mature_backend || n==file_options.chunk_size);
                const bool reuse_budget_literal=budget_cache_ && budget_cache_->eligible[pending.entry_index] &&
                    n==entry.size && n && n<=(4u<<20) && !linked && cached.chain.empty() &&
                    !active_compressor.config().dynamic_graph;
                const bool transfer=take && !track && !reuse_budget_literal;
                Bytes raw=linked ? find_patch(block,id,base,cached) : Bytes{};
                if (base!=kNoChunk && raw.empty()) {
                    ParallelChunk ref;
                    ref.exact_base=base;
                    if (!pool) commit(std::move(ref));
                    else {
                        if (options_.mature_backend) normal_budget.push(0,0);
                        in_flight.push_back(std::async(std::launch::deferred,
                            [base]{ParallelChunk r; r.exact_base=base; return r;}));
                        if (in_flight.size()>=max_in_flight) write_one();
                    }
                    continue;
                }
                const bool need_crc=base==kNoChunk && !options_.dedup;
                if (base!=kNoChunk && !options_.dedup) crc=crc32c(block);
                std::shared_ptr<const Bytes> source;
                if (take) {
                    // History needs the original bytes: move ownership out of the
                    // stream, encode against its immutable span, and let commit
                    // transfer this same buffer to the literal anchor if chosen.
                    // The replacement becomes a subsequent history anchor;
                    // don't retain a recycled payload's oversized capacity.
                    if (options_.mature_backend && recycled.capacity()>n+n/8+1024)
                        recycled=Bytes{};
                    raw=stream.take_fixed(std::move(recycled));
                    if (profile::enabled) ++profile::input_moves;
                } else if (pool && base==kNoChunk) {
                    if (linked && !history.empty() && history.back().id==id) {
                        // A linked block stays immutable until it leaves the history.
                        // Hand off its buffer rather than copying the entire window.
                        if (allow_transfer && !regions && block.size()==file_options.chunk_size)
                            source=std::make_shared<Bytes>(stream.take_fixed(std::move(recycled)));
                        else source=std::make_shared<Bytes>(block.begin(),block.end());
                        history.back().source=source;
                    } else raw.assign(block.begin(),block.end());
                }
                // A borrowed span is consumed synchronously only.
                ByteView borrowed=(pool || take) ? ByteView{} : block;
                auto encode=[active=&active_compressor, source=std::move(source), raw=std::move(raw), borrowed, cached=std::move(cached), block_id=id,
                             cache=budget_cache_.get(),write_cache=budget_cache_write_,reuse_budget_literal,key=pending.entry_index,
                             transfer, track, base, crc, need_crc, n=uint32_t(block.size()),
                             lane_budget=multiple_chunks_possible?1:std::clamp(allowed,1,4)]() mutable {
                    // A confirmed lone archive frame has no outer jobs to run.
                    EntropyBudget spare(lane_budget);
                    const ByteView input=source ? ByteView(*source) : raw.empty() ? borrowed : ByteView(raw);
                    ParallelChunk outcome;
                    outcome.patch_base=base;
                    outcome.raw_size=n;
                    outcome.crc32c=need_crc ? crc32c(input) : crc;
                    auto result=reuse_budget_literal && base==kNoChunk ? cache->run(key,input,*active,block_id,write_cache) :
                        transfer ? active->compress_owned(std::move(raw), block_id) :
                        cached.chain.empty() ? active->compress(input, block_id) : std::move(cached);
                    outcome.free_fast=std::move(result.free_fast);
                    outcome.chain=std::move(result.chain);
                    outcome.payload=std::move(result.payload);
                    outcome.metadata=std::move(result.metadata);
                    if (track && base==kNoChunk) {
                        if (!raw.empty()) outcome.history_input=std::move(raw);
                        else outcome.history_input.assign(input.begin(),input.end());
                    }
                    return outcome;
                };
                if (!pool || sync_oversized) commit(encode());
                else {
                    if (options_.mature_backend) normal_budget.push(n,h);
                    in_flight.push_back(pool->submit(std::move(encode)));
                    if (in_flight.size()>=max_in_flight) write_one();
                }
            }
        } else if (pool) {
            // 去重并行：SHA-256/去重判定与块序号仍在主线程串行，唯一块压缩
            // 交给线程池；主线程按块序取回并写入，引用块无需写数据。
            std::deque<std::future<ParallelChunk>> in_flight_unique;
            std::deque<std::uint32_t> in_flight_indices;

            auto write_unique = [&]() {
                ParallelChunk outcome = in_flight_unique.front().get();
                in_flight_unique.pop_front();
                const std::uint32_t index = in_flight_indices.front();
                in_flight_indices.pop_front();
                if (options_.mature_backend) normal_budget.pop();

                ChunkInfo& chunk = chunks[index];
                chunk.graph_id = register_graph(outcome.chain);
                chunk.data_offset = written - data_offset;
                chunk.compressed_size =
                    static_cast<std::uint32_t>(outcome.payload.size());
                chunk.metadata = std::move(outcome.metadata);
                remember_fast(index,chunk,outcome.free_fast);

                write_archive(reinterpret_cast<const char*>(outcome.payload.data()),
                             static_cast<std::streamsize>(outcome.payload.size()));
                if (!output) fail("写入压缩数据失败");
                written += outcome.payload.size();
                ++report.unique_chunks;
                report.chunks_per_graph[chunk.graph_id]++;
                report.bytes_per_graph[chunk.graph_id] += outcome.payload.size();
            };

            while (next_block()) {
                current_file_bytes += block.size();
                ArchiveProgress chunk_progress;
                chunk_progress.stage = "compress";
                chunk_progress.current_path = entry.path;
                chunk_progress.processed_bytes = processed_bytes + current_file_bytes;
                chunk_progress.total_bytes = report.raw_bytes;
                chunk_progress.files_done = files_done;
                chunk_progress.files_total = report.files;
                chunk_progress.chunks = chunks.size();
                emit_progress(chunk_progress);

                const std::uint32_t block_crc = crc32c(block);
                DedupKey dedup_key;
                dedup_key.digest = sha256(block);
                dedup_key.size = static_cast<std::uint32_t>(block.size());

                const auto iterator = dedup_index.find(dedup_key);
                if (iterator != dedup_index.end()) {
                    const ChunkInfo& canonical = chunks[iterator->second];
                    if (canonical.raw_size == block.size() &&
                        canonical.crc32c == block_crc) {
                        ChunkInfo chunk;
                        chunk.graph_id = canonical.graph_id;
                        chunk.flags = kChunkFlagReference;
                        chunk.ref_chunk = iterator->second;
                        chunk.raw_size = canonical.raw_size;
                        chunk.compressed_size = 0;
                        chunk.crc32c = block_crc;
                        chunks.push_back(std::move(chunk));
                        ++report.dedup_chunks;
                        continue;
                    }
                }

                const std::uint32_t index = static_cast<std::uint32_t>(chunks.size());
                ChunkInfo placeholder;
                placeholder.raw_size = static_cast<std::uint32_t>(block.size());
                placeholder.crc32c = block_crc;
                chunks.push_back(std::move(placeholder));
                dedup_index.emplace(dedup_key, index);

                const std::size_t n=block.size();
                if (options_.mature_backend)
                    while (!in_flight_unique.empty() && !normal_budget.fits(n,0)) write_unique();
                Bytes raw(block.begin(), block.end());
                auto encode_unique =
                    [&compressor, block_crc, raw = std::move(raw), cached = std::move(cached), index]() mutable -> ParallelChunk {
                        ParallelChunk outcome;
                        outcome.raw_size = static_cast<std::uint32_t>(raw.size());
                        outcome.crc32c = block_crc;
                        BlockCompressResult result = cached.chain.empty()
                            ? compressor.compress(ByteView(raw), index) : std::move(cached);
                        outcome.free_fast=std::move(result.free_fast);
                        outcome.chain = std::move(result.chain);
                        outcome.payload = std::move(result.payload);
                        outcome.metadata = std::move(result.metadata);
                        return outcome;
                    };
                in_flight_indices.push_back(index);
                if (options_.mature_backend && !normal_budget.fits(n,0)) {
                    // Preserve old CDC boundary, but an oversized block must
                    // not be submitted concurrently with any other input.
                    normal_budget.push(0,0);
                    in_flight_unique.push_back(std::async(std::launch::deferred,std::move(encode_unique)));
                    write_unique();
                    continue;
                }
                if (options_.mature_backend) normal_budget.push(n,0);
                in_flight_unique.push_back(pool->submit(std::move(encode_unique)));
                if (in_flight_unique.size() >= max_in_flight) write_unique();
            }
            while (!in_flight_unique.empty()) write_unique();
        } else {
            // 串行路径：保留去重与原有进度语义。
            while (next_block()) {
                current_file_bytes += block.size();
                ArchiveProgress chunk_progress;
                chunk_progress.stage = "compress";
                chunk_progress.current_path = entry.path;
                chunk_progress.processed_bytes = processed_bytes + current_file_bytes;
                chunk_progress.total_bytes = report.raw_bytes;
                chunk_progress.files_done = files_done;
                chunk_progress.files_total = report.files;
                chunk_progress.chunks = chunks.size();
                emit_progress(chunk_progress);

                const std::uint32_t block_crc = crc32c(block);
                bool duplicate = false;
                DedupKey dedup_key;

                if (options_.dedup) {
                    dedup_key.digest = sha256(block);
                    dedup_key.size = static_cast<std::uint32_t>(block.size());
                    const auto iterator = dedup_index.find(dedup_key);
                    if (iterator != dedup_index.end()) {
                        const ChunkInfo& canonical = chunks[iterator->second];
                        // SHA-256 已足够强，这里再用 CRC 与长度做一次一致性检查。
                        if (canonical.raw_size == block.size() && canonical.crc32c == block_crc) {
                            ChunkInfo chunk;
                            chunk.graph_id = canonical.graph_id;
                            chunk.flags = kChunkFlagReference;
                            chunk.ref_chunk = iterator->second;
                            chunk.raw_size = canonical.raw_size;
                            chunk.compressed_size = 0;
                            chunk.crc32c = block_crc;
                            report.dedup_saved_bytes += canonical.compressed_size;
                            chunks.push_back(std::move(chunk));
                            ++report.dedup_chunks;
                            duplicate = true;
                        }
                    }
                }
                if (duplicate) continue;

                ChunkInfo chunk;
                BlockCompressResult compressed;
                const std::uint32_t block_id = static_cast<std::uint32_t>(chunks.size());
                // --similar evaluates raw / delta / patch candidates but only
                // one wins. Buffer their course events and replay just the
                // adopted candidate so one block_id has one final selected.
                const bool buffer_similar_trace = options_.similar && !sparse &&
                    block.size() >= 256 && block.size() <= (16u << 20) &&
                    !options_.course.kind.empty() && static_cast<bool>(options_.course.trace);
                std::vector<CourseSearchEvent> buffered_trace;
                if (sparse && block.size()>=(64u<<10)) {
                    uint32_t ref=0;
                    auto patch=bases.probe(block,ref,report.lsh_candidates);
                    if (!patch.empty()) {
                        compressed=compressor.compress(patch, block_id);
                        chunk.flags=kChunkFlagPatch;
                        chunk.ref_chunk=ref;
                    }
                }
                if (!chunk.flags) {
                    compressed=cached.chain.empty()
                        ? (buffer_similar_trace ? compressor.compress(block, block_id, &buffered_trace)
                                                : compressor.compress(block, block_id))
                        : std::move(cached);
                    if (sparse) {
                        bases.remember(uint32_t(chunks.size()),block,compressed.payload.size());
                        report.index_peak=std::max<uint64_t>(report.index_peak,bases.size());
                    }
                }
                if (options_.similar && !sparse && block.size() >= 256 && block.size() <= (16u << 20)) {
                    const auto sketch = sketch_block(block);
                    std::vector<CourseSearchEvent> chosen_trace;
                    const Candidate* aligned = nullptr;
                    unsigned overlap = 5;
                    const Candidate* best = nullptr;
                    std::size_t high = 63;
                    std::vector<const Candidate*> hits;
                    visit_bands(sketch, [&](std::uint64_t key) {
                        auto it = bands.find(key);
                        if (it == bands.end()) return;
                        const auto& bucket = it->second;
                        hits.insert(hits.end(), bucket.rbegin(),
                            bucket.rbegin()+std::min<std::size_t>(32, bucket.size()));
                    });
                    // A local fallback covers low-diversity blocks with empty bands.
                    for (std::size_t i = 0; i < std::min<std::size_t>(8, recent.size()); ++i)
                        hits.push_back(&recent[recent.size()-1-i]);
                    std::sort(hits.begin(), hits.end(), [](auto a, auto b){return a->index < b->index;});
                    hits.erase(std::unique(hits.begin(), hits.end()), hits.end());
                    report.lsh_candidates += hits.size();
                    for (const auto* hit : hits) {
                        const auto& c = *hit;
                        auto score = matching_buckets(sketch, c.sketch);
                        if (score > overlap) {
                            aligned = &c;
                            overlap = score;
                        }
                        if (c.bytes.size() != block.size()) continue;
                        std::size_t matches = 0;
                        for (std::size_t j = 0; j < 128; ++j) {
                            const auto pos = j * block.size() / 128;
                            matches += c.bytes[pos] == block[pos];
                        }
                        if (matches > high) {
                            best = &c;
                            high = matches;
                        }
                    }
                    auto cost = [](const BlockCompressResult& r) {
                        return r.payload.size() + serialize_metadata(r.metadata).size();
                    };
                    if (best) {
                        Bytes residual(block.size());
                        for (std::size_t j = 0; j < block.size(); ++j)
                            residual[j] = block[j] ^ best->bytes[j];
                        std::vector<CourseSearchEvent> alternative_trace;
                        auto alternative = buffer_similar_trace
                            ? compressor.compress(ByteView(residual), block_id, &alternative_trace)
                            : compressor.compress(ByteView(residual), block_id);
                        if (cost(alternative) < cost(compressed)) {
                            chunk.flags = kChunkFlagDelta;
                            chunk.ref_chunk = best->index;
                            compressed = std::move(alternative);
                            chosen_trace = std::move(alternative_trace);
                        }
                    }
                    if (aligned && cost(compressed) > 8) {
                        auto patch = make_patch(aligned->bytes, block);
                        std::vector<CourseSearchEvent> alternative_trace;
                        auto alternative = buffer_similar_trace
                            ? compressor.compress(patch, block_id, &alternative_trace)
                            : compressor.compress(patch, block_id);
                        if (cost(alternative) < cost(compressed)) {
                            chunk.flags = kChunkFlagPatch;
                            chunk.ref_chunk = aligned->index;
                            compressed = std::move(alternative);
                            chosen_trace = std::move(alternative_trace);
                        }
                    }
                    if (buffer_similar_trace) {
                        const auto& emitted = chunk.flags != 0 ? chosen_trace : buffered_trace;
                        for (const auto& event : emitted) options_.course.trace(event);
                    }
                    if (chunk.flags == 0) {
                        while (recent.size() >= 32768 || retained + block.size() > budget) {
                            visit_bands(recent.front().sketch, [&](std::uint64_t key) {
                                auto it = bands.find(key);
                                auto& bucket = it->second;
                                bucket.erase(bucket.begin());
                                if (bucket.empty()) bands.erase(it);
                            });
                            retained -= recent.front().bytes.size();
                            recent.pop_front();
                        }
                        recent.push_back({static_cast<std::uint32_t>(chunks.size()),
                                          Bytes(block.begin(), block.end()), sketch});
                        retained += block.size();
                        visit_bands(sketch, [&](std::uint64_t key) { bands[key].push_back(&recent.back()); });
                        report.index_peak = std::max<std::uint64_t>(report.index_peak, recent.size());
                    }
                }
                chunk.graph_id = register_graph(compressed.chain);
                chunk.data_offset = written - data_offset;
                chunk.raw_size = static_cast<std::uint32_t>(block.size());
                chunk.compressed_size = static_cast<std::uint32_t>(compressed.payload.size());
                chunk.crc32c = block_crc;
                chunk.metadata = compressed.metadata;
                remember_fast(chunks.size(),chunk,compressed.free_fast);

                write_archive(reinterpret_cast<const char*>(compressed.payload.data()),
                             static_cast<std::streamsize>(compressed.payload.size()));
                if (!output) fail("写入压缩数据失败");

                written += compressed.payload.size();
                ++report.unique_chunks;
                report.chunks_per_graph[chunk.graph_id]++;
                report.bytes_per_graph[chunk.graph_id] += compressed.payload.size();
                if (options_.dedup) {
                    dedup_index.emplace(dedup_key, static_cast<std::uint32_t>(chunks.size()));
                }
                chunks.push_back(std::move(chunk));
            }
        }

        if (current_file_bytes!=entry.size) fail("压缩期间文件长度发生变化: "+entry.path);
        entry.chunk_count = static_cast<std::uint32_t>(chunks.size() + in_flight.size()) - entry.first_chunk;
        if(throughput)throughput->members_completed.fetch_add(1);
        processed_bytes += entry.size;
        ++files_done;
        ArchiveProgress file_progress;
        file_progress.stage = "compress";
        file_progress.current_path = entry.path;
        file_progress.processed_bytes = processed_bytes;
        file_progress.total_bytes = report.raw_bytes;
        file_progress.files_done = files_done;
        file_progress.files_total = report.files;
        file_progress.chunks = chunks.size();
        emit_progress(file_progress);
    }

    while (!in_flight.empty()) write_one();
    if (options_.mature_backend && profile::enabled)
        std::fprintf(stderr,"ARCHIVE_WORKERS requested=%d admitted=%d peak_outer_jobs=%zu\n",
                     options_.threads,allowed,pool ? pool->peak() : size_t(1));
    if (options_.mature_backend && profile::enabled)
        std::fprintf(stderr,"ARCHIVE_QUEUE_PROFILE {\"solid_jobs\":%zu,\"solid_raw\":%zu,\"solid_history\":%zu,\"normal_jobs\":%zu,\"normal_raw\":%zu,\"normal_history\":%zu}\n",
            solid_budget.peak_jobs,solid_budget.peak_raw,solid_budget.peak_history,
            normal_budget.peak_jobs,normal_budget.peak_raw,normal_budget.peak_history);
    if (options_.dedup && options_.threads > 1) {
        // 并行去重时，引用块创建时规范块可能尚未写完；这里统一回填图 ID，
        // 并统计去重节省的压缩数据。
        report.dedup_saved_bytes = 0;
        for (ChunkInfo& chunk : chunks) {
            if ((chunk.flags & kChunkFlagReference) == 0) continue;
            if (chunk.ref_chunk >= chunks.size()) fail("去重引用下标越界");
            const ChunkInfo& canonical = chunks[chunk.ref_chunk];
            chunk.graph_id = canonical.graph_id;
            chunk.raw_size = canonical.raw_size;
            chunk.crc32c = canonical.crc32c;
            report.dedup_saved_bytes += canonical.compressed_size;
        }
    }

    // 只有真正被计算图引用的字典才计入 V2 字典表；若所有块都选择了
    // 无字典候选，归档仍是 V1，报告也不应显示字典字节。
    report.dictionary_bytes = 0;
    for (const Bytes& dictionary : dictionaries_) {
        report.dictionary_bytes += dictionary.size();
    }

    std::uint64_t data_size = written - data_offset;

    ArchiveProgress finalize_progress;
    finalize_progress.stage = "finalize";
    finalize_progress.processed_bytes = report.raw_bytes;
    finalize_progress.total_bytes = report.raw_bytes;
    finalize_progress.files_done = report.files;
    finalize_progress.files_total = report.files;
    finalize_progress.chunks = chunks.size();
    emit_progress(finalize_progress);

    report.chunks = chunks.size();
    report.payload_handoffs = stats.payload_handoffs.load();
    report.graph_online = options_.graph_online;
    report.graph_online_single = options_.graph_online_single;
    report.online_proposed = stats.online_proposed.load();
    report.online_baseline = stats.online_baseline.load();
    report.online_store_fallbacks = stats.online_store_fallbacks.load();
    report.online_blocks = stats.online_blocks.load();
    report.online_full_encodes = stats.online_full_encodes.load();
    report.online_full_input_bytes = stats.online_full_input_bytes.load();
    report.online_probe_calls = stats.online_probe_calls.load();
    report.online_probe_input_bytes = stats.online_probe_input_bytes.load();
    for (const GraphInfo& graph : graphs_) {
        report.graph_names[graph.id] = chain_description(graph.chain);
    }

    auto write_section = [&](const Bytes& blob, std::uint64_t& offset, std::uint64_t& size) {
        offset = written;
        size = blob.size();
        write_archive(reinterpret_cast<const char*>(blob.data()),
                     static_cast<std::streamsize>(blob.size()));
        if (!output) fail("写入归档数据段失败");
        written += blob.size();
    };

    Bytes manifest;
    put_u32(manifest, static_cast<std::uint32_t>(entries_.size()));
    for (const ArchiveEntry& entry : entries_) {
        put_string16(manifest, entry.path);
        put_u8(manifest, static_cast<std::uint8_t>(entry.type));
        put_u8(manifest, 0);
        put_u64(manifest, entry.size);
        put_u64(manifest, entry.mtime_ms);
        put_u32(manifest, entry.first_chunk);
        put_u32(manifest, entry.chunk_count);
        put_u64(manifest, entry.solid_offset);
    }

    auto make_graph_chunk_tables = [&](const std::vector<GraphInfo>& gg,const std::vector<ChunkInfo>& cc){
    Bytes graph_table;
    if (kArchiveFormatVersion >= 2) {
        put_u32(graph_table, kDictionaryTableMagic);
        put_u32(graph_table, static_cast<std::uint32_t>(dictionaries_.size()));
        for (const Bytes& dictionary : dictionaries_) {
            put_bytes32(graph_table, ByteView(dictionary));
        }
    }
    put_u32(graph_table, static_cast<std::uint32_t>(gg.size()));
    for (const GraphInfo& graph : gg) {
        put_u32(graph_table, graph.id);
        put_u16(graph_table, static_cast<std::uint16_t>(graph.chain.size()));
        for (const GraphNode& node : graph.chain) {
            put_string16(graph_table, node.codec);
            put_u16(graph_table, static_cast<std::uint16_t>(node.params.values().size()));
            for (const auto& [name, value] : node.params.values()) {
                put_string16(graph_table, name);
                put_string16(graph_table, value);
            }
        }
    }

    Bytes chunk_table;
    put_u32(chunk_table, static_cast<std::uint32_t>(cc.size()));
    for (const ChunkInfo& chunk : cc) {
        put_u32(chunk_table, chunk.graph_id);
        put_u32(chunk_table, chunk.flags);
        put_u32(chunk_table, chunk.ref_chunk);
        put_u64(chunk_table, chunk.data_offset);
        put_u32(chunk_table, chunk.raw_size);
        put_u32(chunk_table, chunk.compressed_size);
        put_u32(chunk_table, chunk.crc32c);
        Bytes metadata;
        if(chunk.flags==kChunkFlagContainerRecipe){
            put_u32(metadata,uint32_t(chunk.container_recipe.size()));
            for(const auto& part:chunk.container_recipe){
                put_u32(metadata,part.base);put_u32(metadata,part.offset);put_u32(metadata,part.length);
            }
        }else metadata=serialize_metadata(chunk.metadata);
        put_bytes32(chunk_table, ByteView(metadata));
    }

        return std::array<Bytes,2>{std::move(graph_table),std::move(chunk_table)};
    };

    Bytes index;
    put_u32(index, 1); // 索引版本
    put_u32(index, static_cast<std::uint32_t>(entries_.size()));
    for (const ArchiveEntry& entry : entries_) {
        put_u32(index, entry.first_chunk);
        put_u32(index, entry.chunk_count);
    }

    std::uint64_t manifest_offset = 0;
    std::uint64_t manifest_size = 0;
    std::uint64_t graph_offset = 0;
    std::uint64_t graph_size = 0;
    std::uint64_t chunk_offset = 0;
    std::uint64_t chunk_size = 0;
    std::uint64_t index_offset = 0;
    std::uint64_t index_size = 0;

    // Original tables remain the canonical semantics. The v6 trial wraps
    // the four exact byte strings and compares the real aggregate physical
    // length (including every envelope). On a tie/loss we write the original
    // archive byte-for-byte with its old version and offsets.
    struct WirePlan {
        std::array<Bytes,4> table;
        uint64_t logical=0,physical=0;
        bool compact=false,joint=false;
    };
    auto price_tables=[&](const std::vector<GraphInfo>& gg,const std::vector<ChunkInfo>& cc,uint64_t payload_bytes){
        auto pair=make_graph_chunk_tables(gg,cc);
        WirePlan p;
        const std::array<ByteView,4> raw{manifest,pair[0],pair[1],index};
        for(auto x:raw)p.logical+=x.size();
        p.physical=p.logical;
        const bool automatic=options_.auto_small_metadata && entries_.size()>=8 &&
            p.logical>=256 && p.logical>=payload_bytes/16;
        bool ok=pooled_entries.empty() && (options_.compact_metadata || automatic || options_.joint_small_metadata) &&
            entries_.size()<=kCompactEntryLimit && cc.size()<=kCompactChunkLimit &&
            gg.size()<=kCompactGraphLimit && dictionaries_.size()<=kCompactDictionaryLimit &&
            p.logical<=kCompactTotalLimit;
        for(auto x:raw)if(x.empty()||x.size()>kCompactSectionLimit)ok=false;
        if(ok){
            std::array<Bytes,4> v6;uint64_t n=0;
            for(size_t i=0;i<v6.size();++i){
                check_deadline(options_.deadline);check_cancel();
                v6[i]=compact_metadata_blob(raw[i]);n+=v6[i].size();
            }
            if(n<p.physical){p.physical=n;p.compact=true;p.table=std::move(v6);}
            if(options_.joint_small_metadata && entries_.size()>=2 &&
               entries_.size()<=joint_directory::max_entries && p.logical<=joint_directory::limit){
                auto logical=joint_directory::encode(entries_,pair[0],pair[1]);
                if(!logical.empty()){
                    auto wire=compact_metadata_blob(logical);
                    if(wire.size()<p.physical){
                        p.joint=p.compact=true;p.physical=wire.size();p.table={};
                        p.table[0]=std::move(wire);
                    }
                }
            }
        }
        if(!p.compact)p.table={manifest,std::move(pair[0]),std::move(pair[1]),index};
        return p;
    };
    auto plan=price_tables(graphs_,chunks,data_size);
    const uint64_t strict_bytes=written+plan.physical+8; // fixed archive CRC section
    report.free_strict_archive_bytes=strict_bytes;
    const auto tol=std::min<unsigned>(options_.free_decode_tolerance_bp,100);
    // Protect existing dictionary/reference semantics. Complex dependency layouts keep
    // their original encoding, as do unusually large tables or resource-limited runs.
    if(tol && !free_alternatives.empty() && dictionaries_.empty() &&
       chunks.size()<=8192 && plan.logical<=(8u<<20) &&
       std::all_of(chunks.begin(),chunks.end(),[](const auto& c){return !c.flags||c.flags==kChunkFlagReference;})){
        // A shared graph is paid once and compact table sizes are non-additive:
        // local deltas only rank subsets, never admit one. Try at most six exact
        // physical metadata configurations (three for larger tables), without re-encoding.
        struct Bid {size_t id; long double priority;};
        std::vector<Bid> bids;
        for(const auto& [id,alt]:free_alternatives){
            const auto& c=chunks.at(id);
            const uint64_t before=c.compressed_size+serialize_metadata(c.metadata).size();
            const uint64_t after=alt->payload.size()+serialize_metadata(alt->metadata).size()+
               (graph_ids_.count(chain_key(alt->chain))?0:graph_entry_bytes(alt->chain));
            const auto gain=std::max<uint64_t>(alt->free_decode_saving_ns,1);
            const auto cost=after>before ? after-before : uint64_t(1);
            bids.push_back({id,(long double)gain/cost});
        }
        std::stable_sort(bids.begin(),bids.end(),[](const Bid& a,const Bid& b){return a.priority>b.priority;});
        size_t take=bids.size();
        const unsigned max_attempts=plan.logical<=(256u<<10)?6:3;
        for(unsigned attempt=0;attempt<max_attempts;++attempt){
            check_deadline(options_.deadline);check_cancel();
            std::vector<bool> choice(chunks.size(),false);
            for(size_t j=0;j<take;++j)choice[bids[j].id]=true;
            std::vector<GraphInfo> gg;
            std::map<std::string,uint32_t> graph_lookup;
            std::vector<ChunkInfo> cc=chunks;
            uint64_t payload_bytes=0;
            bool valid=true;
            for(size_t i=0;i<cc.size();++i){
                auto& c=cc[i];
                if(c.flags==kChunkFlagReference){
                    if(c.ref_chunk>=i){valid=false;break;}
                    c.graph_id=cc[c.ref_chunk].graph_id;
                    continue;
                }
                // Re-stream in archive order; dedup jobs can fill their slots later,
                // so seek each unchanged span by its original physical offset.
                const auto it=choice[i] ? free_alternatives.find(i) : free_alternatives.end();
                const auto& chain=it==free_alternatives.end()?graphs_.at(c.graph_id).chain:it->second->chain;
                const auto [g,added]=graph_lookup.try_emplace(chain_key(chain),uint32_t(gg.size()));
                if(added)gg.push_back(GraphInfo{g->second,chain});
                if(it!=free_alternatives.end()){
                    c.metadata=it->second->metadata;c.compressed_size=uint32_t(it->second->payload.size());
                }
                c.graph_id=g->second;c.data_offset=payload_bytes;payload_bytes+=c.compressed_size;
            }
            if(valid){
                auto fast=price_tables(gg,cc,payload_bytes);
                const auto fast_bytes=data_offset+payload_bytes+fast.physical+8;
                ++report.free_measured_archive_plans;
                if(attempt==0)report.free_all_fast_archive_bytes=report.free_fast_archive_bytes=fast_bytes;
                const bool fits=archive_fits_decode_tolerance(strict_bytes,fast_bytes,tol);
                std::error_code space_error;
                const auto disk=fs::space(stage.path.parent_path(),space_error);
                if(fits && (!options_.max_archive_bytes || fast_bytes<=options_.max_archive_bytes) &&
                   !(options_.max_ratio_percent>0 && (!report.raw_bytes ||
                        100.0*fast_bytes/report.raw_bytes>options_.max_ratio_percent)) &&
                   !space_error && disk.available>fast_bytes+(2u<<20)){
                    output.close(); if(!output)fail("failed to flush strict archive");
                    speed_stage=std::make_unique<StagedFile>(final_path);
                    std::ifstream in(temporary,std::ios::binary);if(!in)fail("failed to reopen strict payload");
                    temporary=speed_stage->path;output.open(temporary,std::ios::binary|std::ios::trunc);
                    if(!output)fail("failed to open fast payload stage");
                    write_archive(reinterpret_cast<const char*>(header.data()),std::streamsize(header.size()));
                    std::vector<char> buf(256u<<10);
                    for(size_t i=0;i<cc.size();++i){
                        if(cc[i].flags)continue;
                        check_deadline(options_.deadline);check_cancel();
                        auto it=choice[i] ? free_alternatives.find(i) : free_alternatives.end();
                        if(it!=free_alternatives.end()){
                            const auto& b=it->second->payload;
                            write_archive(reinterpret_cast<const char*>(b.data()),std::streamsize(b.size()));
                        }else{
                            in.seekg(std::streamoff(data_offset+chunks[i].data_offset));
                            for(std::size_t left=chunks[i].compressed_size;left;){
                                auto n=std::min(left,buf.size());
                                if(!in.read(buf.data(),std::streamsize(n)))fail("failed copying strict payload span");
                                write_archive(buf.data(),std::streamsize(n));left-=n;
                            }
                        }
                    }
                    if(!output)fail("failed writing fast payload stage");
                    graphs_=std::move(gg);chunks=std::move(cc);plan=std::move(fast);
                    data_size=payload_bytes;written=data_offset+data_size;
                    report.free_fast_blocks=take;report.free_fast_archive_bytes=fast_bytes;
                    report.graph_names.clear(); report.chunks_per_graph.clear(); report.bytes_per_graph.clear();
                    report.dedup_saved_bytes=0;
                    for(const auto& g:graphs_)report.graph_names[g.id]=chain_description(g.chain);
                    for(const auto& c:chunks){
                        if(c.flags){report.dedup_saved_bytes+=chunks[c.ref_chunk].compressed_size;continue;}
                        ++report.chunks_per_graph[c.graph_id];report.bytes_per_graph[c.graph_id]+=c.compressed_size;
                    }
                }
            }
            if(report.free_fast_blocks || !valid || take==1)break;
            // Do not assume smaller subsets cost fewer bytes: every proposed
            // prefix is re-priced exactly. Always reserve a final one-block trial.
            take=(attempt+2>=max_attempts)?1:std::max<size_t>(1,(take+1)/2);
        }
    }
    free_alternatives.clear();
    const bool joint_applied=plan.joint;
    report.compact_metadata_applied=plan.compact;
    report.metadata_original_bytes=plan.logical;
    write_section(plan.table[0],manifest_offset,manifest_size);
    if(plan.joint){graph_offset=chunk_offset=index_offset=written;}
    else{
        write_section(plan.table[1],graph_offset,graph_size);
        write_section(plan.table[2],chunk_offset,chunk_size);
        write_section(plan.table[3],index_offset,index_size);
    }
    report.metadata_wire_bytes=manifest_size+graph_size+chunk_size+index_size;
    report.metadata_saved_bytes=report.metadata_original_bytes-report.metadata_wire_bytes;

    const std::uint64_t checksum_offset = written;
    Bytes checksum;
    put_u32(checksum, 1);
    put_u32(checksum, 0);
    write_archive(reinterpret_cast<const char*>(checksum.data()),
                 static_cast<std::streamsize>(checksum.size()));
    written += checksum.size();
    if(written!=(report.free_fast_blocks ? report.free_fast_archive_bytes : strict_bytes))
        fail("archive wire cost disagrees with decode tolerance gate");
    if(pool_control_report && written+1024>=pool_control_report->compressed_bytes){
        output.close();
        check_deadline(options_.deadline);check_cancel();
        publish_file(pool_control->path,final_path,overwrite_);
        finished_=true;
        auto receipt=*pool_control_report;receipt.budget_decision+="+container-control-wins";
        receipt.container_pool_reason="full-control-wins";receipt.container_pool_probe=report.container_pool_probe;
        ArchiveProgress done;
        done.stage="done";done.total_bytes=done.processed_bytes=receipt.raw_bytes;
        done.files_total=done.files_done=receipt.files;done.chunks=receipt.chunks;
        done.compressed_bytes=receipt.compressed_bytes;emit_progress(done);
        return receipt;
    }
    if (options_.max_archive_bytes && written > options_.max_archive_bytes)
        fail("归档超过体积上限，实际 " + std::to_string(written) + " 字节，上限 " +
             std::to_string(options_.max_archive_bytes) + " 字节");
    if (options_.max_ratio_percent > 0 &&
        (!report.raw_bytes || 100.0 * written / report.raw_bytes > options_.max_ratio_percent))
        fail("归档未达到目标占比，含索引和校验共 " + std::to_string(written) +
             " 字节，原始 " + std::to_string(report.raw_bytes) + " 字节");

    {
        profile::Timer timer(profile::close);
        output.flush();
        if (!output) fail("刷新归档文件失败");
        output.close();
        if (!output) fail("关闭归档文件失败");
    }

    // 回填归档头。
    Bytes final_header(kArchiveHeaderSize, 0);
    std::memcpy(final_header.data(), "ACP1", 4);
    report.route_total=stats.route_total;
    report.route_tried=stats.route_tried;
    report.route_rejected=stats.route_rejected;
    report.route_wins=stats.route_wins;
    report.search_calls = stats.calls;
    report.search_layers = stats.layers;
    report.pruned = stats.pruned;
    report.proposal=stats.proposal;
    report.generated=stats.generated;
    report.accepted=stats.accepted;
    report.speed_swaps=stats.speed_swaps;
    report.component_costs=stats.component_costs;
    if(options_.auto_archive_budget){
        // component_costs measures search. This second ledger reconciles
        // original bytes against the final wire decisions, after history.
        std::map<uint32_t,std::string> type;
        for(const auto& graph:graphs_){
            const auto& chain=graph.chain;
            const auto& codec=chain.back().codec;
            const bool cm=codec.starts_with("cm.") || codec=="cmchunk.v1";
            if(codec=="dag.v1")type[graph.id]="multistream";
            else if(chain.size()>1)type[graph.id]=cm?"transform_cm":"transform_other";
            else if(cm)type[graph.id]="direct_cm";
            else if(codec=="store.v1")type[graph.id]="store";
            else if(codec.starts_with("lzma"))type[graph.id]="direct_lzma";
            else if(codec.starts_with("zstd."))type[graph.id]="direct_zstd";
            else type[graph.id]="direct_other";
        }
        for(size_t ci=0;ci<chunks.size();++ci){
            if(ci>=pool_first_frame && ci<pool_frame_end)continue; // physical pool is not logical input
            const auto& c=chunks[ci];
            auto name=c.flags==kChunkFlagContainerRecipe ? "container_recipe" :
                      c.flags==kChunkFlagReference ? "exact_reference" :
                      c.flags==kChunkFlagPatch ? "patch" : type.at(c.graph_id);
            report.final_path_bytes[name]+=c.raw_size;
        }
        for(const auto& alias:solid_duplicates)report.final_path_bytes["solid_alias"]+=entries_[alias.first].size;
    }
    if(options_.auto_archive_budget && !solid_duplicates.empty()){
        auto& c=report.component_costs["solid_alias"];
        c[0]=c[1]=c[2]=solid_duplicates.size();
        for(auto [id,base]:solid_duplicates)c[3]+=entries_[id].size;
    }
    report.mature_trials=stats.mature_trials;
    report.search_full_trials=stats.search_full_trials;
    report.floor_encode_attempts=stats.floor_encode_attempts;
    report.floor_encode_success=stats.floor_encode_success;
    report.floor_reused_store=stats.floor_reused_store;
    report.floor_policy_skips=stats.floor_policy_skips;
    report.floor_encode_failed=stats.floor_encode_failed;
    report.special_full_completed=stats.special_full_completed;
    report.other_full_trials=stats.other_full_trials;
    report.search_probe_calls=stats.search_probe_calls;
    report.search_probe_input_bytes=stats.search_probe_input_bytes;
    report.floor_encode_us=stats.floor_encode_us;
    report.generic_full_us=stats.generic_full_us;
    report.mature_wins=stats.mature_wins;
    report.model_blocks = stats.model_blocks;
    report.model_fallbacks = stats.model_fallbacks;
    report.delta_chunks = std::count_if(chunks.begin(), chunks.end(),
        [](const ChunkInfo& c) { return c.flags == kChunkFlagDelta || c.flags == kChunkFlagPatch; });
    const bool patches = std::any_of(chunks.begin(), chunks.end(),
        [](const ChunkInfo& c) { return c.flags == kChunkFlagPatch; });
    const std::uint32_t version = !pooled_entries.empty() ? 8 : joint_applied ? 7 : report.compact_metadata_applied ? 6 :
        patches ? 5 : report.delta_chunks ? 4 : kArchiveFormatVersion;
    report.archive_version=version;
    store_u16(final_header, 4, static_cast<std::uint16_t>(version));
    store_u16(final_header, 6, 0);
    store_u32(final_header, 8, kArchiveHeaderSize);
    store_u32(final_header, 12, static_cast<std::uint32_t>(entries_.size()));
    store_u32(final_header, 16, static_cast<std::uint32_t>(report.files));
    store_u32(final_header, 20, static_cast<std::uint32_t>(chunks.size()));
    store_u32(final_header, 24, static_cast<std::uint32_t>(graphs_.size()));
    store_u32(final_header, 28, static_cast<std::uint32_t>(dictionaries_.size()));
    store_u64(final_header, 32, manifest_offset);
    store_u64(final_header, 40, manifest_size);
    store_u64(final_header, 48, graph_offset);
    store_u64(final_header, 56, graph_size);
    store_u64(final_header, 64, chunk_offset);
    store_u64(final_header, 72, chunk_size);
    store_u64(final_header, 80, data_offset);
    store_u64(final_header, 88, data_size);
    store_u64(final_header, 96, index_offset);
    store_u64(final_header, 104, index_size);
    store_u64(final_header, 112, checksum_offset);
    store_u32(final_header, 120, static_cast<std::uint32_t>(checksum.size()));
    store_u32(final_header, 124, crc32c(ByteView(final_header.data(), 124)));

    {
        std::fstream patcher(temporary, std::ios::binary | std::ios::in | std::ios::out);
        if (!patcher) fail("无法回填归档头");
        patcher.seekp(0);
        patcher.write(reinterpret_cast<const char*>(final_header.data()),
                      static_cast<std::streamsize>(final_header.size()));
        patcher.close();
        if (!patcher) fail("回填归档头失败");
    }

    // 计算归档级 CRC32C：覆盖 [0, checksum_offset)。
    std::uint32_t archive_crc = 0;
    {
        profile::Timer timer(profile::checksum);
        std::ifstream reader(temporary, std::ios::binary);
        if (!reader) fail("无法读取归档以计算校验和");
        Bytes block(1u << 20);
        std::uint64_t remaining = checksum_offset;
        while (remaining > 0) {
            const std::size_t request =
                static_cast<std::size_t>(std::min<std::uint64_t>(remaining, block.size()));
            reader.read(reinterpret_cast<char*>(block.data()),
                        static_cast<std::streamsize>(request));
            const std::streamsize got = reader.gcount();
            if (got <= 0) fail("读取归档以计算校验和失败");
            check_deadline(options_.deadline);
            check_cancel();
            archive_crc = crc32c_update(
                archive_crc, ByteView(block.data(), static_cast<std::size_t>(got)));
            remaining -= static_cast<std::uint64_t>(got);
        }
    }
    {
        std::fstream patcher(temporary, std::ios::binary | std::ios::in | std::ios::out);
        if (!patcher) fail("无法写入归档校验和");
        patcher.seekp(static_cast<std::streamoff>(checksum_offset + 4));
        Bytes crc_bytes;
        put_u32(crc_bytes, archive_crc);
        patcher.write(reinterpret_cast<const char*>(crc_bytes.data()),
                      static_cast<std::streamsize>(crc_bytes.size()));
        patcher.close();
        if (!patcher) fail("写入归档校验和失败");
    }

    check_deadline(options_.deadline);
    check_cancel();
    if(!pooled_entries.empty() || report.compact_metadata_applied || !options_.course.kind.empty() || options_.course_stats_dp){
        // Reopen the finished temporary package via its ordinary reader. Exact
        // file comparisons catch both a changed input and an invalid plan;
        // no package may become visible before this scope closes the reader.
        ArchiveReader checked(path_to_utf8(temporary));
        const std::string verification=!pooled_entries.empty() ? "container recipe archive verification" : report.compact_metadata_applied ? "compact metadata archive verification" : "course archive verification";
        if(!checked.verify_archive_checksum()) fail(verification+": checksum mismatch");
        const auto& restored=checked.summary().entries;
        if(restored.size()!=entries_.size()) fail(verification+": member count mismatch");
        for(std::size_t i=0;i<restored.size();++i)
            if(restored[i].path!=entries_[i].path || restored[i].size!=entries_[i].size ||
               restored[i].type!=entries_[i].type ||
               (joint_applied && (restored[i].mtime_ms!=entries_[i].mtime_ms ||
                 restored[i].first_chunk!=entries_[i].first_chunk || restored[i].chunk_count!=entries_[i].chunk_count ||
                 restored[i].solid_offset!=entries_[i].solid_offset))) fail(verification+": manifest mismatch");
        // Auto already inverse-validates every transform it can adopt before
        // accepting it, and its direct codecs are the ordinary ACP backends.
        // A second full decode here would repeat essentially all decode work
        // without improving the archive. Keep the cheap metadata/checksum and
        // entry-bound checks above; legacy compact-metadata and course paths
        // retain their full source comparison. AC_AUTO_FULL_VERIFY=1 restores
        // the decoded source check for strict auto-archive runs.
        const char* auto_full_verify=std::getenv("AC_AUTO_FULL_VERIFY");
        const bool verify_decoded_sources=!options_.auto_archive_budget ||
            (auto_full_verify && std::strcmp(auto_full_verify,"1")==0);
        if(verify_decoded_sources){
            for(const auto& file:pending_files_){
                check_deadline(options_.deadline); check_cancel();
                if(!checked.matches_file(file.entry_index,file.source)) fail(verification+": source bytes changed");
            }
        }
        check_deadline(options_.deadline); check_cancel();
    }
    {
        profile::Timer timer(profile::publish);
        publish_file(temporary, final_path, overwrite_);
    }

    finished_ = true;
    report.data_bytes = data_size;
    report.manifest_bytes=manifest_size;
    report.graph_bytes=graph_size;
    report.chunk_table_bytes=chunk_size;
    report.index_bytes=index_size;
    report.compressed_bytes = fs::file_size(final_path, error);
    if (error) report.compressed_bytes = written;

    ArchiveProgress done_progress;
    done_progress.stage = "done";
    done_progress.processed_bytes = report.raw_bytes;
    done_progress.total_bytes = report.raw_bytes;
    done_progress.files_done = report.files;
    done_progress.files_total = report.files;
    done_progress.chunks = report.chunks;
    done_progress.compressed_bytes = report.compressed_bytes;
    emit_progress(done_progress);
    if (trace_sink) {
        report.unified_blocks=trace_sink->blocks;
        report.unified_profile_bytes=trace_sink->profile_bytes;
        report.unified_probe_calls=trace_sink->probe_calls;
        report.unified_probe_input_bytes=trace_sink->probe_input_bytes;
        report.unified_baseline_sample_bytes=trace_sink->baseline_sample_bytes;
        report.unified_baseline_validation_bytes=trace_sink->baseline_validation_bytes;
        report.unified_high_entropy_sparse=trace_sink->high_entropy_sparse;
        report.unified_full_guard_blocks=trace_sink->full_guard_blocks;
        report.unified_verified_blocks=trace_sink->verified_blocks;
        report.unified_baseline_blocks=trace_sink->baseline_blocks;
        report.unified_no_budget_blocks=trace_sink->no_budget_blocks;
    }
    return report;
}

// ---------------------------------------------------------------- reader
ArchiveReader::ArchiveReader(std::string archive_path)
    : archive_path_(std::move(archive_path)) {
    if(!load_unified_objects())load();
}

void ArchiveReader::load() {
    profile::Timer timer(profile::load);
    stream_.open(path_from_utf8(archive_path_), std::ios::binary);
    if (!stream_) fail("无法打开归档文件: " + archive_path_);
    stream_.seekg(0, std::ios::end);
    const std::streamoff file_size = stream_.tellg();
    stream_.seekg(0);
    if (file_size < static_cast<std::streamoff>(kArchiveHeaderSize)) {
        fail("归档文件过小，不是合法的 .acp 文件");
    }
    summary_.archive_size = static_cast<std::uint64_t>(file_size);

    Bytes header(kArchiveHeaderSize);
    stream_.read(reinterpret_cast<char*>(header.data()),
                 static_cast<std::streamsize>(header.size()));
    if (!stream_) fail("读取归档头失败");

    const ByteView header_view(header);
    if (std::memcmp(header.data(), "ACP1", 4) != 0) {
        fail("归档魔数不正确，不是 .acp 文件");
    }
    summary_.version = load_u16(header_view, 4);
    summary_.flags = load_u16(header_view, 6);
    if (summary_.version != 1 && summary_.version != 2 && summary_.version != 3 && summary_.version != 4 && summary_.version != 5 && summary_.version != 6 && summary_.version != 7 && summary_.version != 8) {
        fail("不支持的归档版本: " + std::to_string(summary_.version));
    }
    if(summary_.version>=6 && summary_.flags!=0)fail("unknown compact metadata archive flags");
    const std::uint32_t header_size = load_u32(header_view, 8);
    if (header_size != kArchiveHeaderSize) fail("归档头大小非法");
    const std::uint32_t expected_crc = load_u32(header_view, 124);
    if (crc32c(ByteView(header.data(), 124)) != expected_crc) {
        fail("归档头校验失败");
    }

    summary_.entry_count = load_u32(header_view, 12);
    summary_.file_count = load_u32(header_view, 16);
    summary_.chunk_count = load_u32(header_view, 20);
    summary_.graph_count = load_u32(header_view, 24);
    summary_.dictionary_count = load_u32(header_view, 28);
    if(summary_.version>=6 && summary_.dictionary_count>kCompactDictionaryLimit)
        fail("compact metadata forbids shared dictionaries");
    if(summary_.version>=6 && (summary_.entry_count>kCompactEntryLimit ||
       summary_.chunk_count>kCompactChunkLimit || summary_.graph_count>kCompactGraphLimit))
        fail("compact metadata entry/graph/chunk count exceeds bounded limit");

    const std::uint64_t manifest_offset = load_u64(header_view, 32);
    const std::uint64_t manifest_size = load_u64(header_view, 40);
    const std::uint64_t graph_offset = load_u64(header_view, 48);
    const std::uint64_t graph_size = load_u64(header_view, 56);
    const std::uint64_t chunk_offset = load_u64(header_view, 64);
    const std::uint64_t chunk_size = load_u64(header_view, 72);
    const std::uint64_t data_offset = load_u64(header_view, 80);
    summary_.data_offset = load_u64(header_view, 80);
    summary_.data_size = load_u64(header_view, 88);
    checksum_offset_ = load_u64(header_view, 112);
    const auto index_offset=load_u64(header_view,96), index_size=load_u64(header_view,104);
    auto fits=[](uint64_t offset,uint64_t bytes,uint64_t end) {
        return offset<=end && bytes<=end-offset;
    };
    if (data_offset!=kArchiveHeaderSize || !fits(data_offset,summary_.data_size,manifest_offset) ||
        !fits(manifest_offset,manifest_size,graph_offset) || !fits(graph_offset,graph_size,chunk_offset) ||
        !fits(chunk_offset,chunk_size,index_offset) || !fits(index_offset,index_size,checksum_offset_) ||
        load_u32(header_view,120)!=8 || !fits(checksum_offset_,8,summary_.archive_size))
        fail("归档区段顺序或长度异常");
    if (data_offset > summary_.archive_size ||
        summary_.data_size > summary_.archive_size - data_offset) {
        fail("归档数据段越界");
    }

    if(summary_.version==8 &&
       (manifest_offset!=data_offset+summary_.data_size || graph_offset!=manifest_offset+manifest_size ||
        chunk_offset!=graph_offset+graph_size || index_offset!=chunk_offset+chunk_size ||
        checksum_offset_!=index_offset+index_size || checksum_offset_+8!=summary_.archive_size ||
        manifest_size>kCompactSectionLimit || graph_size>kCompactSectionLimit ||
        chunk_size>kCompactSectionLimit || index_size>kCompactSectionLimit ||
        manifest_size+graph_size+chunk_size+index_size>kCompactTotalLimit))
        fail("V8 metadata layout/resource limit");
    std::uint64_t compact_total=0;
    auto read_section = [&](std::uint64_t offset, std::uint64_t size) {
        if(summary_.version==6 && (size<kCompactEnvelopeBytes || size>kCompactSectionLimit+kCompactEnvelopeBytes))
            fail("compact metadata wire section exceeds bounded limit");
        if (offset > summary_.archive_size || size > summary_.archive_size - offset) {
            fail("归档区段越界");
        }
        Bytes blob(static_cast<std::size_t>(size));
        if (size != 0) {
            stream_.seekg(static_cast<std::streamoff>(offset));
            stream_.read(reinterpret_cast<char*>(blob.data()),
                         static_cast<std::streamsize>(size));
            if (!stream_) fail("读取归档区段失败");
        }
        if(summary_.version==6)return expand_metadata_blob(blob,compact_total);
        return blob;
    };

    // 计算图（V2 的图段前面带全局字典表）
    std::array<Bytes,4> joint_tables;
    if(summary_.version==7){
        if(!summary_.entry_count || summary_.entry_count>joint_directory::max_entries ||
           manifest_size<kCompactEnvelopeBytes || manifest_size>joint_directory::limit+kCompactEnvelopeBytes ||
           manifest_offset!=data_offset+summary_.data_size || graph_size || chunk_size || index_size ||
           graph_offset!=manifest_offset+manifest_size || chunk_offset!=graph_offset ||
           index_offset!=graph_offset || checksum_offset_!=graph_offset ||
           checksum_offset_+8!=summary_.archive_size)fail("joint metadata layout invalid");
        auto envelope=read_section(manifest_offset,manifest_size);
        if(load_u64(envelope,4)>joint_directory::limit)fail("joint metadata logical size exceeds limit");
        auto typed=expand_metadata_blob(envelope,compact_total);
        joint_tables=joint_directory::decode(typed,summary_.entry_count);
    }
    auto table=[&](size_t section,uint64_t offset,uint64_t size){
        return summary_.version==7 ? std::move(joint_tables[section]) : read_section(offset,size);
    };
    const Bytes graph_blob = table(1,graph_offset, graph_size);
    {
        Reader reader{ByteView(graph_blob)};
        std::vector<std::string> dictionaries;
        if (summary_.version >= 2) {
            const std::uint32_t magic = reader.u32();
            if (magic != kDictionaryTableMagic) fail("字典表魔数非法");
            const std::uint32_t dictionary_count = reader.u32();
            if (dictionary_count != summary_.dictionary_count || dictionary_count>graph_blob.size()/4) {
                fail("字典数量与归档头不一致");
            }
            dictionaries.reserve(dictionary_count);
            dictionaries_.clear();
            dictionaries_.reserve(dictionary_count);
            for (std::uint32_t i = 0; i < dictionary_count; ++i) {
                const std::uint32_t size = reader.u32();
                const ByteView raw = reader.bytes(size);
                dictionaries_.emplace_back(raw.begin(), raw.end());
                dictionaries.push_back(base64_encode(raw));
            }
        } else if (summary_.dictionary_count != 0) {
            fail("V1 归档不应包含字典表");
        }

        const std::uint32_t count = reader.u32();
        if (count!=summary_.graph_count || count>graph_blob.size()/6) fail("计算图数量异常");
        summary_.graphs.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            GraphInfo graph;
            graph.id = reader.u32();
            const std::uint16_t node_count = reader.u16();
            for (std::uint16_t n = 0; n < node_count; ++n) {
                GraphNode node;
                node.codec = reader.string16();
                const std::uint16_t parameter_count = reader.u16();
                std::map<std::string, std::string> values;
                for (std::uint16_t p = 0; p < parameter_count; ++p) {
                    std::string name = reader.string16();
                    std::string value = reader.string16();
                    if (name == "dict" && value.size() > 2 && value[0] == '@' &&
                        value[1] == 'd') {
                        const std::uint32_t dictionary_id =
                            static_cast<std::uint32_t>(std::stoul(value.substr(2)));
                        if (dictionary_id >= dictionaries.size()) {
                            fail("计算图引用了不存在的字典");
                        }
                        value = dictionaries[dictionary_id];
                    }
                    values[name] = std::move(value);
                }
                node.params = CodecParams(std::move(values));
                graph.chain.push_back(std::move(node));
            }
            if (graph.chain.empty()) fail("归档中存在空计算图");
            summary_.graphs.push_back(std::move(graph));
        }
        reader.expect_end();
    }
    for (std::size_t i = 0; i < summary_.graphs.size(); ++i) {
        if (!graph_index_.emplace(summary_.graphs[i].id,i).second) fail("重复计算图 ID");
    }

    // 文件清单
    const Bytes manifest_blob = table(0,manifest_offset, manifest_size);
    {
        Reader reader{ByteView(manifest_blob)};
        const std::uint32_t count = reader.u32();
        if (count!=summary_.entry_count || count>manifest_blob.size()/28) fail("清单数量异常");
        summary_.entries.reserve(count);
        std::set<std::string> joint_paths;
        std::uint64_t raw_total = 0;
        for (std::uint32_t i = 0; i < count; ++i) {
            ArchiveEntry entry;
            entry.path = reader.string16();
            entry.type = static_cast<EntryType>(reader.u8());
            reader.u8(); // reserved
            entry.size = reader.u64();
            entry.mtime_ms = reader.u64();
            entry.first_chunk = reader.u32();
            entry.chunk_count = reader.u32();
            if (summary_.version >= 3) entry.solid_offset = reader.u64();
            if (entry.type == EntryType::File) {
                if (entry.size>UINT64_MAX-raw_total) fail("清单总长度溢出");
                raw_total+=entry.size;
            } else if (entry.type!=EntryType::Directory || entry.size || entry.chunk_count)
                fail("目录条目异常");
            const auto safe=safe_relative_path(entry.path);
            if(summary_.version==7 || summary_.version==8){
                const auto generic=safe.generic_u8string();
                std::string canonical(generic.begin(),generic.end());
                if(canonical!=entry.path)fail("joint metadata noncanonical member path");
#ifdef _WIN32
                for(auto& ch:canonical)if(ch>='A' && ch<='Z')ch=char(ch-'A'+'a');
#endif
                if(!joint_paths.insert(canonical).second)fail("joint metadata duplicate member path");
            }
            summary_.entries.push_back(std::move(entry));
        }
        reader.expect_end();
        summary_.raw_bytes = raw_total;
        if(summary_.version==8 && (!valid_container_paths(summary_.entries) ||
           summary_.file_count!=std::count_if(summary_.entries.begin(),summary_.entries.end(),
               [](const auto& e){return e.type==EntryType::File;})))
            fail("invalid V8 manifest path or file count");
    }

    // 数据块表
    const Bytes chunk_blob = table(2,chunk_offset, chunk_size);
    {
        Reader reader{ByteView(chunk_blob)};
        const std::uint32_t count = reader.u32();
        if (count!=summary_.chunk_count || count>chunk_blob.size()/36) fail("数据块数量异常");
        summary_.chunks.reserve(count);
        uint64_t recipe_parts_total=0;
        for (std::uint32_t i = 0; i < count; ++i) {
            ChunkInfo chunk;
            chunk.graph_id = reader.u32();
            chunk.flags = reader.u32();
            chunk.ref_chunk = reader.u32();
            chunk.data_offset = reader.u64();
            chunk.raw_size = reader.u32();
            chunk.compressed_size = reader.u32();
            chunk.crc32c = reader.u32();
            const std::uint32_t metadata_size = reader.u32();
            const ByteView metadata_blob = reader.bytes(metadata_size);
            if (chunk.flags == kChunkFlagPatch) {
                if (summary_.version < 5 || chunk.ref_chunk >= i ||
                    summary_.chunks[chunk.ref_chunk].flags != 0 ||
                    chunk.raw_size > (16u<<20)) fail("无效变长差分基块");
            } else if (chunk.flags == kChunkFlagDelta) {
                if (summary_.version < 4 || chunk.ref_chunk >= i ||
                    summary_.chunks[chunk.ref_chunk].flags != 0 ||
                    summary_.chunks[chunk.ref_chunk].raw_size != chunk.raw_size)
                    fail("无效的差分基块");
            } else if (chunk.flags != 0 && chunk.flags != kChunkFlagReference && chunk.flags!=kChunkFlagContainerRecipe) {
                fail("未知块标志");
            }
            if(chunk.flags==kChunkFlagContainerRecipe){
                if(summary_.version!=8 || chunk.ref_chunk!=kNoChunk || chunk.data_offset || chunk.compressed_size ||
                   !chunk.raw_size || chunk.raw_size>container_pool::max_file ||
                   metadata_size<4 || metadata_size>4+12ull*container_pool::max_parts)
                    fail("invalid container recipe header");
                const auto& graph=graph_of(chunk);
                if(graph.size()!=1 || graph[0].codec!="store.v1" || !graph[0].params.values().empty())
                    fail("invalid container recipe graph");
                Reader parts(metadata_blob);
                const uint32_t n=parts.u32();
                if(!n || n>container_pool::max_parts || n>container_pool::max_recipes-recipe_parts_total ||
                   parts.remaining()!=12ull*n)fail("invalid container recipe count");
                recipe_parts_total+=n;
                uint64_t rebuilt=0,physical=0;
                std::set<uint32_t> unique;
                for(uint32_t j=0;j<n;++j){
                    ContainerSlice x{parts.u32(),parts.u32(),parts.u32()};
                    if(x.base>=i || !x.length)fail("container recipe forward/empty reference");
                    const ChunkInfo& base=summary_.chunks[x.base];
                    if(base.flags || !base.raw_size || base.raw_size>(32u<<20) ||
                       x.offset>base.raw_size || x.length>base.raw_size-x.offset ||
                       rebuilt>chunk.raw_size || x.length>chunk.raw_size-rebuilt)
                        fail("invalid container recipe slice");
                    // V8 pool frames are independently bounded Store/Zstd3.
                    const auto& g=graph_of(base);
                    if(g.size()!=1 || (g[0].codec!="store.v1" && g[0].codec!="zstd.v1") ||
                       base.metadata.size()!=1 || !base.metadata[0].empty() || base.compressed_size>base.raw_size ||
                       (g[0].codec=="store.v1" && (!g[0].params.values().empty() || base.compressed_size!=base.raw_size)) ||
                       (g[0].codec=="zstd.v1" && (g[0].params.values().size()!=1 || g[0].params.get("level","")!="3")))
                        fail("invalid container recipe backing frame");
                    if(unique.insert(x.base).second){
                        physical+=base.raw_size;
                        if(physical>container_pool::recipe_decode_limit(chunk.raw_size))
                            fail("container recipe independent decode volume limit");
                    }
                    rebuilt+=x.length;chunk.container_recipe.push_back(x);
                }
                if(rebuilt!=chunk.raw_size) fail("container recipe total size mismatch");
            } else if ((chunk.flags & kChunkFlagReference) != 0) {
                // 去重引用：必须指向更早的块，且长度、CRC 与规范块一致。
                if (chunk.ref_chunk >= i) {
                    fail("去重引用必须指向更早的数据块");
                }
                if (chunk.compressed_size != 0) {
                    fail("去重引用块不应包含压缩数据");
                }
                if (metadata_size != 0) {
                    fail("去重引用块不应包含元数据");
                }
                const ChunkInfo& canonical = summary_.chunks[chunk.ref_chunk];
                if(canonical.flags==kChunkFlagContainerRecipe)fail("ordinary reference to container recipe");
                if (canonical.raw_size != chunk.raw_size ||
                    canonical.crc32c != chunk.crc32c) {
                    fail("去重引用与规范块不一致");
                }
                // Flatten validated backward references once for all consumers.
                if (canonical.flags==kChunkFlagReference) chunk.ref_chunk=canonical.ref_chunk;
                chunk.metadata.clear();
            } else {
                const GraphChain& chain = graph_of(chunk);
                chunk.metadata = deserialize_metadata(metadata_blob, chain.size());
                if (chunk.data_offset > summary_.data_size ||
                    chunk.compressed_size > summary_.data_size - chunk.data_offset) {
                    fail("数据块偏移越界");
                }
            }
            summary_.chunks.push_back(std::move(chunk));
        }
        reader.expect_end();
    }
    if (summary_.chunks.size() != summary_.chunk_count) {
        fail("数据块数量与归档头不一致");
    }

    // Cross-check the redundant index before creating any output.
    const Bytes index_blob=table(3,index_offset,index_size);
    Reader index_reader{ByteView(index_blob)};
    if (index_reader.u32()!=1 || index_reader.u32()!=summary_.entry_count) fail("索引头异常");
    std::vector<uint64_t> prefix(1,0);
    for (const auto& c:summary_.chunks) prefix.push_back(prefix.back()+c.raw_size);
    // 校验清单中的块范围。
    std::set<std::uint32_t> solid_group_indices;
    std::set<uint32_t> owned_recipes;
    for (const ArchiveEntry& entry : summary_.entries) {
        if (index_reader.u32()!=entry.first_chunk || index_reader.u32()!=entry.chunk_count)
            fail("索引与文件清单不一致");
        if (static_cast<std::uint64_t>(entry.first_chunk) + entry.chunk_count >
            summary_.chunks.size()) {
            fail("文件清单中的数据块范围越界: " + entry.path);
        }
        if(summary_.version==8){
            for(uint32_t j=0;j<entry.chunk_count;++j){
                const auto id=entry.first_chunk+j;
                const auto& c=summary_.chunks[id];
                if(c.flags==kChunkFlagContainerRecipe &&
                   (entry.chunk_count!=1 || entry.solid_offset || entry.size!=c.raw_size ||
                    !owned_recipes.insert(id).second))fail("invalid recipe ownership");
            }
        }
        if (entry.chunk_count!=1 && (entry.solid_offset ||
            prefix[entry.first_chunk+entry.chunk_count]-prefix[entry.first_chunk]!=entry.size))
            fail("文件块总长度异常");
        if (entry.chunk_count == 1 && entry.type == EntryType::File) {
            const ChunkInfo& chunk = summary_.chunks[entry.first_chunk];
            if (entry.solid_offset > chunk.raw_size ||
                entry.size > chunk.raw_size - entry.solid_offset) {
                fail("文件清单中的固实偏移越界: " + entry.path);
            }
            if (entry.size < chunk.raw_size) {
                ++summary_.solid_file_count;
                solid_group_indices.insert(entry.first_chunk);
            }
        }
    }
    index_reader.expect_end();
    if(summary_.version==8 && (owned_recipes.empty() ||
        owned_recipes.size()!=size_t(std::count_if(summary_.chunks.begin(),summary_.chunks.end(),
            [](const auto& c){return c.flags==kChunkFlagContainerRecipe;}))))
        fail("orphaned container recipe");
    summary_.solid_group_count =
        static_cast<std::uint32_t>(solid_group_indices.size());
}

const GraphChain& ArchiveReader::graph_of(const ChunkInfo& chunk) const {
    const auto iterator = graph_index_.find(chunk.graph_id);
    if (iterator == graph_index_.end()) {
        fail("未知的计算图 ID: " + std::to_string(chunk.graph_id));
    }
    return summary_.graphs[iterator->second].chain;
}

Bytes ArchiveReader::read_data(std::uint64_t offset, std::size_t size, Bytes buffer) const {
    if (offset > summary_.data_size || size > summary_.data_size - offset) {
        fail("数据块偏移越界");
    }
    profile::Timer timer(profile::read);
    buffer.resize(size);
    std::lock_guard<std::mutex> guard(stream_mutex_);
    stream_.clear();
    stream_.seekg(static_cast<std::streamoff>(kArchiveHeaderSize + offset));
    stream_.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(size));
    if (!stream_) fail("读取数据块失败");
    return buffer;
}

const Bytes& ArchiveReader::decode_chunk_cached(std::uint32_t index) {
    const auto existing = solid_cache_.find(index);
    if (existing != solid_cache_.end()) {
        existing->second.used=++cache_clock_;
        return existing->second.data;
    }
    return retain_chunk(index,decode_chunk(index));
}

const Bytes& ArchiveReader::retain_chunk(std::uint32_t index,Bytes data) {
    // Serial consumers only. Keep at most one oversize frame for its current slices.
    uint64_t bytes=data.capacity();
    for (const auto& item:solid_cache_) bytes+=item.second.data.capacity();
    while (!solid_cache_.empty() && (bytes>solid_cache_limit_ || solid_cache_.size()>=32)) {
        const auto oldest=std::min_element(solid_cache_.begin(),solid_cache_.end(),
            [](const auto& a,const auto& b){return a.second.used<b.second.used;});
        bytes-=oldest->second.data.capacity();
        solid_cache_.erase(oldest);
    }
    return solid_cache_.emplace(index,CachedBlock{std::move(data),++cache_clock_}).first->second.data;
}

// Scoped to one extraction. Only independent frames that are
// actually referenced can occupy the cache. Readers pin evicted frames
// until their writes or patch copies complete.
struct ArchiveReader::BaseCache {
    struct Frame {
        std::once_flag ready;
        std::exception_ptr failure;
        Bytes data;
        uint64_t used;
    };
    ArchiveReader& reader;
    std::vector<bool> wanted;
    std::mutex mutex;
    std::map<uint32_t,std::shared_ptr<Frame>> frames;
    size_t bytes=0;
    uint64_t clock=0;
    explicit BaseCache(ArchiveReader& r):reader(r),wanted(r.summary_.chunks.size()) {
        for (const auto& c:r.summary_.chunks){
            if(c.flags==kChunkFlagContainerRecipe){
                for(auto part:c.container_recipe)wanted[part.base]=true;
            }else if(c.flags && c.ref_chunk<r.summary_.chunks.size() && r.summary_.chunks[c.ref_chunk].flags==0)
                wanted[c.ref_chunk]=true;
        }
    }
    uint32_t physical(uint32_t index) const {
        const auto& c=reader.summary_.chunks[index];
        return c.flags==kChunkFlagReference ? c.ref_chunk : index;
    }
    bool reusable(uint32_t id) const {
        return wanted[id] && reader.summary_.chunks[id].raw_size<=(64u<<20);
    }
    std::shared_ptr<const Bytes> get(uint32_t id) {
        // A legal old archive can have an oversized literal base. Do not
        // admit it by evicting the entire bounded cache; the caller uses its
        // existing uncached, verified decode path instead.
        if (!reusable(id)) return {};
        std::shared_ptr<Frame> f;
        {
            std::lock_guard guard(mutex);
            auto& chunks=reader.summary_.chunks;
            const size_t n=chunks[id].raw_size;
            if (auto it=frames.find(id);it!=frames.end()) f=it->second;
            else {
                while (!frames.empty() && (frames.size()>=128 || bytes+n>(64u<<20))) {
                    auto victim=std::min_element(frames.begin(),frames.end(),
                        [](const auto& a,const auto& b){return a.second->used<b.second->used;});
                    bytes-=chunks[victim->first].raw_size;
                    frames.erase(victim);
                }
                f=std::make_shared<Frame>();
                frames.emplace(id,f);
                bytes+=n;
            }
            f->used=++clock;
        }
        // Decode and CRC validation happen outside the index lock. There
        // are no recursive waits because load() validates base flags.
        // Publish a failure once as well. Never unwind through the platform
        // once primitive or force another worker to retry a corrupt frame.
        std::call_once(f->ready,[&]() noexcept {
            try { f->data=reader.decode_chunk(id); }
            catch (...) { f->failure=std::current_exception(); }
        });
        if (f->failure) std::rethrow_exception(f->failure);
        return {f,&f->data};
    }
};

Bytes ArchiveReader::decode_chunk(std::uint32_t chunk_index, Bytes previous, bool reuse_base, BaseCache* bases,
                                 Bytes* input_scratch) {
    if (chunk_index >= summary_.chunks.size()) fail("数据块索引越界");

    // load() already flattened every backward reference.
    const auto& logical=summary_.chunks[chunk_index];
    if(logical.flags==kChunkFlagContainerRecipe){
        // A cat/selected read decodes only the named recipe's unique backing
        // frames; group copies by base so a frame is decompressed at most once.
        struct Job{uint32_t frame,offset,length,dst;};
        std::vector<Job> jobs;jobs.reserve(logical.container_recipe.size());
        uint32_t at=0;
        for(auto s:logical.container_recipe){jobs.push_back({s.base,s.offset,s.length,at});at+=s.length;}
        std::sort(jobs.begin(),jobs.end(),[](auto a,auto b){return a.frame<b.frame;});
        Bytes out(logical.raw_size);
        for(size_t j=0;j<jobs.size();){
            const auto id=jobs[j].frame;
            const auto backing=bases ? bases->get(id) : nullptr;
            Bytes owned;
            if(!backing)owned=decode_chunk(id);
            const auto& raw=backing?*backing:owned;
            do {
                const auto s=jobs[j++];
                std::memcpy(out.data()+s.dst,raw.data()+s.offset,s.length);
            }while(j<jobs.size() && jobs[j].frame==id);
        }
        if(crc32c(out)!=logical.crc32c)fail("container recipe reconstructed CRC32C mismatch");
        return out;
    }
    const auto& chunk=logical.flags==kChunkFlagReference ? summary_.chunks[logical.ref_chunk] : logical;

    // Serial extraction reuses compressed input storage across frames of this file.
    // Recursive base reads and parallel workers never share this allocation.
    Bytes payload = read_data(chunk.data_offset, chunk.compressed_size,
                              input_scratch ? std::move(*input_scratch) : Bytes{});
    const GraphChain& chain = graph_of(chunk);
    const bool stored=chain.size()==1 && chain.front().codec=="store.v1" &&
        chain.front().params.values().empty() && chunk.metadata.size()==1 && chunk.metadata[0].empty();
    Bytes raw = stored ? std::move(payload) : decode_chain(chain, ByteView(payload), chunk.metadata, std::move(previous));
    if (input_scratch && !stored && payload.capacity()<=(8u<<20))
        *input_scratch=std::move(payload);
    if (chunk.flags == kChunkFlagPatch) {
        auto pin=bases ? bases->get(chunk.ref_chunk) : nullptr;
        if (pin) raw=apply_patch(*pin,raw,chunk.raw_size);
        else raw = reuse_base ? apply_patch(decode_chunk_cached(chunk.ref_chunk), raw, chunk.raw_size)
                              : apply_patch(decode_chunk(chunk.ref_chunk), raw, chunk.raw_size);
    }
    if (raw.size() != chunk.raw_size) {
        fail("数据块解压长度不匹配: " + std::to_string(chunk_index));
    }
    if (chunk.flags == kChunkFlagDelta) {
        auto pin=bases ? bases->get(chunk.ref_chunk) : nullptr;
        const Bytes& base = pin ? *pin : (previous=decode_chunk(chunk.ref_chunk));
        for (std::size_t i = 0; i < raw.size(); ++i) raw[i] ^= base[i];
    }
    if (crc32c(ByteView(raw)) != chunk.crc32c) {
        fail("数据块 CRC32C 校验失败: " + std::to_string(chunk_index));
    }
    return raw;
}

void ArchiveReader::extract_entry(std::size_t entry_index, const fs::path& output_directory,
                                  bool overwrite, int threads) {
    if(object_reader_){object_reader_->extract_entry(entry_index,output_directory,overwrite);return;}
    extract_impl(entry_index, output_directory, overwrite, admitted_workers(threads,512ull<<20), nullptr);
}

// Studio owns the write end. EOF requests cooperative cancellation; CLI calls
// without the explicit option do not observe stdin (including normal redirects).
static void check_selection_cancel(bool enabled) {
    if (studio_cancel_requested(enabled))
        fail("工作台已请求取消批量提取，未发布暂存文件");
}

void ArchiveReader::extract_impl(std::size_t entry_index, const fs::path& output_directory,
                                 bool overwrite, int threads, const fs::path* staging, const Bytes* decoded, bool private_tree, bool cancel_on_stdin, BaseCache* bases) {
    if(object_reader_){check_selection_cancel(cancel_on_stdin);object_reader_->extract_entry(entry_index,output_directory,overwrite);return;}
    if (entry_index >= summary_.entries.size()) fail("文件索引越界");
    const ArchiveEntry& entry = summary_.entries[entry_index];
    const auto relative=safe_relative_path(entry.path);
    if(summary_.version==8)reject_v8_reparse(output_directory,relative);
    const fs::path target = output_directory / relative;

    std::error_code error;
    if (entry.type == EntryType::Directory) {
        fs::create_directories(target, error);
        if (error) fail("创建目录失败: " + path_to_utf8(target) + ": " + error.message());
        return;
    }

    if (private_tree) staging=&target;
    if (!staging) fs::create_directories(target.parent_path(), error);
    if (error && !target.parent_path().empty()) {
        fail("创建输出目录失败: " + path_to_utf8(target.parent_path()) + ": " + error.message());
    }
    if (!private_tree && !overwrite && fs::exists(target)) {
        fail("目标文件已存在: " + path_to_utf8(target) + "（使用 --force 覆盖）");
    }

    std::unique_ptr<StagedFile> local;
    if (!staging) {
        local=std::make_unique<StagedFile>(target);
        staging=&local->path;
    }
#ifdef _WIN32
    StagedOutput output(*staging);
#else
    std::ofstream output(*staging, std::ios::binary | std::ios::trunc);
#endif
    if (!output) fail("无法创建输出文件: " + path_to_utf8(target));

    std::uint64_t written = 0;
    auto physical=[&](uint32_t id) {
        const auto& chunk=summary_.chunks[id];
        return chunk.flags==kChunkFlagReference ? chunk.ref_chunk : id;
    };
    if (threads > 1 && entry.chunk_count >= 2) {
        const std::size_t workers = static_cast<std::size_t>(std::clamp(threads, 2, 32));
        // Bound queued output, including archives with unusually large frames.
        size_t largest=1;
        for (uint32_t i=0;i<entry.chunk_count;++i) {
            const auto& frame=summary_.chunks[entry.first_chunk+i];
            std::size_t retained=frame.raw_size;
            // A patch/delta may temporarily pin or decode a base in addition
            // to its output. Do not budget an old large base as a tiny result.
            if (frame.flags==kChunkFlagPatch || frame.flags==kChunkFlagDelta)
                retained+=summary_.chunks[frame.ref_chunk].raw_size;
            largest=std::max(largest,retained);
        }
        const auto max_in_flight=std::clamp<size_t>((128u<<20)/largest,1,std::min<size_t>(entry.chunk_count,workers*2));
        // A multi-block file can contain dozens of patches to one literal.
        // The existing parallel directory cache already provides one verified
        // base decode, bounded retained bytes, and pinned lifetime. Reuse it
        // here; do not decode a prior literal independently in every worker.
        // Keep ordinary independent-block jobs allocation-equivalent.
        std::unique_ptr<BaseCache> local_bases;
        if (!bases) {
            for (std::uint32_t i=0;i<entry.chunk_count;++i)
                if (summary_.chunks[entry.first_chunk+i].flags) {
                    local_bases=std::make_unique<BaseCache>(*this);
                    bases=local_bases.get();
                    break;
                }
        }
        struct DecodedFrame {
            Bytes owned;
            std::shared_ptr<const Bytes> pinned;
            const Bytes& data() const { return pinned ? *pinned : owned; }
        };
        // The cache is declared before the pool, so exceptions join workers
        // before releasing the cache. Futures pin data until ordered writes.
        ThreadPool pool(std::min(workers,max_in_flight));
        std::deque<std::shared_future<DecodedFrame>> in_flight;
        std::shared_future<DecodedFrame> previous;
        uint32_t last=UINT32_MAX;
        auto write_one = [&]() {
            check_selection_cancel(cancel_on_stdin);
            auto job=std::move(in_flight.front());
            in_flight.pop_front();
            const Bytes& raw=job.get().data();
            output.write(reinterpret_cast<const char*>(raw.data()),
                         static_cast<std::streamsize>(raw.size()));
            if (!output) fail("写入输出文件失败: " + path_to_utf8(target));
            written += raw.size();
        };
        for (std::uint32_t index = entry.first_chunk;
             index < entry.first_chunk + entry.chunk_count; ++index) {
            const auto id=physical(index);
            if (id!=last) {
                previous=pool.submit([this,id,bases] {
                    DecodedFrame frame;
                    if (bases) frame.pinned=bases->get(id);
                    if (!frame.pinned) frame.owned=decode_chunk(id,{},false,bases);
                    return frame;
                }).share();
                last=id;
            }
            in_flight.push_back(previous);
            if (in_flight.size() >= max_in_flight) write_one();
        }
        while (!in_flight.empty()) write_one();
        if(profile::enabled)std::fprintf(stderr,"DECODE_WORKERS admitted=%d peak_outer_jobs=%zu\n",threads,pool.peak());
    } else {
        const bool spare=!use_solid_cache_ || summary_.solid_group_count<=1;
        EntropyBudget budget(spare ? std::clamp(threads,1,4) : 1);
        Bytes owned, input_scratch;
        std::shared_ptr<const Bytes> pinned;
        uint32_t last=UINT32_MAX;
        for (std::uint32_t index = entry.first_chunk;
             index < entry.first_chunk + entry.chunk_count; ++index) {
            check_selection_cancel(cancel_on_stdin);
            const bool solid = entry.chunk_count == 1 &&
                               summary_.chunks[index].raw_size != entry.size;
            const Bytes* raw = nullptr;
            if (solid && decoded) {
                raw=decoded;
            } else if (solid && use_solid_cache_) {
                if (bases) pinned=bases->get(physical(index));
                if (pinned) raw=pinned.get();
                else if (bases && !solid_cache_.contains(index))
                    raw=&retain_chunk(index,decode_chunk(index,{},false,bases));
                else raw=&decode_chunk_cached(index);
            } else {
                const auto id=physical(index);
                if (last!=id) {
                    if (bases) pinned=bases->get(id);
                    if (!pinned) owned=decode_chunk(id,std::move(owned),use_solid_cache_ && threads==1,bases,&input_scratch);
                    last=id;
                }
                raw = pinned ? pinned.get() : &owned;
            }
            if (solid) {
                if (entry.solid_offset > raw->size() ||
                    entry.size > raw->size() - entry.solid_offset) {
                    fail("固实块切片越界: " + entry.path);
                }
                output.write(reinterpret_cast<const char*>(raw->data() + entry.solid_offset),
                             static_cast<std::streamsize>(entry.size));
                if (!output) fail("写入输出文件失败: " + path_to_utf8(target));
                written += entry.size;
            } else {
                output.write(reinterpret_cast<const char*>(raw->data()),
                             static_cast<std::streamsize>(raw->size()));
                if (!output) fail("写入输出文件失败: " + path_to_utf8(target));
                written += raw->size();
            }
        }
    }
#ifdef _WIN32
    output.close(entry.mtime_ms);
#else
    output.close();
#endif
    if (!output) fail("关闭解压文件失败");
    if (written != entry.size) {
        fail("解压文件大小不匹配: " + entry.path);
    }
#ifndef _WIN32
    set_file_mtime(*staging, entry.mtime_ms);
#endif
    if (!private_tree) {
        profile::Timer timer(profile::publish);
        publish_file(*staging, target, overwrite);
    }
}

void ArchiveReader::extract_selection(const std::vector<std::string>& paths,
                                      const fs::path& output_directory, int threads, bool cancel_on_stdin) {
    profile::Timer timer(profile::restore);
#ifndef _WIN32
    (void)paths;
    (void)output_directory;
    (void)threads;
    (void)cancel_on_stdin;
    fail("批量选取目前只支持 Windows 本地 NTFS 新目录");
#else
    threads=admitted_workers(threads,512ull<<20);
    if (paths.size() < 2 || paths.size() > 32) fail("批量选取需要 2 至 32 个文件");
    auto same_name = [](const fs::path& a, const fs::path& b) {
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
    };
    auto validate_name = [&](const fs::path& name) {
        const auto& part = name.native();
        if (part.empty() || part == L"." || part == L".." ||
            part.find_first_of(L"<>:\"/\\|?*~") != std::wstring::npos ||
            part.back() == L'.' || part.back() == L' ' ||
            std::any_of(part.begin(), part.end(), [](wchar_t ch) { return ch < 32; }))
            fail("批量选取包含不支持的 Windows 路径名");
        auto stem = part.substr(0, part.find(L'.'));
        while (!stem.empty() && stem.back() == L' ') stem.pop_back();
        for (auto device : {L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$"})
            if (same_name(stem, device)) fail("批量选取禁止 Windows 设备名");
        if (stem.size() == 4 && (same_name(stem.substr(0, 3), L"COM") ||
                                 same_name(stem.substr(0, 3), L"LPT")) &&
            std::wstring(L"0123456789¹²³").find(stem.back()) != std::wstring::npos)
            fail("批量选取禁止 Windows 设备名");
    };
    std::vector<std::pair<std::size_t, fs::path>> selection;
    for (const auto& name : paths) {
        const fs::path relative = safe_relative_path(name);
        const auto generic = relative.generic_u8string();
        if (name != std::string(generic.begin(), generic.end()))
            fail("批量选取必须使用清单中的原始相对路径: " + name);
        for (const auto& component : relative) validate_name(component);
        const auto first = std::find_if(summary_.entries.begin(), summary_.entries.end(),
            [&](const ArchiveEntry& entry) { return entry.path == name; });
        if (first == summary_.entries.end() || first->type != EntryType::File)
            fail("选取路径不是归档中的文件: " + name);
        if (std::find_if(std::next(first), summary_.entries.end(),
                        [&](const ArchiveEntry& entry) { return entry.path == name; }) != summary_.entries.end())
            fail("归档含不唯一的选取路径: " + name);
        for (const auto& item : selection) {
            auto previous = item.second.begin(), next = relative.begin();
            for (; previous != item.second.end() && next != relative.end(); ++previous, ++next) {
                if (!same_name(*previous, *next)) break;
                if (*previous != *next) fail("选取路径在 Windows 下有大小写歧义: " + name);
            }
            if (previous == item.second.end() || next == relative.end())
                fail("选取路径重复或存在文件与父目录冲突: " + name);
        }
        selection.emplace_back(static_cast<std::size_t>(first - summary_.entries.begin()), relative);
    }
    validate_name(output_directory.filename());
    const auto parent = fs::canonical(output_directory.has_parent_path() ?
        output_directory.parent_path() : fs::current_path());
    if (!fs::is_directory(parent)) fail("目标的父路径必须是现有目录");
    wchar_t volume[MAX_PATH]{}, filesystem[MAX_PATH]{};
    if (!GetVolumePathNameW(parent.c_str(), volume, MAX_PATH) ||
        GetDriveTypeW(volume) != DRIVE_FIXED ||
        !GetVolumeInformationW(volume, nullptr, 0, nullptr, nullptr, nullptr, filesystem, MAX_PATH) ||
        CompareStringOrdinal(filesystem, -1, L"NTFS", -1, TRUE) != CSTR_EQUAL)
        fail("批量选取目前只支持 Windows 本地 NTFS 新目录");
    const auto target = parent / output_directory.filename();
    if (fs::symlink_status(target).type() != fs::file_type::not_found)
        fail("批量选取的目标已存在，未覆盖");
    check_selection_cancel(cancel_on_stdin);
    StagedFile stage(target);
    if (!fs::create_directory(stage.path)) fail("无法创建批量选取临时目录");
    try {
        // A selected run can share one CRC-checked solid frame without retaining
        // the full-extraction cache or changing the requested path order.
        constexpr std::size_t reuse_limit = 1u << 20;
        auto reusable_frame = [&](std::size_t id) {
            const auto& entry = summary_.entries[id];
            if(object_reader_)return kNoChunk;
            if (entry.chunk_count != 1) return kNoChunk;
            const auto& chunk = summary_.chunks[entry.first_chunk];
            return chunk.flags == 0 && entry.size < chunk.raw_size && chunk.raw_size <= reuse_limit
                ? entry.first_chunk : kNoChunk;
        };
        Bytes decoded;
        std::uint32_t retained = kNoChunk;
        for (std::size_t i = 0; i < selection.size(); ++i) {
            check_selection_cancel(cancel_on_stdin);
            const auto& [id, relative] = selection[i];
            fs::create_directories((stage.path / relative).parent_path());
            const auto frame = reusable_frame(id);
            const bool continues = frame != kNoChunk && i + 1 < selection.size()
                && reusable_frame(selection[i+1].first) == frame;
            if (continues && retained != frame) {
                check_selection_cancel(cancel_on_stdin);
                {
                    EntropyBudget budget(std::clamp(threads,1,4));
                    decoded = decode_chunk(frame);
                }
                retained = frame;
                check_selection_cancel(cancel_on_stdin);
            }
            const Bytes* shared = retained != kNoChunk && retained == frame ? &decoded : nullptr;
            extract_impl(id, stage.path, false, threads, nullptr, shared, true, cancel_on_stdin);
            if (retained != kNoChunk && (!continues || decoded.capacity() > reuse_limit)) {
                Bytes{}.swap(decoded);
                retained = kNoChunk;
            }
        }
        profile::Timer timer(profile::publish);
        // No copy fallback or replace flag; publish that entire private tree in one rename.
        check_selection_cancel(cancel_on_stdin);
        publish_file(stage.path, target, false);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(stage.path, ignored);
        throw;
    }
#endif
}

void ArchiveReader::extract_all(const fs::path& output_directory, bool overwrite, int threads) {
    if(object_reader_){object_reader_->extract_all(output_directory,overwrite);return;}
    threads=admitted_workers(threads,512ull<<20);
    profile::Timer timer(profile::restore);
    // Check all required graphs before publishing the first file.
    for (const auto& graph:summary_.graphs) validate_chain(graph.chain);
    if(summary_.version==8)
        for(const auto& e:summary_.entries)reject_v8_reparse(output_directory,safe_relative_path(e.path));
    std::error_code error;
    fs::create_directories(output_directory, error);
    if (error) fail("创建输出目录失败: " + error.message());
#ifdef _WIN32
    // A fresh single-root directory can be committed with one no-replace
    // rename. All files inside the private tree are opened with CREATE_NEW.
    if (!overwrite && summary_.entries.size()>=16) {
        const auto& first=summary_.entries.front();
        const auto& root=first.path;
        const auto prefix=root+"/";
        bool eligible=first.type==EntryType::Directory && !root.empty() &&
            root.find_first_of("/\\:")==std::string::npos && root.back()!='.' && root.back()!=' ';
        for (size_t i=1;eligible && i<summary_.entries.size();++i) {
            const auto& name=summary_.entries[i].path;
            eligible=name.starts_with(prefix) && name.find(':')==std::string::npos &&
                output_directory.native().size()+name.size()+56<MAX_PATH;
        }
        if (eligible) {
            const auto target=output_directory/safe_relative_path(root);
            if (!fs::exists(target)) {
                StagedFile tree(target);
                if (!fs::create_directory(tree.path)) fail("无法创建归档临时目录");
                try {
                    extract_entries(tree.path,false,threads,true);
                    profile::Timer timer(profile::publish);
                    publish_file(tree.path/safe_relative_path(root),target,false);
                } catch (...) {
                    // Only our freshly reserved staging tree, never the destination.
                    std::error_code ignored;
                    fs::remove_all(tree.path,ignored);
                    throw;
                }
                return;
            }
        }
    }
#endif
    extract_entries(output_directory,overwrite,threads,false);
}

void ArchiveReader::extract_entries(const fs::path& output_directory, bool overwrite,
                                    int threads, bool private_tree) {
    // Publish serially from one private directory. Keep staging on the same
    // volume as the target even when subfolders are mounted separately.
    std::unique_ptr<StagedFile> stage;
    fs::path parent;
    // Lifetime must exceed both pools, including exceptional unwinding.
    BaseCache bases(*this);
    const auto workers=std::min<std::size_t>(std::clamp(threads,1,4),summary_.solid_group_count);
    std::unique_ptr<ThreadPool> pool;
    std::map<uint32_t,std::future<Bytes>> pending;
    size_t lookahead=0;
    auto solid=[&](const ArchiveEntry& e) {
        return e.type==EntryType::File && e.chunk_count==1 &&
               summary_.chunks.at(e.first_chunk).raw_size!=e.size;
    };
    // With no replacement allowed, independent files may publish in parallel.
    // A job owns an entire solid group so all slices share one verified decode.
    // Keep serial publication for --force and parallelize within large single files.
    if (threads>1 && !overwrite && summary_.entries.size()>1) {
        std::vector<std::vector<size_t>> jobs;
        std::map<uint32_t,size_t> groups;
        for (size_t i=0;i<summary_.entries.size();++i) {
            const auto& e=summary_.entries[i];
            if (e.type!=EntryType::File) continue;
            if (solid(e)) {
                const auto [it,added]=groups.emplace(e.first_chunk,jobs.size());
                if (added) jobs.emplace_back();
                jobs[it->second].push_back(i);
            } else jobs.push_back({i});
        }
        // A directory may fit in a single frame. Decode it once and
        // distribute disjoint slices, including when empty files add jobs.
        Bytes shared_group;
        uint32_t split_id=UINT32_MAX;
        // Never block the entire queue on a single up-front solid decode
        // while independent files could be making progress.
        if (groups.size()==1 && jobs[groups.begin()->second].size()>=16 &&
            std::all_of(jobs.begin(),jobs.end(),[&](const auto& ids) {
                const auto& e=summary_.entries[ids.front()];
                return solid(e) || e.chunk_count==0;
            })) {
            split_id=groups.begin()->first;
            shared_group=decode_chunk(split_id);
            auto ids=std::move(jobs[groups.begin()->second]);
            jobs[groups.begin()->second]={ids.front()};
            for (size_t i=1;i<ids.size();++i) jobs.push_back({ids[i]});
        }
        if (jobs.size()>1) {
            for (size_t i=0;i<summary_.entries.size();++i)
                if (summary_.entries[i].type==EntryType::Directory)
                    extract_impl(i,output_directory,false,1,nullptr);
            std::atomic<size_t> cursor{0};
            std::atomic<bool> stop{false};
            const size_t count=std::min<size_t>(jobs.size(),std::min(threads,4));
            // Longest estimated decode first. Charge a shared frame once.
            // Use relative work units only, never alter the archive or output order within a file.
            if (split_id==UINT32_MAX && jobs.size()>count) {
                std::map<uint32_t,unsigned> units;
                for (const auto& graph:summary_.graphs) {
                    unsigned w=1;
                    for (const auto& node:graph.chain) {
                        if (node.codec.starts_with("cm.")) w=32;
                        else if (node.codec=="dag.v1" || node.codec.starts_with("lzma"))
                            w=std::max(w,5u);
                    }
                    units.emplace(graph.id,w);
                }
                std::vector<std::pair<uint64_t,size_t>> rank;
                rank.reserve(jobs.size());
                for (size_t i=0;i<jobs.size();++i) {
                    const auto& e=summary_.entries[jobs[i].front()];
                    uint64_t work=0;
                    for (uint32_t j=0;j<e.chunk_count;++j) {
                        const auto& c=summary_.chunks[bases.physical(e.first_chunk+j)];
                        work+=uint64_t(c.raw_size)*units.at(c.graph_id);
                    }
                    rank.emplace_back(work,i);
                }
                std::stable_sort(rank.begin(),rank.end(),[](auto a,auto b){return a.first>b.first;});
                auto original=std::move(jobs);
                jobs.clear();jobs.reserve(rank.size());
                for (auto job:rank) jobs.push_back(std::move(original[job.second]));
            }
            ThreadPool writers(count);
            std::vector<std::future<void>> tasks;
            for (size_t t=0;t<count;++t) {
                tasks.push_back(writers.submit([&] {
                    std::unique_ptr<StagedFile> slot;
                    fs::path folder;
                    try {
                        while (!stop.load()) {
                            const auto job=cursor.fetch_add(1);
                            if (job>=jobs.size()) break;
                            const auto& ids=jobs[job];
                            const auto& e=summary_.entries[ids.front()];
                            const bool shared=solid(e);
                            const bool decode=shared && e.first_chunk!=split_id;
                            auto pin=decode ? bases.get(bases.physical(e.first_chunk)) : nullptr;
                            const auto bytes=decode && !pin ? decode_chunk(e.first_chunk,{},false,&bases) : Bytes{};
                            const Bytes* slices=shared ? (e.first_chunk==split_id ? &shared_group :
                                                 pin ? pin.get() : &bytes) : nullptr;
                            for (auto id:ids) {
                                if (stop.load()) break;
                                const auto target=output_directory/safe_relative_path(summary_.entries[id].path);
                                if ((!private_tree && !slot) || folder!=target.parent_path()) {
                                    folder=target.parent_path();
                                    fs::create_directories(folder);
                                    if (!private_tree) slot=std::make_unique<StagedFile>(target);
                                }
                                extract_impl(id,output_directory,false,1,slot ? &slot->path : nullptr,
                                             slices,private_tree,false,&bases);
                            }
                        }
                    } catch (...) {
                        stop.store(true);
                        throw;
                    }
                }));
            }
            for (auto& task:tasks) task.get();
            return;
        }
    }
    if (workers>1) pool=std::make_unique<ThreadPool>(workers);
    use_solid_cache_=true;
    solid_cache_.clear();
    // Release groups immediately after their last slice. File-table order
    // need not match graph order, particularly after MST sorting.
    std::map<uint32_t,size_t> remaining;
    for (const auto& e:summary_.entries) if (solid(e)) ++remaining[e.first_chunk];
    try {
        for (size_t i=0;i<summary_.entries.size();++i) {
            const auto& entry=summary_.entries[i];
            if (pool && solid(entry)) {
                lookahead=std::max(lookahead,i);
                while (pending.size()<workers && lookahead<summary_.entries.size()) {
                    const auto& e=summary_.entries[lookahead++];
                    const auto id=e.first_chunk;
                    if (!solid(e) || solid_cache_.contains(id) || pending.contains(id)) continue;
                    if (bases.reusable(bases.physical(id))) continue;
                    pending.emplace(id,pool->submit([this,id,&bases]{return decode_chunk(id,{},false,&bases);}));
                }
                auto task=pending.extract(entry.first_chunk);
                if (!task.empty()) {
                    retain_chunk(entry.first_chunk,task.mapped().get());
                }
            }
            if (entry.type==EntryType::File) {
                const auto target=output_directory/safe_relative_path(entry.path);
                if ((!private_tree && !stage) || parent!=target.parent_path()) {
                    parent=target.parent_path();
                    fs::create_directories(parent);
                    if (!private_tree) stage=std::make_unique<StagedFile>(target);
                }
            }
            extract_impl(i,output_directory,overwrite,threads,stage ? &stage->path : nullptr,nullptr,private_tree,false,&bases);
            if (solid(entry) && --remaining.at(entry.first_chunk)==0) solid_cache_.erase(entry.first_chunk);
        }
    } catch (...) {
        solid_cache_.clear();
        use_solid_cache_=false;
        throw;
    }
    solid_cache_.clear();
    use_solid_cache_=false;
}

bool ArchiveReader::matches_file(std::size_t index, const fs::path& source) {
    if(object_reader_)fail("V9 append/matches_file not supported");
    const auto& entry = summary_.entries.at(index);
    std::ifstream input(source, std::ios::binary);
    if (!input) fail("无法读取增量输入文件: " + entry.path);
    Bytes buffer;
    std::uint64_t compared = 0;
    for (std::uint32_t i = 0; i < entry.chunk_count; ++i) {
        const auto& raw = decode_chunk_cached(entry.first_chunk + i);
        const auto offset = entry.chunk_count == 1 ? entry.solid_offset : 0;
        const auto size = entry.chunk_count == 1 ? entry.size : raw.size();
        if (offset > raw.size() || size > raw.size() - offset) fail("旧归档切片越界");
        buffer.resize(size);
        if (!input.read(reinterpret_cast<char*>(buffer.data()), size)) return false;
        if (!std::equal(buffer.begin(), buffer.end(), raw.begin() + offset)) return false;
        compared += size;
    }
    return compared == entry.size && input.peek() == EOF && !input.bad();
}

Bytes ArchiveReader::read_entry(std::size_t entry_index) {
    if(object_reader_)return object_reader_->read_entry(entry_index);
    if (entry_index >= summary_.entries.size()) fail("文件索引越界");
    const ArchiveEntry& entry = summary_.entries[entry_index];
    if (entry.type == EntryType::Directory) return {};
    Bytes result;
    result.reserve(static_cast<std::size_t>(entry.size));
    for (std::uint32_t index = entry.first_chunk;
         index < entry.first_chunk + entry.chunk_count; ++index) {
        const Bytes raw = decode_chunk(index);
        if (entry.chunk_count == 1 && raw.size() != entry.size) {
            if (entry.solid_offset > raw.size() ||
                entry.size > raw.size() - entry.solid_offset) {
                fail("固实块切片越界: " + entry.path);
            }
            result.insert(result.end(), raw.begin() + entry.solid_offset,
                          raw.begin() + entry.solid_offset + entry.size);
        } else {
            result.insert(result.end(), raw.begin(), raw.end());
        }
    }
    if (result.size() != entry.size) fail("读取文件大小不匹配: " + entry.path);
    return result;
}

ArchiveReader::VerifyReport ArchiveReader::verify() {
    if(object_reader_){object_reader_->verify();return {summary_.chunk_count,summary_.file_count,summary_.raw_bytes,true};}
    VerifyReport report;
    report.archive_checksum_ok = verify_archive_checksum();
    std::unique_ptr<BaseCache> recipe_cache;
    if(summary_.version==8)recipe_cache=std::make_unique<BaseCache>(*this);
    for (std::uint32_t index = 0; index < summary_.chunks.size(); ++index) {
        // All references have identical length/CRC and point to an earlier verified block.
        if (summary_.chunks[index].flags!=kChunkFlagReference) (void)decode_chunk(index,{},false,recipe_cache.get());
        ++report.chunks;
        report.raw_bytes += summary_.chunks[index].raw_size;
    }
    for (const ArchiveEntry& entry : summary_.entries) {
        if (entry.type == EntryType::File) ++report.files;
    }
    if(summary_.version==8)report.raw_bytes=summary_.raw_bytes;
    return report;
}

bool ArchiveReader::verify_archive_checksum() {
    if(object_reader_)return object_reader_->verify_archive_checksum();
    profile::Timer timer(profile::checksum);
    if (checksum_offset_ == 0 || checksum_offset_ + 8 > summary_.archive_size) return false;
    std::ifstream reader(path_from_utf8(archive_path_), std::ios::binary);
    if (!reader) return false;
    std::uint32_t crc = 0;
    Bytes block(1u << 20);
    std::uint64_t remaining = checksum_offset_;
    while (remaining > 0) {
        const std::size_t request =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, block.size()));
        reader.read(reinterpret_cast<char*>(block.data()), static_cast<std::streamsize>(request));
        const std::streamsize got = reader.gcount();
        if (got <= 0) return false;
        crc = crc32c_update(crc, ByteView(block.data(), static_cast<std::size_t>(got)));
        remaining -= static_cast<std::uint64_t>(got);
    }
    reader.seekg(static_cast<std::streamoff>(checksum_offset_ + 4));
    Bytes stored(4);
    reader.read(reinterpret_cast<char*>(stored.data()), 4);
    if (!reader) return false;
    Reader value_reader{ByteView(stored)};
    return value_reader.u32() == crc;
}

} // namespace ac
