// acompress CLI：压缩核心的命令行入口。
//
// 子命令：
//   compress / c   压缩文件或目录为 .acp 归档
//   decompress / d 解压归档（支持整体或单文件局部解压）
//   list / l       列出归档内容
//   test / t       完整解码并校验 CRC
//   info / i       归档统计信息
//   codecs         列出已注册的算法组件
#include "ac/xf_archive.hpp"
#include "ac/profile.hpp"
#include "ac/analyzer.hpp"
#include "ac/archive.hpp"
#include "ac/frozen_graph_language.hpp"
#include "ac/hash.hpp"
#include "ac/cluster.hpp"
#include "ac/common.hpp"
#include "ac/platform.hpp"
#include "ac/planner.hpp"
#include "ac/registry.hpp"
#include "ac/unified.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <thread>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <tuple>
#include <mutex>
#include <memory>
#include <sstream>
#include <locale>
#include <cwchar>
#include <random>
#include <string>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

using namespace ac;

int parse_thread_count(const std::string& value) {
    if (value == "auto") {
        const auto n = std::thread::hardware_concurrency();
        return static_cast<int>(std::clamp(n, 1u, 32u));
    }
    unsigned int n = 0;
    const char* end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || n < 1 || n > 32)
        fail("--threads expects auto or an integer in 1..32");
    return static_cast<int>(n);
}

#ifndef ACP_VERSION
#define ACP_VERSION "development"
#endif
constexpr const char* kVersion = ACP_VERSION;

void print_usage() {
    std::cout << "Product compression: V9 only (fast | balanced | extreme | store); strict smallest verified archive by default.\n";
    std::cout << "Internal historical research options (including --course-search), where available, require research-compress (not the product writer).\n";
    std::cout <<
        "AdaptiveCompress 智能无损压缩系统 v" << kVersion << "\n"
        "\n"
        "用法:\n"
        "  acompress compress <文件或目录>... -o <归档.acp> [选项]\n"
        "  acompress decompress <归档.acp> [-o 输出目录] [选项]\n"
        "  acompress list <归档.acp> [--json]\n"
        "  acompress test <归档.acp> [--json]\n"
        "  acompress info <归档.acp> [--json]\n"
        "  acompress analyze <文件或目录> [--chunker fixed|cdc] [-C 1M] [--json]\n"
        "  acompress cluster <文件或目录> [--shingle 8] [--sketch 128] [--threshold 0.5] [--json]\n"
        "  acompress benchmark <文件或目录>... [--chunker fixed] [-C 1M] [--threads N|auto]\n"
        "                      [--dedup] [--json|--csv] [--keep]\n"
        "  acompress graph validate --chain \"delta.v1(width=4)->lz77h.v1(level=9)\" [--json]\n"
        "  acompress plan <文件> [--route-goal balanced|size|decode] [--offset N] [--length N] [--json]\n"
        "  acompress cat <归档.acp> --entry <路径> [--max-bytes N]\n"
        "  acompress codecs [--json]\n"
        "\n"
        "V9 compress options:\n"
        "  -o, --output PATH          Archive destination (required)\n"
        "  -m, --mode MODE            fast | balanced | extreme | store (default balanced)\n"
        "  -C, --chunk-size SIZE      Fixed object cap, 4 KiB..32 MiB\n"
        "      --threads N|auto       Worker budget\n"
        "      --routes unified       Unified representation/layout/graph/backend search\n"
        "      --archive-budget auto|audit  Shared resource budget (audit is experimental)\n"
        "      --dedup                Consider exact sharing of source ranges\n"
        "      --solid SIZE           Group member maximum; explicit 0 disables grouping\n"
        "      --solid-group-size SIZE  Group capacity, up to 32 MiB\n"
        "      --graph CHAIN          Explicit graph, fixed independent objects\n"
        "      --adaptive-zstd        Restrict terminal choices to Store/Zstd\n"
        "      --mature-backend       Mature backends (product default)\n"
        "      --dynamic-model FILE   Valid external rank model, requires --mature-backend\n"
        "      --no-auto-layout       Independent fixed blocks\n"
        "      --no-block-history     Disable inter-object exact sharing\n"
        "      --no-container-pool    Disable container sharing (ablation)\n"
        "      --no-dynamic-graph     Disable transform discovery (ablation)\n"
        "      --route-trace PATH     Search JSONL (not a selected-plan-only trace)\n"
        "      --unified-stats        Collect search counters\n"
        "      --decode-tolerance-bp 0..100   Default 0; opt into up to 1% size trade-off\n"
        "      --auto-decode-multiplier 0|1..100   Default 0 (disabled)\n"
        "      --max-ms N             Encoding wall budget, default 480000 ms\n"
        "      --max-decode-ms N      Estimated physical inverse work ceiling\n"
        "      --max-bytes SIZE       Full archive byte ceiling\n"
        "      --max-ratio PERCENT    Full archive/raw ratio ceiling\n"
        "      --max-access-bytes N   File extraction bytes ceiling\n"
        "      --max-access-amplification X File extraction amplification ceiling\n"
        "      --memory SIZE          Resource memory budget\n"
        "  -f, --force                Replace an existing destination only after success\n"
        "  -v, --verbose              Additional diagnostics\n"
        "      --json                 JSON completion report\n"
        "      --progress-jsonl       Progress and result events\n"
#ifdef _WIN32
        "      --compress-cancel-on-stdin  配合进度事件，通过关闭输入管道协作取消\n"
#endif
        "\n"
        "decompress 选项:\n"
        "  -o, --output <目录>        输出目录（默认当前目录）\n"
        "  -f, --force                覆盖已存在的文件\n"
        "      --entry <路径>         只解压归档中的指定文件（局部解压）\n"
        "      --select <路径>        传入 2..32 次，Windows 本地 NTFS，新目录，不覆盖\n"
        "      --select-cancel-on-stdin  配合 --select，输入管道关闭时请求中止\n"
        "      --threads <N|auto>          并行解码线程数（默认 1）\n"
        "      --json                 以 JSON 输出结果\n"
        "\n"
        "示例:\n"
        "  acompress c data.txt -o data.acp -m extreme\n"
        "  acompress c D:/project -o project.acp\n"
        "  acompress d project.acp -o D:/restore\n"
        "  acompress l project.acp\n";
}

std::string json_escape(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (const char character : text) {
        switch (character) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (static_cast<unsigned char>(character) < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04X",
                                  static_cast<unsigned char>(character));
                    result += buffer;
                } else {
                    result += character;
                }
        }
    }
    return result;
}

std::uint64_t parse_size(const std::string& text) {
    if (text.empty()) fail("大小参数为空");
    std::size_t consumed = 0;
    double value = 0.0;
    try {
        value = std::stod(text, &consumed);
    } catch (...) {
        fail("无法解析大小: " + text);
    }
    std::string suffix = text.substr(consumed);
    for (char& character : suffix) character = static_cast<char>(std::tolower(character));
    std::uint64_t multiplier = 1;
    if (suffix == "k" || suffix == "kb") multiplier = 1024ull;
    else if (suffix == "m" || suffix == "mb") multiplier = 1024ull * 1024ull;
    else if (suffix == "g" || suffix == "gb") multiplier = 1024ull * 1024ull * 1024ull;
    else if (!suffix.empty()) fail("未知的大小单位: " + suffix);
    if (!std::isfinite(value) || value < 0 || value * multiplier >= 0x1p64)
        fail("大小超出范围: " + text);
    return static_cast<std::uint64_t>(value * static_cast<double>(multiplier));
}

double percentage(std::uint64_t part, std::uint64_t total) {
    if (total == 0) return 0.0;
    return 100.0 * static_cast<double>(part) / static_cast<double>(total);
}

std::string ratio_text(std::uint64_t raw, std::uint64_t compressed) {
    if (raw == 0) return "0.00%";
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.2f%%", percentage(compressed, raw));
    return std::string(buffer);
}


// Course traces are independent diagnostic artifacts, never archive members.
// Open exclusively, enforce a hard byte cap, and serialize writes from all workers.
class CourseTraceFile {
public:
    CourseTraceFile(const std::filesystem::path& path, std::string run_id)
        : run_id_(std::move(run_id)) {
#ifdef _WIN32
        file_ = _wfopen(path.c_str(), L"wbx");
#else
        file_ = std::fopen(path.c_str(), "wbx");
#endif
        if (!file_) fail("cannot create new course trace");
    }
    ~CourseTraceFile() { std::fclose(file_); }

    void write(const char* stage, const std::string& fields) {
        std::lock_guard lock(mutex_);
        if (stopped_) return;
        const std::string prefix = "{\"schema\":1,\"run_id\":\"" + json_escape(run_id_) +
            "\",\"seq\":" + std::to_string(++seq_) + ",\"stage\":\"";
        std::string line=prefix + stage + "\"," + fields + "}\n";
        if (written_ + line.size() + 512 > limit_) {
            line=prefix + "trace\",\"kind\":\"truncated\",\"reason\":\"trace_byte_cap\"}\n";
            stopped_=true;
        }
        if (std::fwrite(line.data(),1,line.size(),file_)!=line.size() || std::fflush(file_)!=0) {
            stopped_=true;
            std::cerr << "course trace write failed; diagnostics may be partial\n";
        }
        written_+=line.size();
    }
private:
    std::FILE* file_ = nullptr;
    std::string run_id_;
    std::mutex mutex_;
    std::size_t seq_=0, written_=0;
    bool stopped_=false;
    static constexpr std::size_t limit_ = 4u << 20;
};

bool same_course_path(const std::filesystem::path& a, const std::filesystem::path& b) {
    std::error_code ec;
    if (std::filesystem::equivalent(a,b,ec)) return true;
#ifdef _WIN32
    return ::_wcsicmp(a.c_str(),b.c_str())==0;
#else
    return a==b;
#endif
}
void check_course_destination(const std::filesystem::path& destination,
                              const std::vector<std::string>& inputs) {
    const auto dst=std::filesystem::weakly_canonical(destination);
    for (const auto& input:inputs) {
        const auto src=std::filesystem::weakly_canonical(path_from_utf8(input));
        if (same_course_path(src,dst)) fail("course output cannot be the source");
        if (!std::filesystem::is_directory(src)) continue;
        for (auto parent=dst.parent_path(); !parent.empty(); parent=parent.parent_path()) {
            if (same_course_path(src,parent)) fail("course output must be outside input directories");
            if (parent==parent.parent_path()) break;
        }
    }
}

unsigned parse_course_uint(const std::string& s, unsigned lo, unsigned hi) {
    if (s.empty() || s.find_first_not_of("0123456789")!=std::string::npos)
        fail("course option requires a nonnegative integer");
    const auto n=std::stoull(s);
    if (n<lo || n>hi) fail("course option is out of range");
    return static_cast<unsigned>(n);
}

double course_penalty(const std::string& s) {
    std::size_t used=0;
    const double x=std::stod(s,&used);
    if (used!=s.size() || !std::isfinite(x) || x<0 || x>10000)
        fail("invalid course DP penalty");
    return x;
}

// --------------------------------------------------------------- compress
int command_compress(const std::vector<std::string>& arguments, bool legacy_research=false) {
    std::string output;
    std::string mode = "balanced";
    CompressOptions options;
    options.legacy_research_writer=legacy_research;
    std::set<std::string> supplied_options;
    std::string archive_budget_name="auto";
    std::uint64_t memory = 0;
    std::uint64_t max_ms = 0;
    std::string chunker = "fixed";
    int level = 6;
    bool swift = false, slack_set = false;
    bool mature_backend = false;
    bool custom_chunk = false, explicit_mode=false,disable_layout_search=false;
    std::uint64_t chunk_size = 1u << 20;
    bool force = false;
    bool verbose = false;
    bool json = false;
    bool progress_jsonl = false;
    bool cancel_compress_on_stdin = false;
    bool forecast=false, layout_preview=false;
    std::string timing;
    bool similar = false;
    bool dedup = false;
    int threads = 1;
    std::string dict_file;
    std::string auto_policy;
    std::uint64_t solid_size = 0;
    bool explicit_solid = false;
    bool solid_cluster = false;
    double solid_cluster_threshold = 0.5;
    std::uint64_t solid_group_size = 0;
    std::string dict_archive;
    std::string append_archive;
    std::uint64_t auto_dict_size = 0;
    std::vector<std::string> inputs;
    std::string course_trace_path, course_run_id;
    bool course_knobs=false, course_transform_set=false, course_terminal_set=false, course_backend_set=false;

    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        if(!argument.empty()&&argument[0]=='-')supplied_options.insert(argument);
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "-o" || argument == "--output") {
            output = next_value("-o");
        } else if (argument == "-m" || argument == "--mode") {
            explicit_mode=true;
            mode = next_value("-m");
        } else if (argument=="--layout-preview") {
            layout_preview=true;
        } else if (argument == "--chunker") {
            chunker = next_value("--chunker");
        } else if (argument == "-l" || argument == "--level") {
            explicit_mode=true;
            level = std::stoi(next_value("-l"));
        } else if (argument == "-C" || argument == "--chunk-size") {
            custom_chunk = true;
            chunk_size = parse_size(next_value("-C"));
        } else if (argument == "-f" || argument == "--force") {
            force = true;
        } else if (argument == "-v" || argument == "--verbose") {
            verbose = true;
        } else if (argument == "--json") {
            json = true;
        } else if (argument == "--progress-jsonl") {
            progress_jsonl = true;
        } else if (argument == "--compress-cancel-on-stdin") {
#ifndef _WIN32
            fail("压缩协作取消目前只支持 Windows 输入管道");
#endif
            cancel_compress_on_stdin = true;
        } else if (argument == "--dedup") {
            dedup = true;
        } else if (argument == "--mst") {
            options.mst = true;
        } else if (argument == "--solid-dp") {
            options.solid_dp = true;
        } else if (argument == "--adaptive-search") {
            options.adaptive_search = true;
        } else if (argument == "--similar") {
            similar = true;
        } else if (argument == "--threads") {
            threads = parse_thread_count(next_value("--threads"));
        } else if (argument == "--dict-file") {
            dict_file = next_value("--dict-file");
        } else if (argument == "--auto-dict") {
            auto_dict_size = parse_size(next_value("--auto-dict"));
        } else if (argument == "--second-model") {
            options.second_model = next_value("--second-model");
            if (options.second_model.empty()) fail("副模型路径为空");
        } else if (argument=="--routes") {
            options.route_model=next_value("--routes");
            if (options.route_model.empty()) fail("缺少图路由模型");
        } else if (argument=="--schema-groups") {
            options.schema_groups=true;
        } else if (argument=="--route-goal") {
            options.route_goal=next_value("--route-goal");
        } else if (argument=="--course-search") {
            if (!options.course.kind.empty()) fail("duplicate course search strategy");
            options.course.kind=next_value("--course-search");
            if (options.course.kind=="adaptive") options.course.kind="adaptive_beam";
            if (options.course.kind!="exhaustive" && options.course.kind!="greedy" &&
                options.course.kind!="beam" && options.course.kind!="adaptive_beam")
                fail("unknown course search strategy");
        } else if (argument=="--course-backend") {
            course_knobs=true;
            if(course_terminal_set) fail("course backend and explicit course terminal domain cannot be mixed");
            course_terminal_set=true; course_backend_set=true;
            const auto backend=next_value("--course-backend");
            if(backend=="mature") options.course.terminals={"store.v1","zstd.v1(level=19)","lzma2.xz.v1(level=6,extreme=0)"};
            else if(backend=="internal") options.course.terminals={"store.v1","lz77h.v1(level=6)","rans.v2"};
            else fail("unknown course backend: "+backend);
        } else if (argument=="--course-search-policy") {
            course_knobs=true;
            const auto policy=next_value("--course-search-policy");
            if (policy=="legacy" || policy=="v1") options.course.search_version=1;
            else if (policy=="v2" || policy=="default") options.course.search_version=2;
            else fail("unknown course search policy: "+policy);
        } else if (argument=="--course-no-fixed-cost" || argument=="--course-no-sample-plan" ||
                   argument=="--course-no-family-review" || argument=="--course-no-early-exit" ||
                   argument=="--course-no-deferred-verify") {
            course_knobs=true;
            if (argument=="--course-no-fixed-cost") options.course.fixed_cost_model=false;
            if (argument=="--course-no-sample-plan") options.course.sample_plan=false;
            if (argument=="--course-no-family-review") options.course.stratified_review=false;
            if (argument=="--course-no-early-exit") options.course.early_exit=false;
            if (argument=="--course-no-deferred-verify") options.course.deferred_verify=false;
        } else if (argument=="--course-layout-policy") {
            course_knobs=true;
            const auto policy=next_value("--course-layout-policy");
            if (policy=="legacy" || policy=="v1") options.course_layout_version=1;
            else if (policy=="v2" || policy=="decoupled") options.course_layout_version=2;
            else fail("unknown course layout policy: "+policy);
        } else if (argument=="--course-joint-policy") {
            course_knobs=true;
            const auto policy=next_value("--course-joint-policy");
            if (policy=="off" || policy=="none") options.course_joint_evidence=false;
            else if (policy=="evidence" || policy=="v2") options.course_joint_evidence=true;
            else fail("unknown course joint policy: "+policy);
        } else if (argument=="--course-profile") {
            // One-switch quality bundle for --course-search adaptive:
            // layout v2 DP + 64 KiB solid threshold + evidence-gated joint.
            // Explicit flags before/after still override individual pieces
            // (e.g. --solid 128K after the profile wins).
            course_knobs=true;
            const auto profile=next_value("--course-profile");
            if (profile=="quality") {
                options.course_layout_version=2;
                options.course_stats_dp=true;
                options.course_joint_evidence=true;
                if (!solid_size) solid_size=64u<<10;
            } else if (profile=="mature") {
                if (course_terminal_set || course_backend_set)
                    fail("course profile mature cannot be mixed with an explicit course backend/terminal");
                options.course_layout_version=2;
                options.course_stats_dp=true;
                options.course_joint_evidence=true;
                options.course.terminals={"store.v1","zstd.v1(level=19)","lzma2.xz.v1(level=6,extreme=0)"};
                course_terminal_set=true;
                course_backend_set=true;
                if (!solid_size) solid_size=256u<<10;
            } else {
                fail("unknown course profile: "+profile);
            }
        } else if (argument=="--course-no-region-dp" || argument=="--course-no-group-dp") {
            course_knobs=true;
            if (argument=="--course-no-region-dp") options.course_layout_no_region_dp=true;
            else options.course_layout_no_group_dp=true;
        } else if (argument=="--course-partition") {
            options.course_stats_dp=true;
        } else if (argument=="--course-span") {
            course_knobs=true;
            options.course_dp_max_span=parse_course_uint(next_value("--course-span"),1,16);
        } else if (argument=="--course-penalty") {
            course_knobs=true;
            options.course_dp_penalty=course_penalty(next_value("--course-penalty"));
        } else if (argument=="--course-split-width") {
            course_knobs=true;
            options.course.split_width=parse_course_uint(next_value("--course-split-width"),2,4);
            if (options.course.split_width==3) fail("course split width must be 2 or 4");
        } else if (argument=="--course-depth") {
            course_knobs=true;
            options.course.depth=parse_course_uint(next_value("--course-depth"),0,4);
        } else if (argument=="--course-width") {
            course_knobs=true;
            options.course.width=parse_course_uint(next_value("--course-width"),1,32);
        } else if (argument=="--course-max-expansions") {
            course_knobs=true;
            options.course.max_expansions=parse_course_uint(next_value("--course-max-expansions"),0,4096);
        } else if (argument=="--course-max-probes") {
            course_knobs=true;
            options.course.max_probes=parse_course_uint(next_value("--course-max-probes"),0,512);
        } else if (argument=="--course-probe-bytes") {
            course_knobs=true;
            options.course.probe_bytes=parse_size(next_value("--course-probe-bytes"));
        } else if (argument=="--course-transform" || argument=="--course-terminal") {
            course_knobs=true;
            if(argument=="--course-terminal" && course_backend_set) fail("course backend and explicit course terminal domain cannot be mixed");
            auto& domain=argument=="--course-transform" ? options.course.transforms : options.course.terminals;
            auto& supplied=argument=="--course-transform" ? course_transform_set : course_terminal_set;
            if (!supplied) { domain.clear(); supplied=true; }
            domain.push_back(next_value(argument.c_str()));
        } else if (argument=="--course-no-cache" || argument=="--course-no-family" ||
                   argument=="--course-no-review" || argument=="--course-fixed-width") {
            course_knobs=true;
            if (argument=="--course-no-cache") options.course.prefix_cache=false;
            if (argument=="--course-no-family") options.course.family_reserve=false;
            if (argument=="--course-no-review") options.course.independent_review=false;
            if (argument=="--course-fixed-width") options.course.dynamic_width=false;
        } else if (argument=="--course-trace") {
            course_trace_path=next_value("--course-trace");
            if (course_trace_path.empty()) fail("missing course trace path");
        } else if (argument=="--course-run-id") {
            course_run_id=next_value("--course-run-id");
            if (course_run_id.empty() || course_run_id.size()>96 ||
                course_run_id.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_")!=std::string::npos)
                fail("invalid course run id");
        } else if (argument=="--route-trace") {
            options.route_trace_path=next_value("--route-trace");
            if (options.route_trace_path.empty()) fail("--route-trace 路径为空");
        } else if (argument=="--unified-full-guard") {
            options.unified_full_guard=true;
        } else if (argument=="--unified-stats") {
            options.unified_stats=true;
        } else if (argument=="--timing") {
            timing=next_value("--timing");
        } else if (argument=="--forecast") {
            forecast=true;
        } else if (argument == "--adaptive-zstd") {
            options.adaptive_zstd = true;
        } else if (argument == "--no-block-history") {
            options.block_history = false;
        } else if(argument=="--no-container-pool"){
            options.no_container_pool=true;
        } else if (argument == "--layout-search") {
            options.layout_search = true;
        } else if(argument=="--archive-budget"){
            auto v=next_value("--archive-budget");archive_budget_name=v;
            if(v!="quality" && v!="balanced" && v!="access" && v!="auto" && v!="audit") fail("invalid archive budget");
            options.auto_archive_budget=(v=="auto"||v=="audit");
            options.free_search_audit=(v=="audit");
            options.balanced_archive_budget=(v=="balanced");
            options.access_archive_budget=(v=="access");
        } else if(argument=="--stream-layout-guard"){
            options.stream_layout_guard=true;
        } else if(argument=="--no-layout-search"){
            disable_layout_search=true;
        } else if (argument == "--solid-order-search") {
            options.solid_order_search = next_value("--solid-order-search");
            if (options.solid_order_search!="extension" && options.solid_order_search!="content" &&
                options.solid_order_search!="both") fail("invalid --solid-order-search strategy");
        } else if (argument == "--joint-small-metadata") {
            options.joint_small_metadata=true;
        } else if (argument == "--auto-small-metadata") {
            options.auto_small_metadata=true;
        } else if (argument == "--compact-metadata") {
            options.compact_metadata = true;
        } else if (argument == "--dynamic-grade-marginal") {
            options.dynamic_grade_marginal = true;
        } else if (argument == "--dynamic-factorized-full") {
            options.dynamic_factorized_full = true;
        } else if (argument == "--dynamic-quality-portfolio") {
            options.dynamic_quality_portfolio = true;
            options.dynamic_quality = true;
        } else if (argument == "--dynamic-quality") {
            options.dynamic_quality = true;
        } else if (argument == "--dynamic-beam") {
            options.dynamic_beam = true;
        } else if (argument == "--dynamic-deflate") {
            options.dynamic_deflate = true;
        } else if (argument == "--dynamic-model") {
            options.dynamic_model_path = next_value("--dynamic-model");
            if (options.dynamic_model_path.empty()) fail("empty --dynamic-model path");
        } else if (argument == "--no-dynamic-graph") {
            options.dynamic_graph = false;
        } else if (argument == "--mature-backend") {
            mature_backend = true;
        } else if (argument == "--model-turbo") {
            options.model_turbo = true;
        } else if (argument == "--block-model") {
            options.block_model = next_value("--block-model");
            if (options.block_model.empty()) fail("块模型路径为空");
        } else if (argument == "--joint") {
            options.joint=true;
        } else if (argument == "--swift") {
            swift=true;
        } else if (argument == "--graph-policy") {
            options.graph_policy=next_value("--graph-policy");
            if (options.graph_policy.empty()) fail("需要图生成模型");
        } else if (argument == "--decode-tolerance-bp") {
            const auto s=next_value("--decode-tolerance-bp");
            if(s.empty()||s.size()>3||s.find_first_not_of("0123456789")!=s.npos||std::stoi(s)>100)
                fail("--decode-tolerance-bp expects 0..100 (basis points)");
            options.free_decode_tolerance_bp=std::stoi(s);
        } else if (argument == "--decode-slack") {
            const auto s = next_value("--decode-slack");
            if (s.empty() || s.size()>3 || s.find_first_not_of("0123456789")!=s.npos ||
                std::stoi(s)>100) fail("解码体积容忍度应为 0..100");
            options.decode_slack=std::stoi(s);
            slack_set=true;
        } else if (argument == "--model-speed" || argument == "--model-memory") {
            auto value = next_value(argument.c_str());
            if (value.empty() || value.size() > 3 || value.find_first_not_of("0123456789") != value.npos ||
                std::stoi(value) > 100) fail("模型权重应为 0..100");
            (argument == "--model-speed" ? options.model_speed : options.model_memory) = std::stoi(value);
        } else if (argument == "--beam" || argument == "--dp") {
            const auto value = next_value(argument.c_str());
            if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos)
                fail("搜索参数需要正整数");
            const auto count = std::stoull(value);
            if (argument == "--beam") {
                if (count < 1 || count > 8) fail("--beam 范围为 1..8");
                options.beam_width = static_cast<unsigned>(count);
            } else {
                if (count < 2 || count > 16) fail("--dp 范围为 2..16");
                options.partition_steps = static_cast<unsigned>(count);
            }
        } else if (argument == "--graph") {
            options.explicit_graph = graph_from_text(next_value("--graph"));
        } else if (argument == "--no-auto-layout") {
            options.no_auto_layout = true;
        } else if (argument == "--graph-online" || argument == "--graph-online-single") {
            if (options.graph_online) fail("specify only one online search variant");
            options.graph_online = true;
            options.graph_online_single = argument == "--graph-online-single";
        } else if (argument == "--graph-plan") {
            options.graph_plan_path = next_value("--graph-plan");
            if (options.graph_plan_path.empty()) fail("--graph-plan 需要文件");
        } else if (argument == "--graph-payload-dir") {
            options.graph_payload_dir = next_value("--graph-payload-dir");
            if (options.graph_payload_dir.empty()) fail("--graph-payload-dir 需要目录");
        } else if (argument == "--max-ratio") {
            const auto text = next_value("--max-ratio");
            std::size_t used = 0;
            const double percent = std::stod(text, &used);
            if (used != text.size() || !(percent > 0 && percent <= 100))
                fail("--max-ratio 必须大于 0 且不超过 100");
            options.max_ratio_percent = percent;
        } else if (argument == "--max-ms") {
            const auto text = next_value("--max-ms");
            if (text.empty() || text.find_first_not_of("0123456789") != std::string::npos)
                fail("--max-ms 需要整数毫秒");
            max_ms = std::stoull(text);
            if (!max_ms || max_ms > 604800000) fail("--max-ms 必须为 1 到 604800000");
        } else if (argument == "--max-decode-ms") {
            const auto value=next_value("--max-decode-ms");
            if(value.empty()||value.find_first_not_of("0123456789")!=std::string::npos)fail("invalid decode time budget");
            const auto ms=std::stoull(value);
            if(!ms||ms>604800000)fail("decode time budget outside range");
            options.max_decode_us=ms*1000;
        } else if(argument=="--auto-decode-multiplier") {
            const auto value=next_value("--auto-decode-multiplier"); size_t consumed=0;
            options.auto_decode_multiplier=std::stod(value,&consumed);
            if(consumed!=value.size()||!std::isfinite(options.auto_decode_multiplier)||options.auto_decode_multiplier<0||options.auto_decode_multiplier>100|| (options.auto_decode_multiplier>0&&options.auto_decode_multiplier<1))
                fail("--auto-decode-multiplier expects 0 (disabled) or 1..100");
        } else if(argument=="--max-access-bytes") {
            options.max_access_bytes=parse_size(next_value("--max-access-bytes"));
            if(!options.max_access_bytes)fail("access byte budget must be positive");
        } else if(argument=="--max-access-amplification") {
            const auto s=next_value("--max-access-amplification");
            size_t used=0;options.max_access_amplification=std::stod(s,&used);
            options.access_amplification_explicit=true;
            if(used!=s.size()||!std::isfinite(options.max_access_amplification)||options.max_access_amplification<1)
                fail("access amplification budget must be finite and >=1");
        } else if (argument == "--max-bytes") {
            options.max_archive_bytes = parse_size(next_value("--max-bytes"));
            if (!options.max_archive_bytes) fail("--max-bytes 至少为 1 字节");
        } else if (argument == "--memory") {
            memory = parse_size(next_value("--memory"));
            if (!memory) fail("--memory 不能为零");
        } else if (argument == "--auto-policy") {
            auto_policy = next_value("--auto-policy");
        } else if (argument == "--solid") {
            explicit_solid = true;
            solid_size = parse_size(next_value("--solid"));
        } else if (argument == "--solid-cluster") {
            solid_cluster = true;
        } else if (argument == "--solid-cluster-threshold") {
            solid_cluster_threshold = std::stod(next_value("--solid-cluster-threshold"));
        } else if (argument == "--solid-group-size") {
            solid_group_size = parse_size(next_value("--solid-group-size"));
        } else if (argument == "--dict-from-archive") {
            dict_archive = next_value("--dict-from-archive");
        } else if (argument == "--append") {
            append_archive = next_value("--append");
        } else if (!argument.empty() && argument[0] == '-') {
            fail("未知选项: " + argument);
        } else {
            inputs.push_back(argument);
        }
    }

    const bool product=!legacy_research&&!forecast&&!layout_preview;
    if(product) {
        // Explicitly constrain the supported V9 product surface. Never accept
        // old options and quietly execute some other graph or wire format.
        static const std::set<std::string> supported{
            "-o","--output","-m","--mode","--chunker","-l","--level","-C","--chunk-size",
            "-f","--force","-v","--verbose","--json","--progress-jsonl","--compress-cancel-on-stdin",
            "--dedup","--threads","--routes","--route-goal","--route-trace","--unified-stats",
            "--adaptive-zstd","--no-block-history","--no-container-pool","--archive-budget",
            "--dynamic-model","--no-dynamic-graph","--mature-backend","--decode-tolerance-bp",
            "--graph","--no-auto-layout","--max-ratio","--max-ms","--max-decode-ms",
            "--auto-decode-multiplier","--max-access-bytes","--max-access-amplification",
            "--max-bytes","--memory","--solid","--solid-group-size"
        };
        for(const auto& flag:supplied_options)if(!supported.contains(flag))
            fail(flag+" is not implemented by the V9 product writer");
        if(mode!="fast"&&mode!="balanced"&&mode!="extreme"&&mode!="store"&&mode!="auto")
            fail("V9 supports fast, balanced, extreme, store (auto is balanced)");
        if(chunker!="fixed")fail("V9 requires the fixed chunker");
        if(!options.route_model.empty()&&options.route_model!="unified")
            fail("V9 supports only --routes unified");
        if(options.route_goal!="balanced"&&options.route_goal!="size")
            fail("V9 uses size-first selection; use --decode-tolerance-bp for optional faster decode");
        if(level!=6)fail("V9 profile determines search budget; use an explicit graph for a codec level");
        if(archive_budget_name!="auto"&&archive_budget_name!="audit")
            fail("V9 supports --archive-budget auto or audit");
        if(custom_chunk&& (chunk_size<4096||chunk_size>(32u<<20)))
            fail("V9 object chunk size must be 4 KiB..32 MiB");
        if(solid_size>(32u<<20)||solid_group_size>(32u<<20))
            fail("V9 solid limits must not exceed 32 MiB");
        if(!options.dynamic_model_path.empty()&&!mature_backend)
            fail("--dynamic-model requires --mature-backend");
        if(!options.explicit_graph.empty()&&
           (mode=="store"||options.adaptive_zstd||!options.dynamic_graph||
            !options.dynamic_model_path.empty()||solid_size||solid_group_size))
            fail("--graph conflicts with another graph/backend or solid layout constraint");
        if(mode=="store"&&(options.adaptive_zstd||!options.dynamic_model_path.empty()))
            fail("store mode conflicts with adaptive Zstd or a dynamic model");
        if(dedup&&(!options.block_history||options.no_container_pool))
            fail("--dedup conflicts with disabled sharing");
        options.route_model="unified";
        options.auto_archive_budget=true;options.balanced_archive_budget=false;
        options.access_archive_budget=false;mature_backend=true;
    }
    if(!product) {
#ifdef AC_WITH_ZSTD
    // One automatic engine. Keep manual graphs, legacy native modes and
    // external evaluation models available for reproducible comparisons.
    if (options.course.kind.empty() && !options.course_stats_dp && !options.graph_online && (!explicit_mode || mode=="fast" || mode=="balanced" || mode=="extreme") && options.route_model.empty() && !forecast && !swift &&
        !options.adaptive_zstd && !options.joint && !options.mst && !solid_cluster &&
        !options.partition_steps && !options.beam_width &&
        !options.adaptive_search && options.block_model.empty() && options.second_model.empty() &&
        options.graph_policy.empty() && options.explicit_graph.empty() && append_archive.empty() &&
        !auto_dict_size && dict_file.empty() && dict_archive.empty() && !options.decode_slack &&
        (!similar || mature_backend) && parse_chunker_kind(chunker)==ChunkerKind::Fixed &&
        chunk_size<=(mature_backend ? (128u<<20) : (4u<<20)) &&
        solid_group_size<=(mature_backend ? (128u<<20) : (4u<<20)) &&
        solid_size<=(mature_backend ? (128u<<20) : (4u<<20)) &&
        !options.model_turbo && auto_policy.empty())
        options.route_model="unified";
    for (auto legacy:{"stride","adaptive","sampled","anchors","compact","regions","reuse"})
        if (!similar && options.route_model==legacy) options.route_model="unified";
#endif
    }
    // All ordinary profiles use the same object search; only budget differs.
    if(!legacy_research && options.route_model=="unified"&&!forecast&&!layout_preview &&
       append_archive.empty()&&!options.stream_layout_guard&&!options.layout_search&&options.solid_order_search.empty()&&
       !options.dynamic_quality&&!options.dynamic_quality_portfolio&&!options.dynamic_beam&&!options.dynamic_deflate&&options.dynamic_model_path.empty()&&
       !options.schema_groups&&!options.mst&&!options.solid_dp&&!options.partition_steps){
        options.auto_archive_budget=true;options.balanced_archive_budget=false;options.access_archive_budget=false;mature_backend=true;
    }
    if ((!options.block_history || !options.dynamic_graph || options.dynamic_quality || options.dynamic_beam || options.dynamic_deflate || !options.dynamic_model_path.empty()) && !mature_backend)
        fail("history/graph ablations require --mature-backend");
    if (options.dynamic_grade_marginal && !options.dynamic_quality)
        fail("--dynamic-grade-marginal requires --dynamic-quality or --dynamic-quality-portfolio");
    if (options.dynamic_factorized_full && !options.dynamic_quality)
        fail("--dynamic-factorized-full requires --dynamic-quality or --dynamic-quality-portfolio");
    if (options.dynamic_quality && !options.dynamic_graph)
        fail("--dynamic-quality contradicts --no-dynamic-graph");
    if (options.dynamic_beam && !options.dynamic_graph)
        fail("--dynamic-beam contradicts --no-dynamic-graph");
    if (options.dynamic_deflate && !options.dynamic_graph)
        fail("--dynamic-deflate contradicts --no-dynamic-graph");
    if (!options.dynamic_graph && !options.dynamic_model_path.empty())
        fail("--dynamic-model contradicts --no-dynamic-graph");
    if ((options.compact_metadata || options.auto_small_metadata || options.joint_small_metadata) && (!mature_backend || layout_preview || forecast || !append_archive.empty()))
        fail("--compact-metadata requires new mature compression; cannot append or preview");
    const bool custom_auto=options.auto_archive_budget && !options.free_search_audit;
    options.container_pool_custom_layout=custom_auto && (custom_chunk || explicit_solid || solid_group_size);
    options.custom_group_member=explicit_solid;options.custom_group_capacity=solid_group_size!=0;
    const bool custom_auto_layout_ok=custom_auto &&
        (!custom_chunk || chunk_size<=(32u<<20)) && solid_size<=(32u<<20) &&
        solid_group_size<=(32u<<20);
    if(!product && (options.auto_archive_budget || options.balanced_archive_budget || options.access_archive_budget) && (!mature_backend || (!options.dynamic_graph && !options.auto_archive_budget) || disable_layout_search ||
        options.stream_layout_guard || options.layout_search || !options.solid_order_search.empty() || (options.no_auto_layout && !custom_auto_layout_ok) ||
        (explicit_solid && !custom_auto_layout_ok) || solid_cluster || options.schema_groups || options.mst || options.solid_dp ||
        options.partition_steps || !append_archive.empty() || layout_preview || forecast || dedup || similar ||
        chunker!="fixed" || !options.course.kind.empty() || !options.explicit_graph.empty() || !options.graph_plan_path.empty() ||
        options.graph_online || options.dynamic_quality || options.dynamic_quality_portfolio || options.dynamic_deflate ||
        options.dynamic_beam || !options.dynamic_model_path.empty() || ((custom_chunk || solid_group_size) && !custom_auto_layout_ok)))
        fail("--archive-budget requires new mature default layout without competing overrides (auto accepts --no-dynamic-graph as its matched floor control)");
    if(options.stream_layout_guard && (!mature_backend || !options.dynamic_graph || options.layout_search ||
        disable_layout_search || !options.solid_order_search.empty() || options.no_auto_layout ||
        explicit_solid || solid_cluster || options.schema_groups || options.mst || options.solid_dp ||
        options.partition_steps || !append_archive.empty() || layout_preview || forecast || threads!=1 ||
        dedup || similar || chunker!="fixed" || !options.course.kind.empty() || !options.explicit_graph.empty() ||
        !options.graph_plan_path.empty() || options.graph_online || options.compact_metadata || options.auto_small_metadata || options.joint_small_metadata ||
        (custom_chunk && chunk_size>(4u<<20)) || solid_group_size>(4u<<20)))
        fail("--stream-layout-guard requires single-threaded mature dynamic fixed layout without competing overrides; max frame 4MiB");
    if(disable_layout_search&&options.layout_search)fail("conflicting layout-search switches");
    if (options.layout_search && !options.solid_order_search.empty())
        fail("choose --layout-search or --solid-order-search for independent ablation");
    if ((options.layout_search || !options.solid_order_search.empty()) &&
        (!mature_backend || layout_preview || options.no_auto_layout || explicit_solid ||
         solid_cluster || options.schema_groups || options.mst || options.solid_dp || options.partition_steps))
        fail("--solid-order-search requires mature default solid layout; incompatible with explicit layout controls");
    if (layout_preview && (options.dynamic_quality || options.dynamic_beam || options.dynamic_deflate || !options.dynamic_model_path.empty()))
        fail("--dynamic-model requires actual compression, not layout preview");
    if (mature_backend && similar && !options.block_history)
        fail("--similar contradicts --no-block-history");
    const bool course = !options.course.kind.empty();
    if (!course && (options.course_stats_dp || course_knobs || !course_trace_path.empty() || !course_run_id.empty()))
        fail("course options require --course-search");
    if (course) {
        if (force || forecast || layout_preview || swift || !append_archive.empty() ||
            !options.route_model.empty() || options.graph_online || !options.graph_plan_path.empty() ||
            !options.graph_payload_dir.empty() || !options.explicit_graph.empty() ||
            !options.graph_policy.empty() || !options.block_model.empty() || !options.second_model.empty() ||
            options.adaptive_zstd || options.model_turbo || options.adaptive_search || options.schema_groups ||
            options.partition_steps || options.beam_width || options.solid_dp || options.joint ||
            auto_dict_size || !dict_file.empty() || !dict_archive.empty() || !auto_policy.empty() ||
            mode!="balanced" || parse_chunker_kind(chunker)!=ChunkerKind::Fixed)
            fail("course search requires a new archive with no legacy search, model, or dictionary");
        if (chunk_size>(1u<<20) || solid_group_size>(1u<<20) || solid_size>(1u<<20))
            fail("course archive block/group cap is 1 MiB");
        // Legacy --course-partition silently turns on a 64 KiB solid threshold.
        // The decoupled v2 layout forbids that: solid grouping requires an
        // explicit --solid (the goal document's "禁止静默修改 solid_threshold").
        if (options.course_layout_version==1 && options.course_stats_dp && !solid_size) solid_size=64u<<10;
        validate_course_search(options.course);
    }
    if (options.graph_online && (forecast || !append_archive.empty()))
        fail("graph-online supports new archives only, not append or forecast");
    if (options.route_goal!="balanced" && options.route_goal!="size" && options.route_goal!="decode")
        fail("图路由目标无效");
    if (mature_backend && (options.route_model!="unified" || forecast))
        fail("--mature-backend 仅支持新的 --routes unified 压缩（课程档请用 --course-backend mature）");
    if (!options.route_trace_path.empty() && (options.route_model!="unified" || forecast))
        fail("--route-trace 仅支持非预估的 --routes unified");
    if (options.unified_full_guard && (options.route_model!="unified" || forecast))
        fail("--unified-full-guard 仅支持非预估的 --routes unified");
    if (options.unified_stats && (options.route_model!="unified" || forecast))
        fail("--unified-stats 仅支持非预估的 --routes unified");
    if (options.schema_groups) {
        if (!solid_size) solid_size=256u<<10;
        if (!solid_group_size) solid_group_size=std::max<uint64_t>(solid_size,1u<<20);
        if (solid_cluster || options.mst || options.solid_dp || options.joint || swift ||
            mode=="dense" || options.model_turbo || solid_size>solid_group_size)
            fail("结构分组与其他排序策略不兼容，文件阈值不能超过组大小");
    }
    if (forecast || options.route_goal!="balanced") {
        if (options.route_model.empty() || options.route_model=="rules" || options.route_model=="full" || options.route_model=="stride" || options.route_model=="adaptive" || options.route_model=="sampled" || options.route_model=="anchors" || options.route_model=="compact" || (options.route_model=="unified" && forecast) || options.route_model=="regions" || options.route_model=="reuse")
            fail("预测需要 --routes 模型，目标选择支持模型或 unified");
    }
    if (!timing.empty() && (!forecast || threads!=1)) fail("--timing 仅支持单线程 --forecast");
    if (forecast && (dedup || progress_jsonl || !output.empty())) fail("预估不支持去重、进度或输出文件");
    if (!product && !options.route_model.empty() && (options.adaptive_zstd || swift || (mode!="balanced" && !(custom_auto && options.route_model=="unified" && (mode=="fast" || mode=="extreme"))) ||
        options.joint || options.mst || solid_cluster || options.partition_steps ||
        options.beam_width || options.adaptive_search || !options.block_model.empty() ||
        !options.second_model.empty() || !options.graph_policy.empty() || !options.explicit_graph.empty() ||
        !append_archive.empty() || auto_dict_size || !dict_file.empty() || !dict_archive.empty() ||
        options.decode_slack || (similar && !mature_backend && options.route_model!="adaptive") || parse_chunker_kind(chunker)!=ChunkerKind::Fixed ||
        chunk_size>(mature_backend ? (128u<<20) : (4u<<20)) ||
        solid_group_size>(mature_backend ? (128u<<20) : (4u<<20)) ||
        solid_size>(mature_backend ? (128u<<20) : (4u<<20))))
        fail("--routes 需要固定块和独立选型，块和组最大 4 MiB（--mature-backend 最大 128 MiB）");
    if (!product && options.adaptive_zstd && (swift || mode!="balanced" || options.joint ||
        !options.block_model.empty() || !options.graph_policy.empty() || options.beam_width ||
        options.adaptive_search || !options.explicit_graph.empty() || auto_dict_size ||
        !dict_file.empty() || !dict_archive.empty() || options.partition_steps || options.solid_dp ||
        similar || chunk_size>(64u<<20) || solid_group_size>(64u<<20) || solid_size>(64u<<20) ||
        (parse_chunker_kind(chunker)==ChunkerKind::FastCdc && chunk_size>(16u<<20))))
        fail("--adaptive-zstd 使用独立选型，块和固实组最大 64 MiB，不兼容其他搜索或字典");
    if (options.adaptive_search && !options.beam_width) options.beam_width = 2;
    if (options.joint) {
        options.mst=true;
        options.solid_dp=true;
        solid_cluster=true;
        if (!solid_size) solid_size=256u<<10;
        if (!solid_group_size) solid_group_size=std::max<uint64_t>(solid_size,1u<<20);
        if (!options.partition_steps) options.partition_steps=3;
    }
    if (swift) {
        if (!options.graph_policy.empty() || !options.block_model.empty() ||
            options.beam_width || auto_dict_size || !dict_file.empty() ||
            !dict_archive.empty() || options.joint || mode!="balanced")
            fail("--swift 使用独立的自动选图策略，请勿与其他模式、搜索、模型或字典混用");
        options.graph_policy=":swift:";
        if (!slack_set) options.decode_slack=1;
        if (!solid_size) solid_size=std::min<uint64_t>(1u<<20,solid_group_size ? solid_group_size : 1u<<20);
        if (!solid_group_size) solid_group_size=std::max<uint64_t>(solid_size,4u<<20);
        if (solid_size>(64u<<20) || solid_group_size>(64u<<20) || chunk_size>(64u<<20))
            fail("--swift 最大块和分组为 64 MiB");
    }
    if (options.solid_dp && !solid_size) fail("--solid-dp 需要 --solid");
    if (options.model_speed + options.model_memory > 100) fail("权重之和超过 100");
    if (options.model_turbo && options.block_model.empty()) fail("--model-turbo 需要块模型");
    if (options.model_speed && options.block_model.empty()) fail("--model-speed 需要块模型");
    if (!options.block_model.empty() && !options.explicit_graph.empty()) fail("块模型与指定图互斥");
    if (!options.explicit_graph.empty() && (options.beam_width || auto_dict_size ||
        !dict_file.empty() || !dict_archive.empty())) fail("指定计算图与束搜索、自动前置字典互斥");
    if (layout_preview && (forecast || !output.empty() || progress_jsonl || options.route_model!="unified" ||
        solid_size || !append_archive.empty())) fail("--layout-preview requires unified without output");
    if (!forecast && !layout_preview && output.empty()) fail("未指定输出归档路径（-o）");
    if (inputs.empty()) fail("未指定输入文件或目录");
    const bool has_lzma2 = CodecRegistry::instance().find("lzma2.xz.v1") != nullptr;
    if (mature_backend && !has_lzma2)
        fail("--mature-backend 需要启用 liblzma 的构建（AC_XF_ENABLE_LZMA）");
    for (const auto& terminal : options.course.terminals)
        if (terminal.find("lzma2.") != std::string::npos && !has_lzma2)
            fail("课程配置使用 LZMA2，但此构建未启用 liblzma（AC_XF_ENABLE_LZMA）");

    const auto start = std::chrono::steady_clock::now();
    if (max_ms) options.deadline = start + std::chrono::milliseconds(max_ms);
    options.auto_archive_started = start;
    if(!max_ms && options.auto_archive_budget && !options.free_search_audit) {
        options.auto_archive_default_deadline=true;
        options.deadline=start+std::chrono::seconds(480); // scan is inside the budget
    }
    options.resource_memory_bytes=memory;
    limit_process_memory(memory);
    options.mode = parse_mode(product&&mode=="auto"?"balanced":mode);
    if ((!options.graph_policy.empty() || options.joint) &&
        (!options.explicit_graph.empty() || options.model_turbo ||
         options.mode==CompressionMode::Dense || options.mode==CompressionMode::Store))
        fail("自动生成和联合规划与固定图、高密度、仅存储及外部加速互斥");
    if (options.mode == CompressionMode::Dense) {
        if (!options.block_model.empty() || !options.explicit_graph.empty() || options.beam_width ||
            auto_dict_size || !dict_file.empty() || !dict_archive.empty() || options.partition_steps ||
            options.solid_dp || similar) fail("高密度模式使用独立的自研编码器和固实分组");
        if (!custom_chunk) chunk_size = 16u << 20;
        if (!solid_size) solid_size = solid_group_size ? solid_group_size : 16u << 20;
        if (!solid_group_size) solid_group_size = std::max<uint64_t>(16u << 20, solid_size);
        if (solid_group_size > (64u << 20) || solid_size > (64u << 20) ||
            chunk_size > (64u << 20) || (parse_chunker_kind(chunker) == ChunkerKind::FastCdc &&
            chunk_size > (16u << 20))) fail("高密度模式块和固实组上限为 64 MiB");
    }
    options.level = level;
    if (!custom_chunk && (options.route_model=="regions" ||
        (options.route_model=="unified" && options.route_goal!="decode" && !options.no_auto_layout &&
         !solid_size && !similar && !dedup && !forecast)))
        chunk_size=(options.route_model=="unified" && options.route_goal=="balanced") ? 2u<<20 : 4u<<20;
    const bool custom_solid_group=solid_group_size!=0;
    if (mature_backend) {
        // Mature quality bundle: one larger window lets LZMA2 see the whole
        // ordinary file/group, while small files may still share a solid block.
        // Explicit -C/--solid/--solid-group-size values always win.
        if (!custom_chunk) chunk_size=128u<<20;
        // Explicit zero requests automatic global grouping, independently of
        // reference search; --no-auto-layout explicitly requests fixed blocks.
        if (!solid_size && !explicit_solid && !layout_preview && !options.no_auto_layout) {
            solid_size=256u<<10;
            // Only the default mature layout is negotiated. Explicit layouts stay controls.
            if(!options.stream_layout_guard && !disable_layout_search && options.dynamic_graph && append_archive.empty() && !forecast && options.solid_order_search.empty() &&
               !solid_cluster && !options.schema_groups && !options.mst && !options.solid_dp && !options.partition_steps)
                options.layout_search=true;
        }
        if (!solid_group_size) solid_group_size=std::max<std::uint64_t>(16u<<20,solid_size);
        if(options.auto_archive_budget){
            options.layout_search=false;
            options.joint_small_metadata=true;
            if(!explicit_solid)solid_size=1u<<20;
            if(!custom_solid_group)solid_group_size=32u<<20;
            if(!custom_chunk)chunk_size=32u<<20;
            if(solid_size>solid_group_size)fail("auto solid member threshold exceeds group size");
        }
        if(options.stream_layout_guard){chunk_size=std::min<uint64_t>(chunk_size,4u<<20);solid_group_size=std::min<uint64_t>(solid_group_size,4u<<20);}
    }
    options.chunk_size = chunk_size;
    options.mature_backend = mature_backend;
    options.chunker = parse_chunker_kind(chunker);
    options.dedup = dedup;
    options.similar = similar && !mature_backend; // mature writer handles it for both solid and ordinary chunks
    if (threads < 1 || threads > 32) fail("--threads 必须在 1..32 之间");
    options.threads = threads;
    if (auto_dict_size > 32000) fail("--auto-dict 不能超过 32000 字节");
    options.auto_dict_size = static_cast<std::uint32_t>(auto_dict_size);
    options.auto_policy_path = auto_policy;
    if (solid_size > (1ull << 30)) fail("--solid 不能超过 1 GiB");
    options.solid_threshold = static_cast<std::uint32_t>(solid_size);
    options.solid_cluster = solid_cluster;
    if (solid_cluster_threshold < 0.0 || solid_cluster_threshold > 1.0) {
        fail("--solid-cluster-threshold 必须在 0..1 之间");
    }
    options.solid_cluster_threshold = solid_cluster_threshold;
    if (solid_group_size > (1ull << 30)) fail("--solid-group-size 不能超过 1 GiB");
    options.solid_group_size = static_cast<std::uint32_t>(solid_group_size);
    if (!dict_file.empty() && !dict_archive.empty()) {
        fail("--dict-file 与 --dict-from-archive 不能同时使用");
    }
    if (!dict_archive.empty()) {
        ArchiveReader base(dict_archive);
        const std::vector<Bytes>& dictionaries = base.dictionaries();
        if (dictionaries.empty()) {
            fail("该归档没有全局字典（需要 V2 且启用共享字典）: " + dict_archive);
        }
        Bytes dictionary;
        for (const Bytes& item : dictionaries) {
            if (dictionary.size() + item.size() > 32000) {
                fail("归档中的字典合计超过 32000 字节，无法复用");
            }
            dictionary.insert(dictionary.end(), item.begin(), item.end());
        }
        options.dictionary_b64 = base64_encode(ByteView(dictionary));
    }
    if (!dict_file.empty()) {
        std::ifstream input(path_from_utf8(dict_file), std::ios::binary);
        if (!input) fail("无法打开字典文件: " + dict_file);
        input.seekg(0, std::ios::end);
        const std::streamoff size = input.tellg();
        if (size <= 0) fail("字典文件为空: " + dict_file);
        if (size > 32000) fail("字典文件不能超过 32000 字节: " + dict_file);
        input.seekg(0, std::ios::beg);
        Bytes dictionary(static_cast<std::size_t>(size));
        input.read(reinterpret_cast<char*>(dictionary.data()),
                   static_cast<std::streamsize>(dictionary.size()));
        if (!input) fail("读取字典文件失败: " + dict_file);
        options.dictionary_b64 = base64_encode(ByteView(dictionary));
    }

    if (cancel_compress_on_stdin && !progress_jsonl) fail("压缩协作取消需要 --progress-jsonl");
    std::unique_ptr<CourseTraceFile> course_trace;
    if (course) {
        check_course_destination(path_from_utf8(output),inputs);
        if (!course_trace_path.empty()) {
            const auto dst=path_from_utf8(course_trace_path);
            check_course_destination(dst,inputs);
            if (same_course_path(std::filesystem::weakly_canonical(dst),
                                 std::filesystem::weakly_canonical(path_from_utf8(output))))
                fail("course trace and archive must have different paths");
            course_trace=std::make_unique<CourseTraceFile>(dst,course_run_id);
            options.course.trace=[&](const CourseSearchEvent& e) {
                std::ostringstream f;
                f.imbue(std::locale::classic());
                f << "\"kind\":\"" << json_escape(e.kind) << "\",\"block_id\":" << e.block_id
                  << ",\"block_key\":\"" << json_escape(e.block_key)
                  << "\",\"state_id\":\"" << json_escape(e.state_id)
                  << "\",\"parent_id\":\"" << json_escape(e.parent_id)
                  << "\",\"reason\":\"" << json_escape(e.reason)
                  << "\",\"complete\":" << (e.complete?"true":"false")
                  << ",\"metrics\":{\"cost\":" << e.cost << ",\"expanded\":" << e.expanded
                  << ",\"probes\":" << e.probes << ",\"probe_bytes\":" << e.probe_bytes
                  << ",\"cache_hits\":" << e.cache_hits
                  << ",\"full_calls\":" << e.full_calls << ",\"full_bytes\":" << e.full_bytes
                  << ",\"transform_bytes\":" << e.transform_bytes
                  << ",\"verify_calls\":" << e.verify_calls << ",\"verify_bytes\":" << e.verify_bytes
                  << ",\"work_bytes\":" << e.work_bytes
                  << ",\"sample_train\":" << e.sample_train << ",\"sample_valid\":" << e.sample_valid
                  << ",\"sample_reviews\":" << e.sample_reviews << "}";
                course_trace->write("search",f.str());
            };
            options.course_dp_trace=[&](const CourseDpTrace& e) {
                const auto number=[](double x) { return std::isfinite(x) ? std::to_string(x):"null"; };
                std::ostringstream f;
                f.imbue(std::locale::classic());
                f << "\"kind\":\"" << (e.selected?"selected":"transition")
                  << "\",\"scope\":\"" << json_escape(e.scope) << "\",\"block_id\":" << e.logical_id
                  << ",\"window_offset\":" << e.window_offset << ",\"j\":" << e.j
                  << ",\"i\":" << e.prev << ",\"prev\":" << e.prev
                  << ",\"selected\":" << (e.selected?"true":"false")
                  << ",\"feasible\":" << (e.feasible?"true":"false")
                  << ",\"metrics\":{\"prefix_cost\":" << number(e.prefix_cost)
                  << ",\"segment_cost\":" << number(e.segment_cost)
                  << ",\"total\":" << number(e.total) << "}";
                course_trace->write("dp",f.str());
            };
        }
    }
    ArchiveWriter writer(output, options, force);
    writer.set_cancel_on_stdin(cancel_compress_on_stdin);
    if (!append_archive.empty()) writer.import_archive(append_archive);
    if (progress_jsonl) {
        writer.set_progress_callback([&](const ArchiveProgress& progress) {
            const double percent =
                progress.total_bytes == 0
                    ? 0.0
                    : 100.0 * static_cast<double>(progress.processed_bytes) /
                          static_cast<double>(progress.total_bytes);
            std::cout << "{\"event\":\"progress\",\"stage\":\""
                      << json_escape(progress.stage) << "\",\"current\":\""
                      << json_escape(progress.current_path) << "\","
                      << "\"processed_bytes\":" << progress.processed_bytes << ","
                      << "\"total_bytes\":" << progress.total_bytes << ","
                      << "\"percent\":" << percent << ","
                      << "\"files_done\":" << progress.files_done << ","
                      << "\"files_total\":" << progress.files_total << ","
                      << "\"chunks\":" << progress.chunks << ","
                      << "\"compressed_bytes\":" << progress.compressed_bytes << "}\n";
            std::cout.flush();
        });
        std::cout << "{\"event\":\"start\",\"mode\":\"" << to_string(options.mode)
                  << "\",\"chunker\":\"" << to_string(options.chunker) << "\","
                  << "\"dedup\":" << (options.dedup ? "true" : "false") << "}\n";
        std::cout.flush();
    }
    for (const std::string& input : inputs) {
        writer.add_path(path_from_utf8(input));
    }
    // Both reports describe the one scan the writer already performed.
    const std::string input_metadata_sha256 =
        append_archive.empty() && (forecast || json || progress_jsonl || layout_preview)
            ? writer.scanned_input_metadata_id()
            : std::string{};
    if (layout_preview) {
        std::cout<<"{\"input_metadata_sha256\":\""<<input_metadata_sha256<<"\",\"files\":[";
        bool first=true;
        for (const auto& f:writer.preview_files()) {
            if (!first) std::cout<<",";
            first=false;
            std::cout<<"{\"path\":\""<<json_escape(f.path)<<"\",\"bytes\":"<<f.bytes
                     <<",\"group\":"<<f.group<<",\"linked\":"<<f.linked<<"}";
        }
        std::cout<<"]}\n";
        return 0;
    }
    if (forecast) {
        const auto p=writer.forecast();
        double enc=0,dec=0;
        if (!timing.empty()) {
            std::ifstream input(path_from_utf8(timing));
            std::string magic;
            if (!(input>>magic) || magic!="ACTIME1") fail("无效的时间校准模型");
            auto estimate=[&](double work) {
                double total=0;
                for (double feature:{1.,p.raw/1048576.,double(p.files),double(p.blocks),work}) {
                    double coef;
                    if (!(input>>coef) || !std::isfinite(coef) || coef<0 || coef>1e6)
                        fail("无效的时间校准参数");
                    total+=coef*feature;
                }
                return total;
            };
            enc=estimate(p.encode_ms);
            dec=estimate(p.decode_ms);
            if (input>>magic) fail("时间校准模型有额外数据");
        }
        std::cout<<"{\"raw_bytes\":"<<p.raw<<",\"files\":"<<p.files<<",\"blocks\":"<<p.blocks
                 <<",\"prefix_bytes\":"<<p.samples<<",\"candidate_trials\":"<<p.trials
                 <<",\"estimated_archive_bytes\":"<<p.bytes
                 <<",\"estimated_ratio\":"<<(p.raw ? double(p.bytes)/p.raw : 0.)
                 <<",\"estimated_encode_work_ms\":"<<p.encode_ms
                 <<",\"estimated_decode_work_ms\":"<<p.decode_ms;
        if (!timing.empty())
            std::cout<<",\"estimated_compress_ms\":"<<enc<<",\"estimated_extract_ms\":"<<dec;
        if (!input_metadata_sha256.empty())
            std::cout<<",\"input_metadata_sha256\":\""<<input_metadata_sha256<<"\"";
        std::cout<<"}\n";
        return 0;
    }
    CompressReport report = writer.finish();
    const auto end = std::chrono::steady_clock::now();
    report.elapsed_ms =
        std::chrono::duration<double, std::milli>(end - start).count();

    auto print_json_report = [&](bool result_event) {
        std::cout << "{";
        if (result_event) std::cout << "\"event\":\"result\",";
        std::cout << "\"archive\":\"" << json_escape(output) << "\",";
        std::cout << "\"mode\":\"" << to_string(options.mode) << "\",";
        std::cout << "\"chunker\":\"" << to_string(options.chunker) << "\",";
        std::cout << "\"dedup\":" << ((options.dedup || report.joint_dedup) ? "true" : "false") << ",";
        std::cout << "\"entries\":" << report.entries << ",";
        std::cout << "\"files\":" << report.files << ",";
        std::cout << "\"directories\":" << report.directories << ",";
        std::cout << "\"chunks\":" << report.chunks << ",";
        std::cout << "\"unique_chunks\":" << report.unique_chunks << ",";
        std::cout << "\"route_total\":"<<report.route_total<<",\"route_tried\":"<<report.route_tried
                  <<",\"route_wins\":"<<report.route_wins<<",\"route_rejected\":"<<report.route_rejected<<",";
        // V9 counters are all-plan trace sums, not counts of the selected
        // archive's physical objects. Expose them even without --unified-stats.
        std::cout << "\"unified_blocks\":" << report.unified_blocks
                  << ",\"unified_profile_bytes\":" << report.unified_profile_bytes
                  << ",\"unified_probe_calls\":" << report.unified_probe_calls
                  << ",\"unified_probe_input_bytes\":" << report.unified_probe_input_bytes
                  << ",\"unified_baseline_sample_bytes\":" << report.unified_baseline_sample_bytes
                  << ",\"unified_baseline_validation_bytes\":" << report.unified_baseline_validation_bytes
                  << ",\"unified_no_budget_blocks\":" << report.unified_no_budget_blocks << ",";
        if (options.unified_stats) {
            std::cout << "\"unified_stats\":{\"blocks\":" << report.unified_blocks
                      << ",\"profile_bytes\":" << report.unified_profile_bytes
                      << ",\"probe_calls\":" << report.unified_probe_calls
                      << ",\"probe_input_bytes\":" << report.unified_probe_input_bytes
                      << ",\"baseline_sample_bytes\":" << report.unified_baseline_sample_bytes
                      << ",\"baseline_validation_bytes\":" << report.unified_baseline_validation_bytes
                      << ",\"high_entropy_sparse\":" << report.unified_high_entropy_sparse
                      << ",\"full_guard_blocks\":" << report.unified_full_guard_blocks
                      << ",\"verified_blocks\":" << report.unified_verified_blocks
                      << ",\"baseline_blocks\":" << report.unified_baseline_blocks
                      << ",\"no_budget_blocks\":" << report.unified_no_budget_blocks
                      << "},";
        }
        std::cout << "\"search_calls\":" << report.search_calls << ",";
        std::cout << "\"search_layers\":" << report.search_layers << ",";
        std::cout << "\"proposal\":\"" << json_escape(report.proposal) << "\",";
        std::cout << "\"generated\":" << report.generated << ",";
        std::cout << "\"accepted\":" << report.accepted << ",";
        std::cout << "\"speed_swaps\":" << report.speed_swaps << ",";
        std::cout << "\"decode_tolerance_bp\":" << options.free_decode_tolerance_bp << ",";
        std::cout << "\"free_strict_archive_bytes\":" << report.free_strict_archive_bytes << ",";
        std::cout << "\"free_fast_archive_bytes\":" << report.free_fast_archive_bytes << ",";
        std::cout << "\"free_all_fast_archive_bytes\":" << report.free_all_fast_archive_bytes << ",";
        std::cout << "\"free_measured_archive_plans\":" << report.free_measured_archive_plans << ",";
        std::cout << "\"free_fast_blocks\":" << report.free_fast_blocks << ",";
        std::cout << "\"decode_slack\":" << options.decode_slack << ",";
        std::cout << "\"model_blocks\":" << report.model_blocks << ",";
        std::cout << "\"model_fallbacks\":" << report.model_fallbacks << ",";
        std::cout << "\"pruned\":" << report.pruned << ",";
        std::cout << "\"block_history\":" << (options.mature_backend && options.block_history ? "true" : "false") << ",";
        std::cout << "\"dynamic_graph\":" << (options.mature_backend && options.dynamic_graph ? "true" : "false") << ",";
        std::cout << "\"archive_version\":" << report.archive_version << ",";
        std::cout << "\"unified_layout_winner\":\""<<json_escape(report.unified_layout_winner)<<"\","
                  << "\"unified_selected_wire_bytes\":"<<report.unified_selected_wire_bytes<<","
                  << "\"unified_selected_decode_us\":"<<report.unified_selected_decode_us<<","
                  << "\"unified_selected_access_bytes\":"<<report.unified_selected_access<<","
                  << "\"unified_selected_access_amplification\":"<<report.unified_selected_access_amplification<<","
                  << "\"unified_memory_budget\":"<<report.unified_memory_budget<<","
                  << "\"unified_object_capacity\":"<<report.unified_object_capacity<<","
                  << "\"unified_decode_budget_us\":"<<report.unified_decode_budget_us<<","
                  << "\"unified_auto_decode_multiplier\":"<<report.unified_auto_decode_multiplier<<","
                  << "\"unified_incumbent_decode_us\":"<<report.unified_incumbent_decode_us<<","
                  << "\"unified_pareto_candidates\":"<<report.unified_pareto_candidates<<","
                  << "\"unified_incumbent_finalize_us\":"<<report.unified_incumbent_finalize_us<<","
                  << "\"unified_finalize_us\":"<<report.unified_finalize_us<<","
                  << "\"unified_full_writes\":"<<report.unified_full_writes<<","
                  << "\"unified_incremental_explored\":"<<report.unified_incremental_explored<<","
                  << "\"unified_incremental_improved\":"<<report.unified_incremental_improved<<","
                  << "\"unified_incremental_inherited\":"<<report.unified_incremental_inherited<<","
                  << "\"unified_access_budget\":"<<report.unified_access_budget<<","
                  << "\"unified_access_amplification_budget\":"<<report.unified_access_amplification_budget<<","
                  << "\"unified_exploration_fraction\":"<<report.unified_exploration_fraction<<","
                  << "\"unified_workers\":"<<report.unified_workers<<","
                  << "\"unified_cache_hits\":"<<report.unified_cache_hits<<","
                  << "\"unified_cache_reused_raw\":"<<report.unified_cache_reused_raw<<","
                  << "\"unified_cache_peak_bytes\":"<<report.unified_cache_peak_bytes<<",\"unified_layout_diagnostics\":[";
        for(size_t i=0;i<report.unified_layout_diagnostics.size();++i){
            if(i)std::cout<<',';
            std::cout<<'"'<<json_escape(report.unified_layout_diagnostics[i])<<'"';
        }
        std::cout<<"],\"unified_layout_candidates\":[";
        for(size_t i=0;i<report.unified_layout_candidates.size();++i){
            if(i)std::cout<<',';
            const auto& c=report.unified_layout_candidates[i];
            std::cout<<"{\"name\":\""<<json_escape(c.name)<<"\",\"disposition\":\""<<json_escape(c.disposition)
                     <<"\",\"reason\":\""<<json_escape(c.reason)<<"\",\"objects\":"<<c.objects
                     <<",\"raw_read_bytes\":"<<c.raw_read_bytes<<",\"shared_bytes\":"<<c.shared_bytes
                     <<",\"estimated_bytes\":"<<c.estimated_bytes<<",\"actual_bytes\":"<<c.actual_bytes
                     <<",\"access_bytes\":"<<c.access_bytes<<",\"access_amplification\":"<<c.access_amplification
                     <<",\"encode_us\":"<<c.encode_us<<",\"decode_us\":"<<c.decode_us
                     <<",\"sampled_ranges\":"<<c.sampled_ranges<<",\"unexamined_ranges\":"<<c.unexamined_ranges
                     <<",\"pricing_probe_us\":"<<c.probe_us<<",\"pricing_sample_bytes\":"<<c.probe_sample_bytes
                     <<",\"object_cache_hits\":"<<c.cache_hits<<"}";
        }
        std::cout<<"],";
        std::cout << "\"container_pool_files\":" << report.container_pool_files << ","
                  << "\"container_pool_frames\":" << report.container_pool_frames << ","
                  << "\"container_pool_raw\":" << report.container_pool_raw << ","
                  << "\"container_pool_duplicates\":" << report.container_pool_duplicates << ","
                  << "\"container_pool_duplicate_count\":" << report.container_pool_duplicate_count << ","
                  << "\"container_pool_charge\":" << report.container_pool_charge << ","
                  << "\"container_pool_direct_charge\":" << report.container_pool_direct_charge << ","
                  << "\"container_pool_reason\":\"" << json_escape(report.container_pool_reason) << "\",";
        std::cout<<"\"container_pool_probe\":{";
        bool first_probe=true;
        for(const auto& [key,value]:report.container_pool_probe){
            if(!first_probe)std::cout<<",";
            first_probe=false;std::cout<<"\""<<json_escape(key)<<"\":"<<value;
        }
        std::cout<<"},";
        std::cout << "\"compact_metadata_applied\":" << (report.compact_metadata_applied ? "true" : "false") << ",";
        std::cout << "\"metadata_original_bytes\":" << report.metadata_original_bytes << ",";
        std::cout << "\"metadata_wire_bytes\":" << report.metadata_wire_bytes << ",";
        std::cout << "\"metadata_saved_bytes\":" << report.metadata_saved_bytes << ",";
        std::cout << "\"dynamic_grade_marginal\":" << (options.dynamic_grade_marginal ? "true" : "false") << ",";
        std::cout << "\"dynamic_factorized_full\":" << (options.dynamic_factorized_full ? "true" : "false") << ",";
        std::cout << "\"dynamic_quality_portfolio\":" << (options.dynamic_quality_portfolio ? "true" : "false") << ",";
        std::cout << "\"dynamic_quality\":" << (options.dynamic_quality ? "true" : "false") << ",";
        std::cout << "\"dynamic_beam\":" << (options.dynamic_beam ? "true" : "false") << ",";
        std::cout << "\"dynamic_deflate\":" << (options.dynamic_deflate ? "true" : "false") << ",";
        std::cout << "\"dynamic_model\":" << (!options.dynamic_model_path.empty() ? "true" : "false") << ",";
        std::cout << "\"solid_order_winner\":\"" << json_escape(report.solid_order_winner) << "\",";
        std::cout << "\"stream_trials\":" << report.stream_trials << ",";
        std::cout << "\"stream_peak_staged_bytes\":" << report.stream_peak_staged_bytes << ",";
        std::cout << "\"stream_payload_limit\":" << report.stream_payload_limit << ",";
        std::cout << "\"stream_trial_receipt\":\"" << json_escape(report.stream_trial_receipt) << "\",";
        std::cout << "\"solid_order_baseline\":" << report.solid_order_baseline << ",";
        std::cout << "\"solid_order_extension\":" << report.solid_order_extension << ",";
        std::cout << "\"solid_order_content\":" << report.solid_order_content << ",";
        std::cout << "\"layout_separate_bytes\":" << report.layout_separate_bytes << ",";
        std::cout << "\"layout_anchor_groups\":" << report.layout_anchor_groups << ",";
        std::cout << "\"layout_anchor_trials\":" << report.layout_anchor_trials << ",";
        std::cout << "\"layout_anchor_best\":" << report.layout_anchor_best << ",";
        std::cout << "\"layout_anchor_decisions\":\"" << json_escape(report.layout_anchor_decisions) << "\",";
        std::cout << "\"layout_terminal_bytes\":" << report.layout_terminal_bytes << ",";
        std::cout << "\"layout_shared_anchor_bytes\":" << report.layout_shared_anchor_bytes << ",";
        std::cout << "\"layout_cluster_bytes\":" << report.layout_cluster_bytes << ",";
        std::cout << "\"layout_dedup_bytes\":" << report.layout_dedup_bytes << ",";
        std::cout << "\"layout_sample_base\":" << report.layout_sample_base << ",";
        std::cout << "\"layout_sample_dp\":" << report.layout_sample_dp << ",";
        std::cout << "\"layout_cluster_cuts\":" << report.layout_cluster_cuts << ",";
        std::cout << "\"history_probes\":" << report.history_probes << ",";
        std::cout << "\"history_exact\":" << report.history_exact << ",";
        std::cout << "\"history_patch\":" << report.history_patch << ",";
        std::cout << "\"history_peak_bytes\":" << report.history_peak_bytes << ",";
        std::cout << "\"version_members\":" << report.version_members << ",";
        std::cout << "\"history_cold_hits\":" << report.history_cold_hits << ",";
        std::cout << "\"history_early_patches\":" << report.history_early_patches << ",";
        std::cout << "\"lsh_candidates\":" << report.lsh_candidates << ",";
        std::cout << "\"index_peak\":" << report.index_peak << ",";
        std::cout << "\"mst_edges\":" << report.mst_edges << ",";
        std::cout << "\"linked_files\":" << report.linked_files << ",";
        std::cout << "\"region_cuts\":" << report.region_cuts << ",";
        std::cout << "\"solid_spans\":" << report.solid_spans << ",";
        std::cout << "\"delta_chunks\":" << report.delta_chunks << ",";
        std::cout << "\"dedup_chunks\":" << report.dedup_chunks << ",";
        std::cout << "\"dedup_saved_bytes\":" << report.dedup_saved_bytes << ",";
        std::cout << "\"dictionary_bytes\":" << report.dictionary_bytes << ",";
        std::cout << "\"solid_groups\":" << report.solid_groups << ",";
        std::cout << "\"solid_files\":" << report.solid_files << ",";
        if (options.course_joint_evidence) {
            std::cout << "\"joint_policy\":\"evidence\","
                      << "\"joint_scanned_files\":" << report.joint_scanned_files << ","
                      << "\"joint_pair_files\":" << report.joint_pair_files << ","
                      << "\"joint_same_size_pairs\":" << report.joint_same_size_pairs << ","
                      << "\"joint_exact_dup_groups\":" << report.joint_exact_dup_groups << ","
                      << "\"joint_exact_dup_files\":" << report.joint_exact_dup_files << ","
                      << "\"joint_aligned_pairs\":" << report.joint_aligned_pairs << ","
                      << "\"joint_normal_files\":" << report.joint_normal_files << ","
                      << "\"joint_minhash_pairs\":" << report.joint_minhash_pairs << ","
                      << "\"joint_minhash_groups\":" << report.joint_minhash_groups << ","
                      << "\"joint_enable_dedup\":" << (report.joint_dedup ? "true" : "false") << ","
                      << "\"joint_enable_similar\":" << (report.joint_similar ? "true" : "false") << ",";
        }
        if (options.course_layout_version==2) {
            std::cout << "\"layout_v2_region_runs\":" << report.layout_v2_region_runs << ","
                      << "\"layout_v2_region_adopted\":" << report.layout_v2_region_adopted << ","
                      << "\"layout_v2_group_runs\":" << report.layout_v2_group_runs << ","
                      << "\"layout_v2_group_adopted\":" << report.layout_v2_group_adopted << ","
                      << "\"layout_v2_change_points\":" << report.layout_v2_change_points << ","
                      << "\"layout_v2_anchors\":" << report.layout_v2_anchors << ","
                      << "\"layout_v2_verify_rejected\":" << report.layout_v2_verify_rejected << ","
                      << "\"layout_v2_predicted_saving\":" << report.layout_v2_predicted_saving << ",";
        }
        std::cout << "\"raw_bytes\":" << report.raw_bytes << ",";
        std::cout << "\"archive_bytes\":" << report.compressed_bytes << ",";
        std::cout << "\"manifest_bytes\":" << report.manifest_bytes << ",";
        std::cout << "\"graph_table_bytes\":" << report.graph_bytes << ",";
        std::cout << "\"chunk_table_bytes\":" << report.chunk_table_bytes << ",";
        std::cout << "\"index_bytes\":" << report.index_bytes << ",";
        std::cout << "\"overhead_bytes\":" << report.compressed_bytes-report.data_bytes << ",";
        std::cout << "\"adaptive_zstd\":" << (options.adaptive_zstd ? "true" : "false") << ",";
        if(options.auto_archive_budget){
            std::cout << "\"final_path_bytes\":{";
            bool first=true;
            for(const auto& [name,n]:report.final_path_bytes){
                if(!first)std::cout<<",";
                first=false;
                std::cout<<"\""<<name<<"\":"<<n;
            }
            std::cout << "},\"component_costs\":{";
            first=true;
            for(const auto& [name,v]:report.component_costs){
                if(!first)std::cout<<",";
                first=false;
                std::cout<<"\""<<name<<"\":["<<v[0]<<","<<v[1]<<","<<v[2]<<","<<v[3]<<","<<v[4]<<","<<v[5]<<"]";
            }
            std::cout<<"},";
        }
        std::cout << "\"mature_backend\":" << (options.mature_backend ? "true" : "false") << ","
                  << "\"mature_trials\":" << report.mature_trials << ","
                  << "\"search_full_trials\":" << report.search_full_trials << ","
                  << "\"floor_encode_attempts\":" << report.floor_encode_attempts << ","
                  << "\"floor_encode_success\":" << report.floor_encode_success << ","
                  << "\"floor_reused_store\":" << report.floor_reused_store << ","
                  << "\"floor_policy_skips\":" << report.floor_policy_skips << ","
                  << "\"floor_encode_failed\":" << report.floor_encode_failed << ","
                  << "\"special_full_completed\":" << report.special_full_completed << ","
                  << "\"other_full_trials\":" << report.other_full_trials << ","
                  << "\"search_probe_calls\":" << report.search_probe_calls << ","
                  << "\"search_probe_input_bytes\":" << report.search_probe_input_bytes << ","
                  << "\"floor_encode_us\":" << report.floor_encode_us << ","
                  << "\"generic_full_us\":" << report.generic_full_us << ","
                  << "\"access_pool_min_bytes\":" << report.access_best_size << ","
                  << "\"access_min_size_worst_ppm\":" << report.access_floor_ppm << ","
                  << "\"access_selected_worst_ppm\":" << report.access_chosen_ppm << ","
                  << "\"access_trials\":\"" << report.access_receipt << "\","
                  << "\"archive_budget_decision\":\"" << report.budget_decision << "\","
                  << "\"archive_budget_candidate_cap\":" << report.budget_candidate_cap << ","
                  << "\"archive_budget_cache_hits\":" << report.budget_cache_hits << ","
                  << "\"archive_budget_cache_input_bytes\":" << report.budget_cache_input_bytes << ","
                  << "\"archive_budget_cache_charge_bytes\":" << report.budget_cache_charge << ","
                  << "\"archive_budget_probe_bytes\":" << report.budget_probe_bytes << ","
                  << "\"archive_budget_probe_us\":" << report.budget_probe_us << ","
                  << "\"archive_budget_dense_bytes\":" << report.budget_dense_bytes << ","
                  << "\"archive_budget_related_bytes\":" << report.budget_related_bytes << ","
                  << "\"layout_pack_trials\":" << report.layout_pack_trials << ","
                  << "\"layout_pack_input_bytes\":" << report.layout_pack_input_bytes << ","
                  << "\"layout_pack_us\":" << report.layout_pack_us << ","
                  << "\"layout_verify_us\":" << report.layout_verify_us << ","
                  << "\"layout_all_search_full\":" << report.layout_all_search_full << ","
                  << "\"layout_all_floor_attempts\":" << report.layout_all_floor_attempts << ","
                  << "\"layout_all_probe_bytes\":" << report.layout_all_probe_bytes << ","
                  << "\"mature_wins\":" << report.mature_wins << ",";
        std::cout << "\"data_bytes\":" << report.data_bytes << ",";
        std::cout << "\"payload_handoffs\":" << report.payload_handoffs << ",";
        if (report.graph_online)
            std::cout << "\"online_blocks\":" << report.online_blocks << ','
                      << "\"online_full_encodes\":" << report.online_full_encodes << ','
                      << "\"online_full_input_bytes\":" << report.online_full_input_bytes << ','
                      << "\"online_probe_calls\":" << report.online_probe_calls << ','
                      << "\"online_probe_input_bytes\":" << report.online_probe_input_bytes << ','
                      << "\"online_prefix_cache\":false,\"online_reencodes\":0,";
        if (report.graph_online_single)
            std::cout << "\"online_policy\":\"" << frozen8::policy << "\","
                      << "\"online_language\":\"" << frozen8::language << "\","
                      << "\"online_proposed\":" << report.online_proposed << ','
                      << "\"online_baseline\":" << report.online_baseline << ','
                      << "\"online_store_fallbacks\":" << report.online_store_fallbacks << ',';
        std::cout << "\"ratio\":"
                  << (report.raw_bytes == 0
                          ? 0.0
                          : static_cast<double>(report.compressed_bytes) /
                                static_cast<double>(report.raw_bytes))
                  << ",";
        std::cout << "\"elapsed_ms\":" << report.elapsed_ms << ",";
        if (!input_metadata_sha256.empty())
            std::cout << "\"input_metadata_sha256\":\"" << input_metadata_sha256 << "\",";
        std::cout << "\"graphs\":[";
        bool first = true;
        for (const auto& [id, name] : report.graph_names) {
            if (!first) std::cout << ",";
            first = false;
            std::cout << "{\"id\":" << id << ",\"chain\":\"" << json_escape(name)
                      << "\",\"chunks\":" << report.chunks_per_graph[id]
                      << ",\"bytes\":" << report.bytes_per_graph[id] << "}";
        }
        std::cout << "]}";
        std::cout << "\n";
    };

    if (json || progress_jsonl) {
        print_json_report(progress_jsonl);
        return 0;
    }

    std::cout << "归档文件        : " << output << "\n";
    std::cout << "条目 / 文件 / 目录: " << report.entries << " / " << report.files << " / "
              << report.directories << "\n";
    std::cout << "分块方式        : " << to_string(options.chunker) << "（"
              << format_bytes(options.chunk_size) << "）\n";
    std::cout << "数据块          : " << report.chunks << "（唯一 "
              << report.unique_chunks << "，去重引用 " << report.dedup_chunks << "）\n";
    if (report.dedup_chunks > 0) {
        std::cout << "去重节省        : " << format_bytes(report.dedup_saved_bytes)
                  << " 压缩数据\n";
    }
    if (report.dictionary_bytes > 0) {
        std::cout << "共享字典        : " << format_bytes(report.dictionary_bytes) << "\n";
    }
    if (report.solid_groups > 0) {
        std::cout << "固实分组        : " << report.solid_groups << " 组 / "
                  << report.solid_files << " 文件\n";
    }
    std::cout << "原始大小        : " << format_bytes(report.raw_bytes) << " ("
              << report.raw_bytes << " 字节)\n";
    std::cout << "归档大小        : " << format_bytes(report.compressed_bytes) << " ("
              << report.compressed_bytes << " 字节)\n";
    std::cout << "压缩后占比      : " << ratio_text(report.raw_bytes, report.compressed_bytes)
              << "\n";
    std::cout << "耗时            : " << report.elapsed_ms << " ms\n";
    if (options.unified_stats) {
        std::cout << "统一规划统计    : " << report.unified_blocks << " 块，画像 "
                  << report.unified_profile_bytes << " B，试压 " << report.unified_probe_calls
                  << " 次 / " << report.unified_probe_input_bytes << " B，高熵稀疏直选 "
                  << report.unified_high_entropy_sparse << " 块，full-guard "
                  << report.unified_full_guard_blocks << " 块，验证通过 "
                  << report.unified_verified_blocks << " 块，保留基线 "
                  << report.unified_baseline_blocks << " 块\n";
    }

    if (verbose || report.graph_names.size() > 1) {
        std::cout << "计算图使用情况  :\n";
        for (const auto& [id, name] : report.graph_names) {
            const std::uint64_t chunks = report.chunks_per_graph[id];
            const std::uint64_t bytes = report.bytes_per_graph[id];
            std::cout << "  #" << id << " " << name << "\n";
            std::cout << "      数据块 " << chunks << "，压缩数据 " << format_bytes(bytes)
                      << "\n";
        }
    }
    return 0;
}

// ------------------------------------------------------------- decompress
int command_decompress(const std::vector<std::string>& arguments) {
    std::string archive;
    std::string output = ".";
    std::string entry;
    bool cancel_on_stdin = false;
    bool entry_given = false;
    bool output_given = false;
    std::vector<std::string> selected;
    bool force = false;
    bool json = false;
    int threads = 1;

    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "-o" || argument == "--output") {
            output = next_value("-o");
            output_given = true;
        } else if (argument == "--entry") {
            entry = next_value("--entry");
            entry_given = true;
        } else if (argument == "--select-cancel-on-stdin") {
            cancel_on_stdin = true;
        } else if (argument == "--select") {
            selected.push_back(next_value("--select"));
            if (selected.size() > 32) fail("--select 最多 32 项");
        } else if (argument == "--threads") {
            threads = parse_thread_count(next_value("--threads"));
        } else if (argument == "-f" || argument == "--force") {
            force = true;
        } else if (argument == "--json") {
            json = true;
        } else if (!argument.empty() && argument[0] == '-') {
            fail("未知选项: " + argument);
        } else if (archive.empty()) {
            archive = argument;
        } else {
            fail("只能指定一个归档文件");
        }
    }
    if (cancel_on_stdin && selected.empty()) fail("--select-cancel-on-stdin 需要 --select");
    if (archive.empty()) fail("未指定归档文件");
    if (threads < 1 || threads > 32) fail("--threads 必须在 1..32 之间");

    const auto start = std::chrono::steady_clock::now();
    ArchiveReader reader(archive);
    std::size_t extracted = 0;
    if (!selected.empty()) {
        if (entry_given || force || !output_given) fail("--select 要求 -o 新目录，不能与 --entry 或 --force 混用");
        reader.extract_selection(selected, path_from_utf8(output), threads, cancel_on_stdin);
        extracted = selected.size();
    } else if (entry.empty()) {
        reader.extract_all(path_from_utf8(output), force, threads);
        extracted = reader.summary().entries.size();
    } else {
        const std::string normalized = normalize_archive_path(entry);
        bool found = false;
        for (std::size_t index = 0; index < reader.summary().entries.size(); ++index) {
            if (reader.summary().entries[index].path == normalized) {
                reader.extract_entry(index, path_from_utf8(output), force, threads);
                found = true;
                ++extracted;
                break;
            }
        }
        if (!found) fail("归档中不存在条目: " + entry);
    }
    const auto end = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(end - start).count();

    if (json) {
        std::cout << "{\"archive\":\"" << json_escape(archive) << "\",\"output\":\""
                  << json_escape(output) << "\",\"entries\":" << extracted
                  << ",\"elapsed_ms\":" << elapsed_ms << "}\n";
        return 0;
    }
    std::cout << "已解压 " << extracted << " 个条目到 " << output << "，耗时 " << elapsed_ms
              << " ms\n";
    return 0;
}

// ------------------------------------------------------------------- list
int command_list(const std::vector<std::string>& arguments) {
    std::string archive;
    bool json = false;
    for (const std::string& argument : arguments) {
        if (argument == "--json") json = true;
        else if (!argument.empty() && argument[0] == '-') fail("未知选项: " + argument);
        else if (archive.empty()) archive = argument;
        else fail("只能指定一个归档文件");
    }
    if (archive.empty()) fail("未指定归档文件");

    ArchiveReader reader(archive);
    const ArchiveSummary& summary = reader.summary();
    if (json) {
        std::cout << "{\"archive\":\"" << json_escape(archive) << "\",\"version\":"
                  << summary.version << ",\"entries\":[";
        for (std::size_t index = 0; index < summary.entries.size(); ++index) {
            const ArchiveEntry& entry = summary.entries[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"path\":\"" << json_escape(entry.path) << "\",\"type\":\""
                      << (entry.type == EntryType::Directory ? "dir" : "file")
                      << "\",\"size\":" << entry.size << ",\"mtime\":"
                      << entry.mtime_ms << ",\"chunks\":" << entry.chunk_count << "}";
        }
        std::cout << "]}";
        std::cout << "\n";
        return 0;
    }

    std::cout << "归档: " << archive << "（" << summary.entries.size() << " 个条目，"
              << format_bytes(summary.archive_size) << "）\n";
    for (const ArchiveEntry& entry : summary.entries) {
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%12llu",
                      static_cast<unsigned long long>(entry.size));
        std::cout << (entry.type == EntryType::Directory ? "[目录] " : "[文件] ") << buffer
                  << "  " << format_time_ms(entry.mtime_ms) << "  " << entry.path << "\n";
    }
    return 0;
}

// ------------------------------------------------------------------- test
int command_test(const std::vector<std::string>& arguments) {
    std::string archive;
    bool json = false;
    for (const std::string& argument : arguments) {
        if (argument == "--json") json = true;
        else if (!argument.empty() && argument[0] == '-') fail("未知选项: " + argument);
        else if (archive.empty()) archive = argument;
        else fail("只能指定一个归档文件");
    }
    if (archive.empty()) fail("未指定归档文件");

    const auto start = std::chrono::steady_clock::now();
    ArchiveReader reader(archive);
    const auto report = reader.verify();
    const auto end = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(end - start).count();

    if (json) {
        std::cout << "{\"archive\":\"" << json_escape(archive) << "\",\"ok\":true,"
                  << "\"checksum\":"
                  << (report.archive_checksum_ok ? "true" : "false") << ",\"chunks\":"
                  << report.chunks << ",\"files\":" << report.files << ",\"raw_bytes\":"
                  << report.raw_bytes << ",\"elapsed_ms\":" << elapsed_ms << "}\n";
        return report.archive_checksum_ok ? 0 : 2;
    }
    std::cout << "归档级校验和: " << (report.archive_checksum_ok ? "通过" : "失败") << "\n";
    std::cout << "数据块校验  : " << report.chunks << " 块全部通过\n";
    std::cout << "文件数量    : " << report.files << "\n";
    std::cout << "原始数据量  : " << format_bytes(report.raw_bytes) << "\n";
    std::cout << "耗时        : " << elapsed_ms << " ms\n";
    return report.archive_checksum_ok ? 0 : 2;
}

// ------------------------------------------------------------------- info
int command_info(const std::vector<std::string>& arguments) {
    std::string archive;
    bool json = false;
    for (const std::string& argument : arguments) {
        if (argument == "--json") json = true;
        else if (!argument.empty() && argument[0] == '-') fail("未知选项: " + argument);
        else if (archive.empty()) archive = argument;
        else fail("只能指定一个归档文件");
    }
    if (archive.empty()) fail("未指定归档文件");

    ArchiveReader reader(archive);
    const ArchiveSummary& summary = reader.summary();

    // 计算图使用统计。
    std::map<std::uint32_t, std::uint64_t> chunks_per_graph;
    std::map<std::uint32_t, std::uint64_t> bytes_per_graph;
    std::uint64_t compressed_payload = 0;
    std::uint64_t dedup_chunks = 0;
    std::uint64_t dedup_saved = 0;
    std::uint64_t min_chunk = UINT64_MAX;
    std::uint64_t max_chunk = 0;
    for (const ChunkInfo& chunk : summary.chunks) {
        if(chunk.flags!=kChunkFlagContainerRecipe){
            ++chunks_per_graph[chunk.graph_id];
            bytes_per_graph[chunk.graph_id] += chunk.compressed_size;
        }
        compressed_payload += chunk.compressed_size;
        if ((chunk.flags & kChunkFlagReference) != 0) {
            ++dedup_chunks;
            if (chunk.ref_chunk < summary.chunks.size()) {
                dedup_saved += summary.chunks[chunk.ref_chunk].compressed_size;
            }
        }
        if(chunk.flags!=kChunkFlagContainerRecipe){
            min_chunk = std::min<std::uint64_t>(min_chunk, chunk.raw_size);
            max_chunk = std::max<std::uint64_t>(max_chunk, chunk.raw_size);
        }
    }
    if (summary.chunks.empty()) min_chunk = 0;
    if(summary.version==9) {
        // V9 counts shared logical source ranges rather than old chunk-flag
        // records. A repeated exact recipe contributes its raw length once.
        std::set<std::tuple<uint32_t,uint64_t,uint64_t>> seen;
        dedup_chunks=dedup_saved=0;
        for(const auto& entry:summary.entries)
            for(const auto& slice:entry.object_slices)
                if(!seen.emplace(slice.object,slice.offset,slice.length).second) {
                    ++dedup_chunks;dedup_saved+=slice.length;
                }
    }

    struct SolidMember {
        std::string path;
        std::uint64_t offset = 0;
        std::uint64_t size = 0;
    };
    struct SolidStat {
        std::uint32_t files = 0;
        std::uint64_t raw_bytes = 0;
        std::uint64_t compressed_bytes = 0;
        std::uint32_t graph_id = 0;
        std::vector<SolidMember> members;
    };
    std::map<std::uint32_t, SolidStat> solid_stats;
    for (const ArchiveEntry& entry : summary.entries) {
        if (entry.type != EntryType::File || entry.chunk_count != 1) continue;
        if(summary.version==9 && (entry.object_slices.empty() || entry.object_slices.front().object>=summary.chunks.size()))continue;
        const ChunkInfo& chunk = summary.chunks[entry.first_chunk];
        if (entry.size >= chunk.raw_size) continue;
        SolidStat& stat = solid_stats[entry.first_chunk];
        ++stat.files;
        stat.raw_bytes = chunk.raw_size;
        stat.compressed_bytes = chunk.compressed_size;
        stat.graph_id = chunk.graph_id;
        stat.members.push_back(SolidMember{entry.path, entry.solid_offset, entry.size});
    }

    std::map<std::uint32_t, std::string> graph_descriptions;
    for (const GraphInfo& graph : summary.graphs) {
        graph_descriptions[graph.id] = chain_description(graph.chain);
    }

    if (json) {
        std::cout << "{";
        std::cout << "\"archive\":\"" << json_escape(archive) << "\",";
        std::cout << "\"version\":" << summary.version << ",";
        std::cout << "\"dictionary_count\":" << summary.dictionary_count << ",";
        std::cout << "\"solid_file_count\":" << summary.solid_file_count << ",";
        std::cout << "\"solid_group_count\":" << summary.solid_group_count << ",";
        std::cout << "\"container_recipes\":[";
        bool first_recipe=true;
        for(const auto& entry:summary.entries){
            if(entry.type!=EntryType::File || !entry.chunk_count)continue;
            std::set<uint32_t> bases;
            uint64_t slices=0, raw=0;
            if(summary.version==9){
                std::vector<uint32_t> todo;
                for(const auto& ref:entry.object_slices){++slices;todo.push_back(ref.object);}
                for(size_t j=0;j<todo.size();++j){
                    const auto id=todo[j];
                    if(!bases.insert(id).second)continue;
                    for(auto dep:summary.chunks.at(id).object_dependencies)todo.push_back(dep.object);
                }
                raw=entry.size;
            } else
            for(uint32_t i=0;i<entry.chunk_count;++i){
                const auto& c=summary.chunks[entry.first_chunk+i];
                if(c.flags!=kChunkFlagContainerRecipe)continue;
                raw+=c.raw_size;
                for(auto part:c.container_recipe){++slices;bases.insert(part.base);}
            }
            if(!slices)continue;
            uint64_t physical=0;
            for(auto id:bases)physical+=summary.chunks[id].raw_size;
            if(!first_recipe)std::cout<<",";
            first_recipe=false;
            std::cout<<"{\"path\":\""<<json_escape(entry.path)<<"\",\"raw_bytes\":"<<raw
                     <<",\"physical_raw_bytes\":"<<physical<<",\"physical_chunks\":"<<bases.size()
                     <<",\"slices\":"<<slices<<"}";
        }
        std::cout<<"],";
        std::cout << "\"solid_groups\":[";
        bool first_solid = true;
        for (const auto& [chunk_id, stat] : solid_stats) {
            if (!first_solid) std::cout << ",";
            first_solid = false;
            const double ratio = stat.raw_bytes > 0
                                     ? static_cast<double>(stat.compressed_bytes) /
                                           static_cast<double>(stat.raw_bytes)
                                     : 0.0;
            std::cout << "{\"id\":" << chunk_id
                      << ",\"files\":" << stat.files
                      << ",\"raw_bytes\":" << stat.raw_bytes
                      << ",\"compressed_bytes\":" << stat.compressed_bytes
                      << ",\"ratio\":" << ratio
                      << ",\"graph\":\""
                      << json_escape(graph_descriptions[stat.graph_id]) << "\""
                      << ",\"members\":[";
            for (std::size_t i = 0; i < stat.members.size(); ++i) {
                if (i > 0) std::cout << ",";
                std::cout << "\"" << json_escape(stat.members[i].path) << "\"";
            }
            std::cout << "],\"member_details\":[";
            for (std::size_t i = 0; i < stat.members.size(); ++i) {
                if (i > 0) std::cout << ",";
                std::cout << "{\"path\":\"" << json_escape(stat.members[i].path)
                          << "\",\"offset\":" << stat.members[i].offset
                          << ",\"size\":" << stat.members[i].size << "}";
            }
            std::cout << "]}";
        }
        std::cout << "],";
        std::cout << "\"entries\":" << summary.entries.size() << ",";
        std::cout << "\"files\":" << summary.file_count << ",";
        std::cout << "\"chunks\":" << summary.chunks.size() << ",";
        std::cout << "\"dedup_chunks\":" << dedup_chunks << ",";
        std::cout << "\"dedup_saved_bytes\":" << dedup_saved << ",";
        std::cout << "\"raw_bytes\":" << summary.raw_bytes << ",";
        std::cout << "\"archive_bytes\":" << summary.archive_size << ",";
        std::cout << "\"payload_bytes\":" << compressed_payload << ",";
        std::cout << "\"data_bytes\":" << summary.data_size << ",";
        std::cout << "\"overhead_bytes\":"
                  << (summary.archive_size > compressed_payload
                          ? summary.archive_size - compressed_payload
                          : 0)
                  << ",";
        std::cout << "\"graphs\":[";
        for (std::size_t index = 0; index < summary.graphs.size(); ++index) {
            const GraphInfo& graph = summary.graphs[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"id\":" << graph.id << ",\"chain\":\""
                      << json_escape(chain_description(graph.chain)) << "\",\"chunks\":"
                      << chunks_per_graph[graph.id] << ",\"bytes\":"
                      << bytes_per_graph[graph.id] << "}";
        }
        std::cout << "]}";
        std::cout << "\n";
        return 0;
    }

    std::cout << "归档文件    : " << archive << "\n";
    std::cout << "格式版本    : " << summary.version << "\n";
    if (summary.dictionary_count > 0) {
        std::cout << "共享字典    : " << summary.dictionary_count << " 个\n";
    }
    std::cout << "条目数量    : " << summary.entries.size() << "（文件 " << summary.file_count
              << "）\n";
    std::cout << "数据块数量  : " << summary.chunks.size() << "（去重引用 " << dedup_chunks
              << "）\n";
    if (dedup_chunks > 0) {
        std::cout << "去重节省    : " << format_bytes(dedup_saved) << " 压缩数据\n";
    }
    std::cout << "原始大小    : " << format_bytes(summary.raw_bytes) << "\n";
    std::cout << "归档大小    : " << format_bytes(summary.archive_size) << "\n";
    std::cout << "压缩数据段  : " << format_bytes(compressed_payload) << "\n";
    std::cout << "元数据开销  : "
              << format_bytes(summary.archive_size > compressed_payload
                                  ? summary.archive_size - compressed_payload
                                  : 0)
              << "\n";
    std::cout << "压缩后占比  : " << ratio_text(summary.raw_bytes, summary.archive_size)
              << "\n";
    std::cout << "块大小范围  : " << format_bytes(min_chunk) << " ~ "
              << format_bytes(max_chunk) << "\n";
    std::cout << "计算图      :\n";
    for (const GraphInfo& graph : summary.graphs) {
        std::cout << "  #" << graph.id << " " << chain_description(graph.chain) << "\n";
        std::cout << "      数据块 " << chunks_per_graph[graph.id] << "，压缩数据 "
                  << format_bytes(bytes_per_graph[graph.id]) << "\n";
    }
    return 0;
}

// ----------------------------------------------------------------- analyze
double entropy_from_histogram(const std::array<std::uint64_t, 256>& histogram,
                              std::uint64_t total) {
    if (total == 0) return 0.0;
    double entropy = 0.0;
    for (const std::uint64_t count : histogram) {
        if (count == 0) continue;
        const double probability = static_cast<double>(count) / static_cast<double>(total);
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

std::string guess_file_type(const std::string& extension, const Features& features) {
    static const std::set<std::string> compressed = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".zip", ".gz", ".xz", ".7z",
        ".rar", ".bz2", ".mp3", ".mp4", ".avi", ".mkv", ".pdf", ".docx", ".xlsx",
        ".pptx", ".jar", ".apk", ".woff", ".woff2"};
    static const std::set<std::string> text = {
        ".txt", ".md", ".c", ".h", ".cpp", ".hpp", ".cc", ".py", ".js", ".ts",
        ".tsx", ".jsx", ".json", ".csv", ".xml", ".html", ".css", ".java", ".rs",
        ".go", ".sql", ".sh", ".bat", ".ini", ".yml", ".yaml", ".log"};
    if (compressed.count(extension) != 0) return "已压缩/媒体";
    if (text.count(extension) != 0) return "文本/代码";
    if (features.executable_hint) return "可执行文件";
    if (features.text_ratio > 0.85) return "文本";
    if (features.zero_ratio > 0.3) return "稀疏/全零";
    if (features.printable_ratio < 0.5) return "二进制";
    return "混合";
}

void collect_analysis_files(const fs::path& input, std::vector<fs::path>& files) {
    std::error_code error;
    const fs::file_status status = fs::symlink_status(input, error);
    if (error) fail("无法读取路径: " + path_to_utf8(input) + ": " + error.message());
    if (fs::is_regular_file(status)) {
        files.push_back(input);
        return;
    }
    if (!fs::is_directory(status)) fail("不是普通文件或目录: " + path_to_utf8(input));

    fs::recursive_directory_iterator iterator(
        input, fs::directory_options::skip_permission_denied, error);
    const fs::recursive_directory_iterator end;
    while (iterator != end) {
        std::error_code child_error;
        const fs::file_status child_status = iterator->symlink_status(child_error);
        if (!child_error && fs::is_regular_file(child_status)) {
            files.push_back(iterator->path());
        }
        iterator.increment(error);
        if (error) fail("遍历目录失败: " + error.message());
    }
    std::sort(files.begin(), files.end(), [](const fs::path& a, const fs::path& b) {
        return path_to_utf8(a) < path_to_utf8(b);
    });
}

int command_analyze(const std::vector<std::string>& arguments) {
    std::string input;
    std::string chunker = "fixed";
    std::uint64_t chunk_size = 1u << 20;
    int level = 6;
    bool json = false;

    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "--json") {
            json = true;
        } else if (argument == "--chunker") {
            chunker = next_value("--chunker");
        } else if (argument == "-C" || argument == "--chunk-size") {
            chunk_size = parse_size(next_value("-C"));
        } else if (argument == "-l" || argument == "--level") {
            level = std::stoi(next_value("-l"));
        } else if (!argument.empty() && argument[0] == '-') {
            fail("未知选项: " + argument);
        } else if (input.empty()) {
            input = argument;
        } else {
            fail("analyze 只接受一个输入路径");
        }
    }
    if (input.empty()) fail("未指定要分析的文件或目录");

    const fs::path root = path_from_utf8(input);
    std::vector<fs::path> files;
    collect_analysis_files(root, files);
    if (files.empty()) fail("没有可分析的文件");

    ChunkerOptions chunker_options;
    chunker_options.kind = parse_chunker_kind(chunker);
    chunker_options.chunk_size = chunk_size;
    chunker_options = normalize_chunker_options(chunker_options);

    struct AnalyzedFile {
        std::string path;
        std::string type;
        std::uint64_t size = 0;
        Features overall;
        std::vector<Features> chunks;
        std::vector<std::uint64_t> offsets;
        std::string recommended;
    };
    std::vector<AnalyzedFile> analyzed;
    std::uint64_t total_bytes = 0;

    const auto start = std::chrono::steady_clock::now();
    for (const fs::path& file : files) {
        AnalyzedFile item;
        std::error_code error;
        fs::path relative = fs::relative(file, root, error);
        if (error || relative == fs::path(".")) relative = file.filename();
        item.path = path_to_utf8(relative);
        item.type = guess_file_type(path_to_utf8(file.extension()), Features{});

        std::uint64_t zero_weighted = 0;
        double run_weighted = 0.0;
        double printable_weighted = 0.0;
        double text_weighted = 0.0;
        double delta_weighted = 0.0;

        ChunkStream stream(file, chunker_options);
        ByteView block;
        while (stream.next(block)) {
            const Features features = analyze(block);
            item.chunks.push_back(features);
            item.offsets.push_back(item.size);
            for (std::size_t i = 0; i < 256; ++i) {
                item.overall.histogram[i] += features.histogram[i];
            }
            item.size += block.size();
            item.overall.executable_hint =
                item.overall.executable_hint || features.executable_hint;
            zero_weighted += features.histogram[0];
            run_weighted += features.run_ratio * static_cast<double>(features.size);
            printable_weighted += features.printable_ratio * static_cast<double>(features.size);
            text_weighted += features.text_ratio * static_cast<double>(features.size);
            delta_weighted += features.delta_entropy * static_cast<double>(features.size);
        }
        if (item.size == 0) continue;
        item.overall.size = item.size;
        item.overall.entropy = entropy_from_histogram(item.overall.histogram, item.size);
        item.overall.zero_ratio =
            static_cast<double>(zero_weighted) / static_cast<double>(item.size);
        item.overall.run_ratio = run_weighted / static_cast<double>(item.size);
        item.overall.printable_ratio = printable_weighted / static_cast<double>(item.size);
        item.overall.text_ratio = text_weighted / static_cast<double>(item.size);
        item.overall.delta_entropy = delta_weighted / static_cast<double>(item.size);
        item.type = guess_file_type(path_to_utf8(file.extension()), item.overall);

        const GraphChain recommended =
            heuristic_chain(item.overall, PlannerConfig{CompressionMode::Balanced, level, "", ""});
        item.recommended = chain_description(recommended);
        total_bytes += item.size;
        analyzed.push_back(std::move(item));
    }
    const auto end = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(end - start).count();

    if (json) {
        std::cout << "{\"path\":\"" << json_escape(input) << "\",";
        std::cout << "\"chunker\":\"" << to_string(chunker_options.kind) << "\",";
        std::cout << "\"chunk_size\":" << chunk_size << ",";
        std::cout << "\"total_bytes\":" << total_bytes << ",";
        std::cout << "\"elapsed_ms\":" << elapsed_ms << ",";
        std::cout << "\"files\":[";
        for (std::size_t file_index = 0; file_index < analyzed.size(); ++file_index) {
            const AnalyzedFile& item = analyzed[file_index];
            if (file_index != 0) std::cout << ",";
            std::cout << "{\"path\":\"" << json_escape(item.path) << "\",";
            std::cout << "\"type\":\"" << json_escape(item.type) << "\",";
            std::cout << "\"size\":" << item.size << ",";
            std::cout << "\"entropy\":" << item.overall.entropy << ",";
            std::cout << "\"delta_entropy\":" << item.overall.delta_entropy << ",";
            std::cout << "\"executable\":"
                      << (item.overall.executable_hint ? "true" : "false") << ",";
            std::cout << "\"zero_ratio\":" << item.overall.zero_ratio << ",";
            std::cout << "\"run_ratio\":" << item.overall.run_ratio << ",";
            std::cout << "\"printable_ratio\":" << item.overall.printable_ratio << ",";
            std::cout << "\"text_ratio\":" << item.overall.text_ratio << ",";
            std::cout << "\"recommended\":\"" << json_escape(item.recommended) << "\",";
            std::cout << "\"histogram\":[";
            for (std::size_t i = 0; i < 256; ++i) {
                if (i != 0) std::cout << ",";
                std::cout << item.overall.histogram[i];
            }
            std::cout << "],\"chunks\":[";
            for (std::size_t chunk_index = 0; chunk_index < item.chunks.size(); ++chunk_index) {
                const Features& features = item.chunks[chunk_index];
                if (chunk_index != 0) std::cout << ",";
                const GraphChain recommended = heuristic_chain(
                    features, PlannerConfig{CompressionMode::Balanced, level, "", ""});
                std::cout << "{\"offset\":" << item.offsets[chunk_index]
                          << ",\"size\":" << features.size
                          << ",\"entropy\":" << features.entropy
                          << ",\"delta_entropy\":" << features.delta_entropy
                          << ",\"zero_ratio\":" << features.zero_ratio
                          << ",\"run_ratio\":" << features.run_ratio
                          << ",\"text_ratio\":" << features.text_ratio
                          << ",\"recommended\":\""
                          << json_escape(chain_description(recommended)) << "\"}";
            }
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    }

    std::cout << "分析路径: " << input << "\n";
    std::cout << "文件数量: " << analyzed.size() << "，总大小: " << format_bytes(total_bytes)
              << "，分块: " << to_string(chunker_options.kind) << "（"
              << format_bytes(chunker_options.chunk_size) << "）\n";
    for (const AnalyzedFile& item : analyzed) {
        std::cout << "  [" << item.type << "] " << item.path << "  "
                  << format_bytes(item.size) << "  熵 " << item.overall.entropy << " bit/B"
                  << "  文本率 " << static_cast<int>(item.overall.text_ratio * 100) << "%"
                  << "  推荐 " << item.recommended << "\n";
    }
    std::cout << "耗时: " << elapsed_ms << " ms\n";
    return 0;
}

// -------------------------------------------------------------------- cat
int command_cat(const std::vector<std::string>& arguments) {
    std::string archive;
    std::string entry;
    std::uint64_t max_bytes = 0;
    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "--entry") {
            entry = next_value("--entry");
        } else if (argument == "--max-bytes") {
            max_bytes = std::stoull(next_value("--max-bytes"));
        } else if (!argument.empty() && argument[0] == '-') {
            fail("未知选项: " + argument);
        } else if (archive.empty()) {
            archive = argument;
        } else {
            fail("只能指定一个归档文件");
        }
    }
    if (archive.empty()) fail("未指定归档文件");
    if (entry.empty()) fail("缺少 --entry");

#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif

    ArchiveReader reader(archive);
    const std::string normalized = normalize_archive_path(entry);
    for (std::size_t index = 0; index < reader.summary().entries.size(); ++index) {
        if (reader.summary().entries[index].path != normalized) continue;
        if (reader.summary().entries[index].type == EntryType::Directory) {
            fail("不能读取目录条目: " + entry);
        }
        uint64_t emitted=0;
        reader.stream_entry(index,[&](ByteView data) {
            uint64_t n=data.size();
            if(max_bytes)n=std::min<uint64_t>(n,max_bytes-std::min<uint64_t>(emitted,max_bytes));
            if(n)std::cout.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(n));
            emitted+=n;
        });
        std::cout.flush();
        return 0;
    }
    fail("归档中不存在条目: " + entry);
}

// ---------------------------------------------------------------- cluster
int command_cluster(const std::vector<std::string>& arguments) {
    std::string input;
    ClusterOptions options;
    bool json = false;

    for (std::size_t i = 0; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "--json") {
            json = true;
        } else if (argument == "--shingle") {
            options.shingle_size = static_cast<std::size_t>(std::stoull(next_value("--shingle")));
        } else if (argument == "--sketch") {
            options.sketch_size = static_cast<std::size_t>(std::stoull(next_value("--sketch")));
        } else if (argument == "--threshold") {
            options.threshold = std::stod(next_value("--threshold"));
        } else if (argument == "--max-pairs") {
            options.max_pairs = static_cast<std::size_t>(std::stoull(next_value("--max-pairs")));
        } else if (!argument.empty() && argument[0] == '-') {
            fail("未知选项: " + argument);
        } else if (input.empty()) {
            input = argument;
        } else {
            fail("cluster 只接受一个输入路径");
        }
    }
    if (input.empty()) fail("未指定要聚类的文件或目录");

    const fs::path root = path_from_utf8(input);
    std::vector<fs::path> files;
    collect_analysis_files(root, files);
    if (files.empty()) fail("没有可聚类的文件");

    options = normalize_cluster_options(options);
    const auto start = std::chrono::steady_clock::now();
    const ClusterResult result = cluster_files(root, files, options);
    const auto end = std::chrono::steady_clock::now();
    const double elapsed_ms = std::chrono::duration<double, std::milli>(end - start).count();

    if (json) {
        std::cout << "{\"path\":\"" << json_escape(input) << "\",";
        std::cout << "\"shingle_size\":" << options.shingle_size << ",";
        std::cout << "\"sketch_size\":" << options.sketch_size << ",";
        std::cout << "\"threshold\":" << options.threshold << ",";
        std::cout << "\"total_files\":" << result.files.size() << ",";
        std::cout << "\"total_pairs\":" << result.total_pairs << ",";
        std::cout << "\"average_similarity\":" << result.average_similarity << ",";
        std::cout << "\"elapsed_ms\":" << elapsed_ms << ",";
        std::cout << "\"files\":[";
        for (std::size_t index = 0; index < result.files.size(); ++index) {
            const ClusterFileInfo& file = result.files[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"path\":\"" << json_escape(file.path) << "\",";
            std::cout << "\"size\":" << file.size << ",";
            std::cout << "\"shingle_count\":" << file.shingle_count << ",";
            std::cout << "\"sampled\":" << (file.sampled ? "true" : "false") << ",";
            std::cout << "\"cluster\":" << file.cluster << "}";
        }
        std::cout << "],\"groups\":[";
        for (std::size_t index = 0; index < result.groups.size(); ++index) {
            const ClusterGroup& group = result.groups[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"id\":" << group.id << ",\"bytes\":" << group.bytes
                      << ",\"members\":[";
            for (std::size_t member = 0; member < group.members.size(); ++member) {
                if (member != 0) std::cout << ",";
                std::cout << group.members[member];
            }
            std::cout << "]}";
        }
        std::cout << "],\"pairs\":[";
        for (std::size_t index = 0; index < result.pairs.size(); ++index) {
            const ClusterPair& pair = result.pairs[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"a\":" << pair.a << ",\"b\":" << pair.b
                      << ",\"similarity\":" << pair.similarity << "}";
        }
        std::cout << "]}\n";
        return 0;
    }

    std::cout << "聚类路径: " << input << "\n";
    std::cout << "文件数量: " << result.files.size() << "，簇数量: " << result.groups.size()
              << "，平均相似度: " << result.average_similarity << "\n";
    std::cout << "参数: shingle=" << options.shingle_size << " sketch=" << options.sketch_size
              << " threshold=" << options.threshold << "，耗时 " << elapsed_ms << " ms\n";
    for (const ClusterGroup& group : result.groups) {
        std::cout << "  簇 #" << group.id << "（" << group.members.size() << " 个文件，"
                  << format_bytes(group.bytes) << "）\n";
        for (const std::size_t member : group.members) {
            std::cout << "    " << result.files[member].path << "\n";
        }
    }
    if (!result.pairs.empty()) {
        std::cout << "最相似文件对:\n";
        for (std::size_t index = 0; index < std::min<std::size_t>(5, result.pairs.size());
             ++index) {
            const ClusterPair& pair = result.pairs[index];
            std::cout << "  " << result.files[pair.a].path << " <-> "
                      << result.files[pair.b].path << "  " << pair.similarity << "\n";
        }
    }
    return 0;
}

// ------------------------------------------------------------------ graph
int command_plan(const std::vector<std::string>& arguments) {
    if (arguments.empty()) {
        fail("用法: acompress plan <文件> [--route-goal balanced|size|decode] "
             "[--offset N] [--length N] [--json]");
    }
    std::string input = arguments[0];
    std::string goal = "balanced";
    std::uint64_t offset = 0, length = 0;
    bool json = false;
    for (std::size_t i = 1; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= arguments.size()) fail(std::string("参数 ") + name + " 缺少取值");
            return arguments[++i];
        };
        if (argument == "--route-goal") goal = next_value("--route-goal");
        else if (argument == "--offset") offset = parse_size(next_value("--offset"));
        else if (argument == "--length") length = parse_size(next_value("--length"));
        else if (argument == "--json") json = true;
        else fail("未知选项: " + argument);
    }
    if (offset > (1ull << 40)) fail("--offset 超出范围");
    const fs::path path = path_from_utf8(input);
    std::error_code ec;
    const auto file_size = fs::file_size(path, ec);
    if (ec) fail("无法读取文件大小: " + input);
    if (offset > file_size) fail("--offset 超过文件大小");
    if (!length || length > file_size - offset) length = file_size - offset;
    if (!length) fail("plan 区域为空");
    if (length > (64ull << 20)) fail("plan 单次区域最多 64 MiB");
    Bytes data(static_cast<std::size_t>(length));
    std::ifstream stream(path, std::ios::binary);
    if (!stream) fail("无法打开文件: " + input);
    stream.seekg(static_cast<std::streamoff>(offset));
    stream.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (stream.gcount() != static_cast<std::streamsize>(data.size()))
        fail("读取 plan 区域失败: " + input);

    UnifiedTrace trace;
    const Selection plan = compile_unified(data, goal, &trace);
    if (plan.available == 0 || plan.candidates.size() != 1)
        fail("统一规划器未返回唯一可执行图");
    const Route& chosen = plan.candidates.front();
    const std::string chain = chain_to_text(chosen.chain);
    if (json) {
        std::cout << "{\"ok\":true,\"file\":\"" << json_escape(input)
                  << "\",\"offset\":" << offset << ",\"length\":" << length
                  << ",\"goal\":\"" << json_escape(goal) << "\",\"preferred\":"
                  << chosen.id << ",\"execution\":" << static_cast<unsigned>(chosen.execution)
                  << ",\"graph_bytes\":" << chosen.graph_bytes
                  << ",\"chain\":\"" << json_escape(chain)
                  << "\",\"decision\":\"" << json_escape(trace.decision)
                  << "\",\"profile_bytes\":" << trace.profile_bytes
                  << ",\"probe_budget_bytes\":" << trace.probe_budget_bytes
                  << ",\"probe_calls\":" << trace.probe_calls
                  << ",\"probe_input_bytes\":" << trace.probe_input_bytes
                  << ",\"baseline_sample_bytes\":" << trace.baseline_sample_bytes
                  << ",\"baseline_validation_bytes\":" << trace.baseline_validation_bytes
                  << ",\"small_early_return\":" << (trace.decision == "small.baseline" ? "true" : "false")
                  << ",\"queue\":[";
        for (std::size_t i = 0; i < trace.queue.size(); ++i) {
            if (i) std::cout << ',';
            const auto& item = trace.queue[i];
            std::cout << "{\"position\":" << i + 1 << ",\"id\":" << item.id
                      << ",\"chain\":\"" << json_escape(item.chain)
                      << "\",\"state\":\"" << item.state << "\"}";
        }
        std::cout << "],\"trials\":[";
        for (std::size_t i = 0; i < trace.trials.size(); ++i) {
            const auto& trial = trace.trials[i];
            if (i) std::cout << ',';
            std::cout << "{\"id\":" << trial.id << ",\"chain\":\""
                      << json_escape(trial.chain) << "\",\"sample_input\":"
                      << trial.sample_input << ",\"sample_bytes\":" << trial.sample_bytes
                      << ",\"validation_bytes\":" << trial.validation_bytes
                      << ",\"admitted\":" << (trial.admitted ? "true" : "false")
                      << ",\"chosen\":" << (trial.chosen ? "true" : "false") << '}';
        }
        std::cout << "]}\n";
    } else {
        std::cout << "决策: " << trace.decision << "\n"
                  << "选择: " << chain << " (模板 " << chosen.id << ", "
                  << chosen.graph_bytes << " B 图项)\n"
                  << "画像: " << trace.profile_bytes << " B；试压: "
                  << trace.probe_input_bytes << " B / " << trace.probe_budget_bytes
                  << " B 预算，" << trace.probe_calls << " 次\n"
                  << "基线样本: 训练 " << trace.baseline_sample_bytes
                  << " B，验证 " << trace.baseline_validation_bytes << " B\n";
        for (const auto& trial : trace.trials) {
            std::cout << (trial.chosen ? "* " : "  ") << '[' << trial.id << "] "
                      << trial.chain << "：训练 " << trial.sample_bytes << " B";
            if (trial.validation_bytes) std::cout << "，验证 " << trial.validation_bytes << " B";
            std::cout << (trial.admitted ? "，通过" : "，未通过") << "\n";
        }
    }
    return 0;
}

int command_graph(const std::vector<std::string>& arguments) {
    if (arguments.empty() || arguments[0] != "validate") {
        fail("用法: acompress graph validate --chain \"delta.v1(width=4)->lz77h.v1(level=9)\" [--json]");
    }
    std::string chain_text;
    bool json = false;
    for (std::size_t i = 1; i < arguments.size(); ++i) {
        const std::string& argument = arguments[i];
        if (argument == "--chain") {
            if (i + 1 >= arguments.size()) fail("--chain 缺少取值");
            chain_text = arguments[++i];
        } else if (argument == "--json") {
            json = true;
        } else {
            fail("未知选项: " + argument);
        }
    }
    if (chain_text.empty()) fail("缺少 --chain");

    auto emit_error = [&](const std::string& message) {
        if (json) {
            std::cout << "{\"ok\":false,\"error\":\"" << json_escape(message) << "\"}\n";
            return 0;
        }
        std::cout << "计算图无效: " << message << "\n";
        return 1;
    };

    GraphChain chain;
    try {
        chain = graph_from_text(chain_text);
        validate_chain(chain);
        // 参数名必须属于组件声明的参数集合，避免拼写错误被静默忽略。
        for (const GraphNode& node : chain) {
            const ICodec& codec = CodecRegistry::instance().require(node.codec);
            const CodecDescriptor descriptor = codec.describe();
            for (const auto& [name, value] : node.params.values()) {
                (void)value;
                bool known = false;
                for (const ParamSpec& parameter : descriptor.params) {
                    if (parameter.name == name) {
                        known = true;
                        break;
                    }
                }
                if (!known) {
                    return emit_error("组件 " + node.codec + " 不支持参数 " + name);
                }
            }
        }
    } catch (const std::exception& error) {
        return emit_error(error.what());
    }

    // 构造确定性的混合样本：可压缩文本 + 高熵字节，覆盖变换与熵编码路径。
    Bytes sample;
    const std::string text =
        "AdaptiveCompress graph validation sample: bwt mtf rle lz77 huffman delta. "
        "计算图校验样本，包含重复文本与随机字节。\n";
    while (sample.size() < 64 * 1024) {
        sample.insert(sample.end(), text.begin(), text.end());
    }
    std::uint64_t state = 0x9E3779B97F4A7C15ull;
    for (int i = 0; i < 32 * 1024; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        sample.push_back(static_cast<std::uint8_t>(state & 0xFFu));
    }

    // Match the input contract of the entry node. The container fixtures
    // exercise byte routing only, without opening a document or rendering it.
    auto starts=[&](std::string_view op) {
        return chain_text.starts_with("in:"+std::string(op)+":") ||
               chain_text.find("|in:"+std::string(op)+":")!=std::string::npos;
    };
    if (starts("office")) sample=base64_decode("UEsDBBQAAAAAAAAAIQDHHBc8CAAAAAgAAAATAAAAW0NvbnRlbnRfVHlwZXNdLnhtbDxUeXBlcy8+UEsDBBQAAAAAAAAAIQC5RGlIGQAAABkAAAARAAAAd29yZC9kb2N1bWVudC54bWw8ZG9jdW1lbnQ+dGVzdDwvZG9jdW1lbnQ+UEsBAhQAFAAAAAAAAAAhAMccFzwIAAAACAAAABMAAAAAAAAAAAAAAIABAAAAAFtDb250ZW50X1R5cGVzXS54bWxQSwECFAAUAAAAAAAAACEAuURpSBkAAAAZAAAAEQAAAAAAAAAAAAAAgAE5AAAAd29yZC9kb2N1bWVudC54bWxQSwUGAAAAAAIAAgCAAAAAgQAAAAAA");
    else if (starts("png")) sample=base64_decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgZGIGAAAOAAfXb+R4AAAAAElFTkSuQmCC");
    else if (starts("pdf")) {
        const std::string obj="%PDF-1.5\n1 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n%%EOF";
        sample.assign(obj.begin(),obj.end());
    } else if (starts("u32")) {
        sample.clear();
        for (unsigned i=0;i<8192;++i) put_u32(sample,i+(i%7));
    } else if (starts("numbers") || starts("ssv") || starts("csv") || starts("tsv")) {
        const char sep=starts("ssv") ? ';' : starts("tsv") ? '\t' : ',';
        auto pos=chain_text.find("in:");
        auto from=chain_text.find(':',pos+3)+1;
        auto to=chain_text.find('|',from);
        auto ports=chain_text.substr(from,to-from);
        auto count=std::count(ports.begin(),ports.end(),'+')+1;
        sample.clear();
        for (int i=0;i<2048;++i) {
            for (int j=0;j<count;++j) {
                auto field=std::to_string(i+j*3);
                sample.insert(sample.end(),field.begin(),field.end());
                sample.push_back(j+1==count ? '\n' : sep);
            }
        }
    }
    const auto node_count=chain_text.find(':')==std::string::npos ? chain.size() :
        size_t(1+std::count(chain_text.begin(),chain_text.end(),'|'));
    const auto start = std::chrono::steady_clock::now();
    try {
        const ChainEncodeResult encoded = encode_chain(chain, ByteView(sample));
        const Bytes decoded =
            decode_chain(chain, ByteView(encoded.data), encoded.node_metadata);
        const auto end = std::chrono::steady_clock::now();
        const double elapsed_ms =
            std::chrono::duration<double, std::milli>(end - start).count();
        const bool roundtrip_ok = decoded == sample;
        if (!roundtrip_ok) return emit_error("往返结果与输入不一致");

        if (json) {
            std::cout << "{\"ok\":true,";
            std::cout << "\"chain\":\"" << json_escape(chain_to_text(chain)) << "\",";
            std::cout << "\"node_count\":" << node_count << ",";
            std::cout << "\"sample_bytes\":" << sample.size() << ",";
            std::cout << "\"compressed_bytes\":" << encoded.data.size() << ",";
            std::cout << "\"ratio\":"
                      << static_cast<double>(encoded.data.size()) /
                             static_cast<double>(sample.size())
                      << ",";
            std::cout << "\"roundtrip\":true,";
            std::cout << "\"elapsed_ms\":" << elapsed_ms << "}\n";
        } else {
            std::cout << "计算图有效: " << chain_to_text(chain) << "\n";
            std::cout << "节点数: " << node_count << "，样本: " << sample.size()
                      << " 字节，压缩后: " << encoded.data.size() << " 字节（"
                      << ratio_text(sample.size(), encoded.data.size()) << "），耗时 "
                      << elapsed_ms << " ms\n";
            std::cout << "往返校验: 通过\n";
        }
        return 0;
    } catch (const std::exception& error) {
        return emit_error(error.what());
    }
}

// ----------------------------------------------------------------- codecs
int command_benchmark(const std::vector<std::string>& arguments) {
    std::vector<std::string> inputs;
    bool json = false;
    bool csv = false;
    bool keep = false;
    int threads = 1;
    int level = 6;
    bool dedup = false;
    std::string chunker = "fixed";
    std::uint64_t chunk_size = 1ull << 20;

    for (std::size_t index = 0; index < arguments.size(); ++index) {
        const std::string& argument = arguments[index];
        auto next_value = [&](const char* option) -> std::string {
            if (index + 1 >= arguments.size()) fail(std::string(option) + " 缺少参数");
            return arguments[++index];
        };
        if (argument == "--json") {
            json = true;
        } else if (argument == "--csv") {
            csv = true;
        } else if (argument == "--keep") {
            keep = true;
        } else if (argument == "--dedup") {
            dedup = true;
        } else if (argument == "--threads") {
            threads = parse_thread_count(next_value("--threads"));
        } else if (argument == "-l" || argument == "--level") {
            level = std::stoi(next_value("--level"));
        } else if (argument == "--chunker") {
            chunker = next_value("--chunker");
        } else if (argument == "-C" || argument == "--chunk-size") {
            chunk_size = parse_size(next_value("--chunk-size"));
        } else if (!argument.empty() && argument[0] == '-') {
            fail("benchmark 未知选项: " + argument);
        } else {
            inputs.push_back(argument);
        }
    }
    if (inputs.empty()) fail("benchmark 需要至少一个输入文件或目录");
    if (json && csv) fail("--json 与 --csv 不能同时使用");
    if(chunker!="fixed")fail("V9 benchmark requires fixed chunking");
    if(chunk_size<4096||chunk_size>(32u<<20))fail("V9 benchmark chunk size must be 4 KiB..32 MiB");
    if (threads < 1 || threads > 32) fail("--threads 必须在 1..32 之间");

    struct Row {
        CompressionMode mode;
        std::uint64_t archive_bytes = 0;
        std::uint64_t raw_bytes = 0;
        std::uint64_t chunks = 0;
        std::uint64_t unique_chunks = 0;
        std::uint64_t dedup_chunks = 0;
        double elapsed_ms = 0.0;
        std::string path;
    };
    std::vector<Row> rows;
    struct BenchmarkFiles {
        fs::path folder;
        bool keep;
        std::vector<fs::path> files;
        ~BenchmarkFiles() {
            if (keep) return;
            std::error_code ec;
            for (const auto& path : files) fs::remove(path, ec);
            fs::remove(folder, ec);
        }
    };
    const auto name_suffix = "ac-benchmark-" + std::to_string(std::random_device{}());
    std::error_code temp_error;
    auto directory = fs::temp_directory_path(temp_error) / name_suffix;
    if (keep || temp_error || !fs::create_directory(directory, temp_error)) {
        directory = fs::current_path() / name_suffix;
        if (!fs::create_directory(directory)) fail("不能创建独立的基准测试目录");
    }
    BenchmarkFiles scratch{directory, keep, {}};
    const std::vector<CompressionMode> modes = {
        CompressionMode::Fast, CompressionMode::Balanced, CompressionMode::Extreme};

    for (const CompressionMode mode : modes) {
        const std::string name = std::string(to_string(mode));
        const std::string output =
            path_to_utf8(directory / ("benchmark_" + name + ".acp"));
        scratch.files.push_back(path_from_utf8(output));
        CompressOptions options;
        options.mode = mode;
        options.route_model="unified";options.mature_backend=true;options.auto_archive_budget=true;
        options.level = level;
        options.chunker = parse_chunker_kind(chunker);
        options.chunk_size = chunk_size;
        options.dedup = dedup;
        options.threads = threads;
        ArchiveWriter writer(output, options, false);
        for (const std::string& input : inputs) writer.add_path(path_from_utf8(input));
        const auto started = std::chrono::steady_clock::now();
        const CompressReport report = writer.finish();
        const auto ended = std::chrono::steady_clock::now();
        const double elapsed_ms =
            std::chrono::duration<double, std::milli>(ended - started).count();
        rows.push_back(Row{mode, report.compressed_bytes, report.raw_bytes, report.chunks,
                           report.unique_chunks, report.dedup_chunks, elapsed_ms, output});
        if (!keep) {
            fs::remove(scratch.files.back());
            scratch.files.pop_back();
        }
    }

    if (json) {
        std::cout << "{\"entries\":" << inputs.size() << ",\"results\":[";
        for (std::size_t index = 0; index < rows.size(); ++index) {
            const Row& row = rows[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"mode\":\"" << to_string(row.mode) << "\",";
            std::cout << "\"archive_bytes\":" << row.archive_bytes << ",";
            std::cout << "\"raw_bytes\":" << row.raw_bytes << ",";
            std::cout << "\"ratio\":"
                      << (row.raw_bytes == 0
                              ? 0.0
                              : static_cast<double>(row.archive_bytes) /
                                    static_cast<double>(row.raw_bytes))
                      << ",";
            std::cout << "\"chunks\":" << row.chunks << ",";
            std::cout << "\"unique_chunks\":" << row.unique_chunks << ",";
            std::cout << "\"dedup_chunks\":" << row.dedup_chunks << ",";
            std::cout << "\"elapsed_ms\":" << row.elapsed_ms << "}";
        }
        std::cout << "]}\n";
    } else if (csv) {
        std::cout << "mode,archive_bytes,raw_bytes,ratio_percent,chunks,unique_chunks,"
                     "dedup_chunks,elapsed_ms\n";
        for (const Row& row : rows) {
            std::cout << to_string(row.mode) << "," << row.archive_bytes << ","
                      << row.raw_bytes << ","
                      << (row.raw_bytes == 0
                              ? 0.0
                              : 100.0 * static_cast<double>(row.archive_bytes) /
                                    static_cast<double>(row.raw_bytes))
                      << "," << row.chunks << "," << row.unique_chunks << ","
                      << row.dedup_chunks << "," << row.elapsed_ms << "\n";
        }
    } else {
        std::cout << "Benchmark: " << inputs.size() << " 个输入，"
                  << format_bytes(rows.front().raw_bytes) << "\n";
        std::cout << "模式        归档大小      占比      数据块    耗时\n";
        for (const Row& row : rows) {
            std::cout << std::left << std::setw(12) << to_string(row.mode)
                      << std::setw(14) << format_bytes(row.archive_bytes)
                      << std::setw(10) << ratio_text(row.raw_bytes, row.archive_bytes)
                      << std::setw(10) << row.chunks << row.elapsed_ms << " ms\n";
        }
    }

    if (keep) std::cerr << "已保留基准归档 " << path_to_utf8(directory) << "\n";
    return 0;
}

int command_graph_language(const std::vector<std::string>& arguments) {
    if (arguments.size() != 1 || arguments.front() != "--json")
        fail("usage: acompress graph-language --json");
    using namespace frozen8;
    std::cout << "{\"schema\":\"ac-encoder-graph-language-v1\",\"language\":\"" << language
              << "\",\"policy\":\"" << policy << "\",\"encoder_only\":true,"
              << "\"candidate_id_scheme\":\"cand_ + first 16 lowercase hex characters of SHA256(canonical_chain_ascii)\","
              << "\"requires\":\"zstd.v1\",\"online_available\":"
              << (CodecRegistry::instance().find("zstd.v1") ? "true" : "false")
              << ",\"controls\":{\"bounded_two_full\":\"--graph-online\","
              << "\"frozen_single_full\":\"--graph-online-single\","
              << "\"fixed_layout_unified\":\"--routes unified --no-auto-layout\","
              << "\"external_plan\":\"--graph-plan\",\"external_payload\":\"--graph-payload-dir\","
              << "\"planner_queue\":\"plan --json\",\"stage_profile_environment\":\"AC_PROFILE=1\"},"
              << "\"bounds\":{\"max_block_bytes\":" << max_block_bytes
              << ",\"full_attempts_per_nonempty_block\":" << full_attempts
              << ",\"probe_attempts_per_block\":" << probe_attempts
              << ",\"probe_span_max\":" << probe_span_max << ",\"probe_span_min\":" << probe_span_min
              << ",\"probe_alignment\":" << probe_alignment
              << ",\"probe_raw_divisor\":" << probe_raw_divisor
              << ",\"probe_margin_percent\":" << probe_margin_percent
              << "},\"raw_store_is_implicit_copy\":true,\"online_prefix_cache\":false,"
              << "\"counters\":{\"online_blocks\":\"started_nonempty_blocks\","
              << "\"online_full_encodes\":\"full_attempts_including_discarded\","
              << "\"online_full_input_bytes\":\"raw_bytes_fed_to_full_attempts\","
              << "\"online_probe_calls\":\"sample_encode_attempts\","
              << "\"online_probe_input_bytes\":\"sample_bytes_fed_to_attempts\","
              << "\"online_proposed\":\"full_attempts_using_challenger\","
              << "\"online_baseline\":\"full_attempts_using_zstd5\","
              << "\"online_store_fallbacks\":\"stores_materialized_after_full_attempt\","
              << "\"online_reencodes\":\"full_winner_reencodes_in_writer\"},\"candidates\":[";
    for (std::size_t i = 0; i < chains.size(); ++i) {
        if (i) std::cout << ',';
        const auto chain = chains[i];
        const auto digest = sha256_hex(sha256(ByteView(reinterpret_cast<const uint8_t*>(chain.data()),
                                                     chain.size())));
        std::cout << "{\"candidate_id\":\"cand_" << digest.substr(0,16)
                  << "\",\"chain\":\"" << chain << "\",\"role\":\""
                  << (i == store ? "implicit-store" : i == zstd5 ? "incumbent" : "challenger") << "\"}";
    }
    std::cout << "]}\n";
    return 0;
}

int command_codecs(const std::vector<std::string>& arguments) {
    bool json = false;
    for (const std::string& argument : arguments) {
        if (argument == "--json") json = true;
        else fail("未知选项: " + argument);
    }
    register_builtin_codecs();
    const std::vector<CodecDescriptor> descriptors = CodecRegistry::instance().descriptors();

    if (json) {
        std::cout << "{\"codecs\":[";
        for (std::size_t index = 0; index < descriptors.size(); ++index) {
            const CodecDescriptor& descriptor = descriptors[index];
            if (index != 0) std::cout << ",";
            std::cout << "{\"id\":\"" << json_escape(descriptor.id) << "\",";
            std::cout << "\"name\":\"" << json_escape(descriptor.name) << "\",";
            std::cout << "\"kind\":\"" << to_string(descriptor.kind) << "\",";
            std::cout << "\"version\":" << descriptor.version << ",";
            std::cout << "\"invertible\":" << (descriptor.invertible ? "true" : "false") << ",";
            std::cout << "\"description\":\"" << json_escape(descriptor.description) << "\",";
            std::cout << "\"params\":[";
            for (std::size_t p = 0; p < descriptor.params.size(); ++p) {
                const ParamSpec& parameter = descriptor.params[p];
                if (p != 0) std::cout << ",";
                std::cout << "{\"name\":\"" << json_escape(parameter.name) << "\",";
                std::cout << "\"type\":\"" << json_escape(parameter.type) << "\",";
                std::cout << "\"default\":\"" << json_escape(parameter.default_value) << "\",";
                std::cout << "\"description\":\"" << json_escape(parameter.description) << "\"";
                if (!parameter.min_value.empty()) {
                    std::cout << ",\"min\":\"" << json_escape(parameter.min_value) << "\"";
                }
                if (!parameter.max_value.empty()) {
                    std::cout << ",\"max\":\"" << json_escape(parameter.max_value) << "\"";
                }
                if (!parameter.allowed_values.empty()) {
                    std::cout << ",\"allowed\":\"" << json_escape(parameter.allowed_values)
                              << "\"";
                }
                std::cout << "}";
            }
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    }

    std::cout << "已注册算法组件（" << descriptors.size() << "）:\n";
    for (const CodecDescriptor& descriptor : descriptors) {
        std::cout << "  " << descriptor.id << "  [" << to_string(descriptor.kind) << " v"
                  << descriptor.version << (descriptor.invertible ? ", 可逆" : ", 不可逆")
                  << "]\n";
        std::cout << "      " << descriptor.name << " - " << descriptor.description << "\n";
        for (const ParamSpec& parameter : descriptor.params) {
            std::cout << "      参数 " << parameter.name << " (" << parameter.type
                      << ", 默认 " << parameter.default_value << "): "
                      << parameter.description << "\n";
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    ac::profile::Report report;
    ac::profile::Timer command_timer(ac::profile::command);
    try {
        const auto arguments = [&] {
            ac::profile::Timer timer(ac::profile::startup);
            configure_console_utf8();
            register_builtin_codecs();
            return collect_arguments(argc, argv);
        }();
        if (arguments.size() < 2) {
            print_usage();
            return arguments.size() < 2 ? 1 : 0;
        }
        const std::string command = arguments[1];
        std::vector<std::string> rest(arguments.begin() + 2, arguments.end());
        const bool product_pack=command=="c"||command=="compress";
        if(product_pack&&std::find(rest.begin(),rest.end(),"--cross-file")!=rest.end())
            fail("--cross-file is not a V9 product writer; V9 discovers cross-file layouts automatically");
        if (const int xf_status=ac::xf::dispatch(command=="research-compress"?"compress":command,rest); xf_status>=0) return xf_status;

        if (command == "help" || command == "--help" || command == "-h") {
            print_usage();
            return 0;
        }
        if (command == "--version" || command == "-V") {
            std::cout << "acompress " << kVersion << "\n";
            return 0;
        }
        if (command == "compress" || command == "c") return command_compress(rest);
        if (command == "research-compress") return command_compress(rest,true);
        if (command == "decompress" || command == "d" || command == "x")
            return command_decompress(rest);
        if (command == "list" || command == "l" || command == "ls") return command_list(rest);
        if (command == "test" || command == "t") return command_test(rest);
        if (command == "info" || command == "i") return command_info(rest);
        if (command == "analyze" || command == "a") return command_analyze(rest);
        if (command == "cluster") return command_cluster(rest);
        if (command == "benchmark") return command_benchmark(rest);
        if (command == "graph") return command_graph(rest);
        if (command == "graph-language") return command_graph_language(rest);
        if (command == "plan") return command_plan(rest);
        if (command == "cat") return command_cat(rest);
        if (command == "codecs") return command_codecs(rest);

        print_usage();
        std::cerr << "错误: 未知命令 " << command << "\n";
        return 1;
    } catch (const std::bad_alloc&) {
        std::cerr << "错误: 内存不足，请增加内存预算或减小块大小和线程数\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "错误: " << error.what() << "\n";
        return 1;
    }
}
