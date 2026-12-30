// .acp 自适应压缩归档格式（V1）。
//
// 文件布局（偏移量全部相对于文件起点，小端序）：
//   [0,128)      Header
//   [128,...)    Data Section     压缩后的数据块连续存放
//   Manifest    文件清单：路径、类型、大小、时间戳、块范围
//   Graph Table 计算图定义（组件链 + 参数）
//   Chunk Table 每块：图 ID、偏移、原始/压缩大小、CRC32C、元数据
//   Index       随机访问索引（文件 -> 块区间）
//   Checksum    归档级 CRC32C
//
// 设计约束：
//   * 解压不依赖机器学习模型，所有算法选择都记录在归档中；
//   * 每个数据块独立校验，单块损坏可被定位；
//   * 支持按文件局部解压（只读取该文件的块）；
//   * 版本号独立，后续可扩展而保持旧归档可读。
#pragma once

#include "ac/chunker.hpp"
#include "ac/course_dp.hpp"
#include "ac/course_search_config.hpp"
#include "ac/unified.hpp"
#include "ac/common.hpp"
#include "ac/compressor.hpp"
#include "ac/pipeline.hpp"
#include "ac/platform.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace ac {

constexpr std::uint32_t kArchiveHeaderSize = 128;
constexpr std::uint32_t kArchiveFormatVersion = 3; // 普通归档默认 V3，差分归档 V4
constexpr std::uint32_t kArchiveVersionWithDictionary = 2;
constexpr std::uint32_t kArchiveVersionWithSolid = 3;
constexpr std::uint32_t kNoChunk = 0xFFFFFFFFu;
constexpr std::uint32_t kDictionaryTableMagic = 0x32544344u; // "DCT2"
// 数据块标志位：bit0 表示该块是去重引用，实际数据位于 ref_chunk。
constexpr std::uint32_t kChunkFlagReference = 1u;
constexpr std::uint32_t kChunkFlagContainerRecipe = 8u; // V8: bounded slices of earlier literal pool frames
constexpr std::uint32_t kChunkFlagPatch = 4u; // v5: ADD, COPY, RUN
constexpr std::uint32_t kChunkFlagDelta = 2u; // v4: XOR against an earlier literal

enum class EntryType : std::uint8_t {
    File = 0,
    Directory = 1,
};

struct UnifiedObjectSlice { uint32_t object=0; uint64_t offset=0,length=0; };

struct ArchiveEntry {
    std::string path; // 归档内路径，'/' 分隔，UTF-8
    EntryType type = EntryType::File;
    std::uint64_t size = 0;
    std::uint64_t mtime_ms = 0;
    std::uint32_t first_chunk = 0;
    std::uint32_t chunk_count = 0;
    std::uint64_t solid_offset = 0; // V3：在固实块内的偏移
    std::vector<UnifiedObjectSlice> object_slices; // V9 file references
};

struct GraphInfo {
    std::uint32_t id = 0;
    GraphChain chain;
};

struct ContainerSlice {
    std::uint32_t base=0, offset=0, length=0;
};

struct ChunkInfo {
    std::uint32_t graph_id = 0;
    std::uint32_t flags = 0;
    std::uint32_t ref_chunk = kNoChunk;
    std::uint64_t data_offset = 0; // 相对于数据段起点
    std::uint32_t raw_size = 0;
    std::uint32_t compressed_size = 0;
    std::uint32_t crc32c = 0;
    std::vector<Bytes> metadata;
    std::vector<ContainerSlice> container_recipe;
    std::vector<UnifiedObjectSlice> object_dependencies;
};

struct ArchiveSummary {
    std::uint16_t version = 0;
    std::uint16_t flags = 0;
    std::uint32_t entry_count = 0;
    std::uint32_t file_count = 0;
    std::uint32_t chunk_count = 0;
    std::uint32_t graph_count = 0;
    std::uint32_t dictionary_count = 0;
    std::uint32_t solid_file_count = 0;
    std::uint32_t solid_group_count = 0;
    std::uint64_t archive_size = 0;
    std::uint64_t data_offset = kArchiveHeaderSize;
    std::uint64_t data_size = 0;
    std::uint64_t raw_bytes = 0;
    std::vector<ArchiveEntry> entries;
    std::vector<GraphInfo> graphs;
    std::vector<ChunkInfo> chunks;
};

struct CompressOptions {
    // Explicit internal research entry only; product and API default to V9.
    bool legacy_research_writer = false;
    CompressionMode mode = CompressionMode::Balanced;
    int level = 6;
    std::uint64_t chunk_size = 1u << 20; // 固定块大小或 CDC 平均块大小
    ChunkerKind chunker = ChunkerKind::Fixed;
    bool dedup = false;
    bool similar = false;
    int threads = 1; // 并行压缩/解码线程数；去重时引用判定串行、唯一块并行
    std::string dictionary_b64; // 可选共享字典（base64），嵌入计算图参数
    std::uint32_t auto_dict_size = 0; // >0 时从输入文件采样自动构建字典
    std::string auto_policy_path; // auto 模式策略文件
    std::uint32_t solid_threshold = 0; // >0 时不超过该大小的文件合并为固实块
    bool solid_cluster = false; // 固实分组前按 MinHash 聚类排序
    double solid_cluster_threshold = 0.5; // MinHash 聚类相似度阈值
    std::uint32_t solid_group_size = 0; // 每组最大原始字节；0 表示 max(阈值, 1 MB)
    bool verbose = false;
    Deadline deadline = Deadline::max();
    // CLI sets this before enumeration so the auto wall budget includes scan.
    Deadline auto_archive_started = Deadline::max();
    bool auto_archive_default_deadline = false;
    GraphChain explicit_graph{};
    // Experimental: TSV of <raw-block sha256>\t<chain>; empty by default.
    bool graph_online = false;
    bool graph_online_single = false;
    std::string graph_plan_path;
    // Experimental: directory of <sha>.payload / <sha>.meta winner bundles
    // paired with graph_plan_path; empty means the old chain-only path.
    std::string graph_payload_dir;
    std::string block_model;
    std::string second_model;
    bool model_turbo = false;
    bool adaptive_zstd = false;
    // Opt-in mature-router experiment: after the unified graph result, compare
    // actual full-block bytes against LZMA2 level-6 candidates (plain and
    // transform-preserving). Chunk/solid defaults for this mode are set by
    // the CLI; default archives are unchanged.
    bool mature_backend = false;
    bool block_history = true;  // mature ordered writer only
    bool dynamic_graph = true;
    bool compact_metadata = false; // experimental v6: metadata envelope only if net savings
    bool dynamic_grade_marginal = false; // experimental same-terminal sampled grade policy
    bool dynamic_factorized_full = false; // opt-in quality measured independent leaves
    bool dynamic_quality_portfolio = false; // opt-in R3 + quality A + B
    bool dynamic_quality = false; // guarded baseline + extra search stage
    bool dynamic_beam = false; // opt-in expanded graph search
    bool dynamic_deflate = false; // explicit opt-in for new decoder opcode
    bool layout_search = false; // low-budget content grouping / dedup portfolio
    bool access_archive_budget = false; // Stage10: prefer cheaper single-file reads within 0.5% of measured minimum
    bool joint_small_metadata = false; // opt-in V7 joint table; compact v6/old wire remain size controls
    bool auto_small_metadata = false; // opt-in metadata-density gate for bounded existing v6 wire format
    bool auto_archive_budget = false;
    // Explicit whole-plan resource constraints for the V9 unified search.
    uint64_t resource_memory_bytes=0, max_decode_us=0, max_access_bytes=0;
    double max_access_amplification=8.0;
    double auto_decode_multiplier=0.0; // 0 disables automatic decode envelope; explicit maximum wins
    bool access_amplification_explicit=false, custom_group_member=false, custom_group_capacity=false;
    bool no_container_pool = false; // auto V8 exact member sharing; ablation only
    bool container_pool_custom_layout = false; // explicit caller chunk/solid layout is authoritative
    bool free_search_audit = false; // full raw backend replay even for large blocks
    bool balanced_archive_budget = false; // Stage9 encoder scheduling only, opt-in
    bool stream_layout_guard = false; // opt-in sequential disk-staged portfolio
    bool bounded_stream_payload = false; // internal child writer, lazy solid groups
    std::string solid_order_search; // extension/content/both; experimental whole archive guard
    std::string dynamic_model_path; // explicitly supplied model; empty preserves rules
    bool schema_groups=false;
    std::string route_model;
    std::string route_goal="balanced";
    std::string route_trace_path; // JSONL per-block planner diagnostics for --routes unified
    bool unified_stats = false; // collect per-archive unified planner counters without writing trace JSONL
    bool no_auto_layout = false; // exact independent layout control for unified comparisons
    bool unified_full_guard = false; // compare baseline+all finalists on full blocks
    std::string graph_policy;
    bool joint = false;
    unsigned free_decode_tolerance_bp = 0; // Max whole-archive growth in basis points; zero is strict.
    unsigned decode_slack = 0;
    unsigned model_speed = 0;
    unsigned model_memory = 0;
    bool adaptive_search = false;
    bool mst = false;
    bool solid_dp = false;
    unsigned beam_width = 0;
    unsigned partition_steps = 0;
    CourseSearchConfig course;
    bool course_stats_dp = false;
    unsigned course_dp_max_span = 4;
    double course_dp_penalty = 0.2;
    // 1 = legacy: --course-partition implies a 64 KiB solid threshold and the
    //     SSE span-limited DP (old evidence).
    // 2 = decoupled cheap layout: --solid is the only switch for solid grouping;
    //     --course-partition keeps only the baseline (chunker edges / capacity
    //     fill) instead of forcing span cuts; cluster labels never create hard
    //     boundaries. Change-point proposals and byte-rate DP come later.
    unsigned course_layout_version = 1;
    // Ablation switches for v2 layout DP (diagnostics only; default false):
    // skip the large-file region DP and/or the small-file group DP so the
    // region vs group contributions can be attributed separately.
    bool course_layout_no_region_dp = false;
    bool course_layout_no_group_dp = false;
    // Part 3 cheap: --course-joint-policy evidence. Scan same-size files for
    // exact duplicates and aligned near-duplicates; enable dedup / similar
    // only when that local evidence exists. Never disables an explicit flag.
    bool course_joint_evidence = false;
    CourseDpSink course_dp_trace;
    std::uint64_t max_archive_bytes = 0;
    double max_ratio_percent = 0; // 归档总大小 / 原始总大小，0 表示无约束
};

struct Forecast {
    uint64_t raw=0, bytes=0, blocks=0, files=0, samples=0, trials=0;
    double encode_ms=0, decode_ms=0;
};
struct CompressReport {
    struct UnifiedLayoutCandidate {
        std::string name, disposition, reason;
        uint64_t objects=0,raw_read_bytes=0,shared_bytes=0,estimated_bytes=0,actual_bytes=0;
        uint64_t access_bytes=0,encode_us=0,decode_us=0,sampled_ranges=0,unexamined_ranges=0;
        uint64_t probe_us=0,probe_sample_bytes=0,cache_hits=0;
        double access_amplification=0;
    };
    std::vector<UnifiedLayoutCandidate> unified_layout_candidates;
    std::vector<std::string> unified_layout_diagnostics;
    std::string unified_layout_winner;
    uint64_t unified_selected_wire_bytes=0,unified_selected_decode_us=0,unified_selected_access=0;
    uint64_t unified_memory_budget=0,unified_object_capacity=0,unified_decode_budget_us=0,unified_access_budget=0,unified_workers=0;
    double unified_access_amplification_budget=0,unified_selected_access_amplification=0,unified_exploration_fraction=0;
    uint64_t unified_cache_hits=0,unified_cache_reused_raw=0,unified_cache_peak_bytes=0;
    uint64_t unified_incumbent_decode_us=0,unified_pareto_candidates=0;
    uint64_t unified_incumbent_finalize_us=0,unified_finalize_us=0,unified_full_writes=0;
    uint64_t unified_incremental_explored=0,unified_incremental_improved=0,unified_incremental_inherited=0;
    double unified_auto_decode_multiplier=0;
    std::uint64_t container_pool_files=0, container_pool_frames=0, container_pool_raw=0;
    std::uint64_t container_pool_duplicates=0, container_pool_duplicate_count=0;
    std::uint64_t container_pool_charge=0, container_pool_direct_charge=0;
    std::string container_pool_reason="not-attempted";
    std::map<std::string,uint64_t> container_pool_probe;
    std::uint64_t free_all_fast_archive_bytes=0, free_measured_archive_plans=0;
    std::uint64_t free_strict_archive_bytes=0, free_fast_archive_bytes=0, free_fast_blocks=0;
    std::uint32_t archive_version = kArchiveFormatVersion;
    bool compact_metadata_applied = false;
    std::uint64_t metadata_original_bytes=0, metadata_wire_bytes=0, metadata_saved_bytes=0;
    uint64_t linked_files=0, region_cuts=0;
    uint64_t route_total=0, route_tried=0, route_rejected=0, route_wins=0;
    std::uint64_t unified_blocks=0, unified_profile_bytes=0;
    std::uint64_t unified_probe_calls=0, unified_probe_input_bytes=0;
    std::uint64_t unified_baseline_sample_bytes=0, unified_baseline_validation_bytes=0;
    std::uint64_t unified_high_entropy_sparse=0, unified_full_guard_blocks=0;
    std::uint64_t unified_verified_blocks=0, unified_baseline_blocks=0;
    std::uint64_t unified_no_budget_blocks=0;
    std::uint64_t mature_trials=0, mature_wins=0;
    std::uint64_t search_full_trials=0, floor_encode_attempts=0, floor_encode_success=0, floor_reused_store=0, floor_policy_skips=0, floor_encode_failed=0, special_full_completed=0, other_full_trials=0, search_probe_calls=0, search_probe_input_bytes=0, floor_encode_us=0, generic_full_us=0;
    // Selected-layout scope above; completed portfolio trials below include losers.
    std::uint64_t layout_pack_trials=0, layout_pack_input_bytes=0, layout_pack_us=0, layout_verify_us=0, layout_all_search_full=0, layout_all_floor_attempts=0, layout_all_probe_bytes=0;
    std::uint64_t budget_cache_hits=0,budget_cache_input_bytes=0,budget_cache_charge=0;
    std::uint64_t budget_probe_bytes=0, budget_dense_bytes=0, budget_related_bytes=0, budget_candidate_cap=0, budget_probe_us=0;
    std::uint64_t access_best_size=0,access_chosen_ppm=0,access_floor_ppm=0;
    std::string access_receipt;
    std::map<std::string,std::array<uint64_t,6>> component_costs;
    // Final logical input coverage after all aliases and patches replace trials.
    std::map<std::string,uint64_t> final_path_bytes;
    std::string budget_decision="quality";
    std::uint64_t entries = 0;
    std::uint64_t files = 0;
    std::uint64_t directories = 0;
    std::uint64_t chunks = 0;
    std::uint64_t unique_chunks = 0;
    std::string proposal;
    uint64_t generated=0, accepted=0, speed_swaps=0;
    std::uint64_t model_blocks = 0, model_fallbacks = 0;
    std::uint64_t search_calls = 0, search_layers = 0, pruned = 0;
    std::string solid_order_winner = "original";
    std::uint64_t solid_order_baseline = 0, solid_order_extension = 0, solid_order_content = 0;
    std::uint64_t layout_cluster_bytes = 0, layout_dedup_bytes = 0;
    std::uint64_t layout_anchor_groups=0,layout_anchor_trials=0,layout_anchor_best=0;
    std::string layout_anchor_decisions; // bounded per-cohort measured decisions
    std::uint64_t layout_separate_bytes=0,layout_terminal_bytes=0,layout_shared_anchor_bytes=0;
    std::uint64_t stream_trials=0,stream_peak_staged_bytes=0,stream_payload_limit=0;
    std::string stream_trial_receipt;
    std::uint64_t layout_sample_base = 0, layout_sample_dp = 0, layout_cluster_cuts = 0;
    std::uint64_t history_probes = 0, history_exact = 0, history_patch = 0, history_peak_bytes = 0;
    std::uint64_t version_members=0, history_cold_hits=0, history_early_patches=0;
    std::uint64_t lsh_candidates = 0, index_peak = 0, mst_edges = 0, solid_spans = 0;
    std::uint64_t delta_chunks = 0;
    std::uint64_t dedup_chunks = 0;
    std::uint64_t dedup_saved_bytes = 0; // 因去重而省略写入的压缩数据字节数
    std::uint64_t dictionary_bytes = 0; // 本次使用的共享字典字节数
    std::uint64_t solid_groups = 0;
    std::uint64_t solid_files = 0;
    // Course joint evidence gate (filled only with --course-joint-policy evidence).
    std::uint64_t joint_scanned_files = 0;
    std::uint64_t joint_pair_files = 0;
    std::uint64_t joint_same_size_pairs = 0;
    std::uint64_t joint_exact_dup_groups = 0;
    std::uint64_t joint_exact_dup_files = 0;
    std::uint64_t joint_aligned_pairs = 0;
    // MinHash related-file evidence over normal-block files (shifted / size-
    // different versions and insertion-style edits).
    std::uint64_t joint_normal_files = 0;
    std::uint64_t joint_minhash_pairs = 0;
    std::uint64_t joint_minhash_groups = 0;
    bool joint_dedup = false;
    bool joint_similar = false;
    // Layout v2 DP counters (only with --course-layout-policy v2 --course-partition).
    std::uint64_t layout_v2_region_runs = 0;
    std::uint64_t layout_v2_region_adopted = 0;
    std::uint64_t layout_v2_group_runs = 0;
    std::uint64_t layout_v2_group_adopted = 0;
    std::uint64_t layout_v2_change_points = 0;
    std::uint64_t layout_v2_anchors = 0;
    std::uint64_t layout_v2_verify_rejected = 0;
    std::int64_t layout_v2_predicted_saving = 0;
    std::uint64_t raw_bytes = 0;
    std::uint64_t data_bytes = 0;
    bool graph_online = false;
    bool graph_online_single = false;
    uint64_t online_blocks=0, online_full_encodes=0, online_full_input_bytes=0;
    uint64_t online_proposed=0, online_baseline=0, online_store_fallbacks=0;
    uint64_t online_probe_calls=0, online_probe_input_bytes=0;
    std::uint64_t payload_handoffs = 0; // experiment: blocks supplied as verified bytes
    std::uint64_t manifest_bytes=0, graph_bytes=0, chunk_table_bytes=0, index_bytes=0;
    std::uint64_t compressed_bytes = 0; // 归档整体大小
    double elapsed_ms = 0.0;
    std::map<std::uint32_t, std::uint64_t> chunks_per_graph;
    std::map<std::uint32_t, std::uint64_t> bytes_per_graph;
    std::map<std::uint32_t, std::string> graph_names;
};

// 压缩进度事件：供 CLI 的 --progress-jsonl 与工作台任务轮询使用。
struct ArchiveProgress {
    std::string stage;        // scan / compress / finalize / done
    std::string current_path; // 当前文件（相对路径）
    std::uint64_t processed_bytes = 0;
    std::uint64_t total_bytes = 0;
    std::uint64_t files_done = 0;
    std::uint64_t files_total = 0;
    std::uint64_t chunks = 0;
    std::uint64_t compressed_bytes = 0;
};

using ProgressCallback = std::function<void(const ArchiveProgress&)>;

namespace object_archive { class Archive; }
class ArchiveReader;

class ArchiveWriter {
public:
    ArchiveWriter(std::string archive_path, CompressOptions options, bool overwrite = false);
    ~ArchiveWriter();

    void add_path(const fs::path& path);
    // 导入已有归档的清单、图、块与数据段；必须在 add_path 之前调用。
    void import_archive(const std::string& archive_path);
    CompressReport finish();
    Forecast forecast() const;

    void set_progress_callback(ProgressCallback callback);
    void set_cancel_on_stdin(bool enabled) { cancel_on_stdin_ = enabled; }
    std::size_t planned_entries() const { return entries_.size(); }
    // Hash collected entry metadata only, not source contents. Empty means unavailable.
    std::string scanned_input_metadata_id() const;
    Layout automatic_layout() const;
    struct PreviewFile {
        std::string path;
        uint64_t bytes;
        unsigned group;
        bool linked;
    };
    std::vector<PreviewFile> preview_files() const;

private:
    struct PendingFile {
        fs::path source;
        std::size_t entry_index = 0;
        std::uint32_t cluster = 0;
    };

    void group_schema(std::vector<PendingFile>& files) const;
    CompressReport finish_order_portfolio();
    CompressReport finish_unified_objects();
    void order_small_files(std::vector<PendingFile>& files, CompressReport& report) const;
    void prepare_auto_archive_layout(std::vector<PendingFile>& files, CompressReport& report) const;
    std::shared_ptr<const DynamicRankModel> rank_model_;
    struct BudgetCache;
    std::shared_ptr<BudgetCache> budget_cache_;
    bool budget_cache_write_=false;
    std::vector<unsigned char> budget_floor_members_; // internal to measured selective trial
    std::string order_strategy_; // private trial mode; cannot recur
    void scan_path(const fs::path& source, const std::string& archive_path);
    std::uint32_t register_graph(const GraphChain& chain);
    void emit_progress(const ArchiveProgress& progress) const;
    void check_cancel() const;

    std::string archive_path_;
    std::unique_ptr<ArchiveReader> base_reader_;
    CompressOptions options_;
    bool overwrite_ = false;
    bool finished_ = false;
    bool cancel_on_stdin_ = false;
    ProgressCallback progress_;

    std::vector<ArchiveEntry> entries_;
    std::vector<PendingFile> pending_files_;
    std::set<std::string> archive_paths_;
    std::map<std::string, std::uint32_t> graph_ids_;
    std::vector<GraphInfo> graphs_;
    std::map<std::string, std::uint32_t> dictionary_ids_;
    std::vector<Bytes> dictionaries_;
    bool imported_ = false;
    std::string imported_source_path_;
    std::uint64_t imported_data_offset_ = 0;
    std::uint64_t imported_data_size_ = 0;
    std::vector<ChunkInfo> imported_chunks_;
    std::map<std::string, ArchiveEntry> imported_entries_;
    std::map<std::string, std::size_t> imported_entry_indices_;
};

class ArchiveReader {
public:
    explicit ArchiveReader(std::string archive_path);

    const ArchiveSummary& summary() const { return summary_; }
    const std::string& path() const { return archive_path_; }
    // V2 全局字典表中的原始字典字节（V1 为空）。
    const std::vector<Bytes>& dictionaries() const { return dictionaries_; }
    // 数据段原始字节（用于 append 复制旧数据）；
    Bytes data_section() const { return read_data(0, summary_.data_size); }

    // 解压全部条目到目录；threads>1 时按块并行解码、按序写入文件。
    void extract_all(const fs::path& output_directory, bool overwrite = false,
                     int threads = 1);
    // 只解压指定的清单条目（局部解压）。
    void extract_entry(std::size_t entry_index, const fs::path& output_directory,
                       bool overwrite = false, int threads = 1);
    // Windows 本地 NTFS：只向不存在的新目录一次性发布选中的普通文件。
    void extract_selection(const std::vector<std::string>& paths, const fs::path& output_directory,
                           int threads = 1, bool cancel_on_stdin = false);
    // 读取单个文件条目到内存（用于测试、预览；大文件慎用）。
    Bytes read_entry(std::size_t entry_index);
    void stream_entry(std::size_t entry_index,const std::function<void(ByteView)>& sink);
    bool matches_file(std::size_t index, const fs::path& source);
    void set_verify_cache_limit(std::size_t bytes){solid_cache_limit_=bytes;solid_cache_.clear();}

    struct VerifyReport {
        std::uint64_t chunks = 0;
        std::uint64_t files = 0;
        std::uint64_t raw_bytes = 0;
        bool archive_checksum_ok = true;
    };

    // 逐块解码并校验 CRC，不写磁盘。
    VerifyReport verify();
    // 重新计算归档级 CRC 并与记录值比较。
    bool verify_archive_checksum();

private:
    void load();
    bool load_unified_objects();
    std::shared_ptr<object_archive::Archive> object_reader_;
    Bytes read_data(std::uint64_t offset, std::size_t size, Bytes buffer = {}) const;
    struct BaseCache;
    void extract_impl(std::size_t entry_index, const fs::path& output_directory,
                      bool overwrite, int threads, const fs::path* staging, const Bytes* decoded = nullptr,
                      bool private_tree = false, bool cancel_on_stdin = false, BaseCache* bases = nullptr);
    void extract_entries(const fs::path& output_directory, bool overwrite, int threads,
                         bool private_tree);
    const Bytes& decode_chunk_cached(std::uint32_t index);
    bool use_solid_cache_ = false;
    struct CachedBlock {
        Bytes data;
        uint64_t used;
    };
    uint64_t cache_clock_=0;
    std::size_t solid_cache_limit_=64u<<20;
    std::map<std::uint32_t, CachedBlock> solid_cache_;
    const Bytes& retain_chunk(std::uint32_t index, Bytes data);
    Bytes decode_chunk(std::uint32_t chunk_index, Bytes previous = {}, bool reuse_base = false, BaseCache* bases = nullptr,
                       Bytes* input_scratch = nullptr);
    const GraphChain& graph_of(const ChunkInfo& chunk) const;

    std::string archive_path_;
    ArchiveSummary summary_;
    std::vector<Bytes> dictionaries_;
    std::uint64_t checksum_offset_ = 0;
    mutable std::ifstream stream_;
    mutable std::mutex stream_mutex_;
    std::map<std::uint32_t, std::size_t> graph_index_;
};

// 归档内路径 -> 安全的相对文件系统路径；拒绝绝对路径、盘符和 ".."。
fs::path safe_relative_path(const std::string& archive_path);

// UTF-8 路径的小工具。
std::string join_archive_path(const std::string& parent, const std::string& child);
std::string normalize_archive_path(std::string path);

} // namespace ac
