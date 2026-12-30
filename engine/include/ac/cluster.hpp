// 文件聚类：基于 MinHash（bottom-k 草图）的近似 Jaccard 相似度与单链接聚类。
//
// 用途：为混合文件压缩提供分组依据（后续可驱动固实分组、共享字典与差异编码）。
//
// 算法：
//   1. 对文件字节流取固定长度 shingle（默认 8 字节，步长 1）；
//   2. 每个 shingle 计算 64 位哈希，保留最小的 k 个不同哈希（bottom-k 草图）；
//   3. 用两个草图在公共阈值内的交集/并集估计 Jaccard 相似度；
//   4. 相似度 >= threshold 的文件对构成边，连通分量即聚类结果。
//
// 复杂度：单文件 O(n)；两两比较 O(F^2 * k)，F 为文件数。
#pragma once

#include "ac/common.hpp"
#include "ac/platform.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ac {

struct ClusterOptions {
    std::size_t shingle_size = 8;    // shingle 字节数
    std::size_t sketch_size = 128;   // bottom-k 的 k
    double threshold = 0.5;          // 聚类相似度阈值
    std::uint64_t max_sample_bytes = 32ull * 1024ull * 1024ull; // 大文件采样上限
    std::size_t max_pairs = 800;     // 输出边数上限（聚类仍使用全部边）
};

ClusterOptions normalize_cluster_options(ClusterOptions options);

struct ClusterFileInfo {
    std::string path;            // 相对于分析根目录
    std::uint64_t size = 0;
    bool sampled = false;        // 是否因超过采样上限而只读取了前 N 字节
    std::size_t shingle_count = 0;
    std::uint32_t cluster = 0;
};

struct ClusterPair {
    std::size_t a = 0;
    std::size_t b = 0;
    double similarity = 0.0;
};

struct ClusterGroup {
    std::uint32_t id = 0;
    std::vector<std::size_t> members;
    std::uint64_t bytes = 0;
};

struct ClusterResult {
    std::vector<ClusterFileInfo> files;
    std::vector<std::vector<std::uint64_t>> sketches; // 与 files 对齐，升序
    std::vector<ClusterPair> pairs;                   // >= threshold，按相似度降序
    std::size_t total_pairs = 0;
    std::vector<ClusterGroup> groups;
    double average_similarity = 0.0; // 所有文件对的平均估计相似度
};

// 独立的相似度估计函数，便于单元测试。
double estimate_jaccard(const std::vector<std::uint64_t>& a,
                        const std::vector<std::uint64_t>& b);

// 对给定文件列表做聚类；root 仅用于生成相对路径。
ClusterResult cluster_files(const fs::path& root, const std::vector<fs::path>& files,
                            const ClusterOptions& options);

struct FileTree {
    std::vector<ClusterPair> edges;
    std::vector<std::size_t> order;
};
FileTree maximum_file_tree(const std::vector<fs::path>& files,
                           const std::function<void()>& checkpoint = {});
} // namespace ac
