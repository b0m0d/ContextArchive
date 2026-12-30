#include "ac/cluster.hpp"

#include <algorithm>
#include <fstream>
#include <numeric>
#include <queue>
#include <unordered_set>

namespace ac {
namespace {

std::uint64_t splitmix64(std::uint64_t value) {
    value += 0x9E3779B97F4A7C15ull;
    value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ull;
    value = (value ^ (value >> 27)) * 0x94D049BB133111EBull;
    return value ^ (value >> 31);
}

std::uint64_t hash_shingle(const std::uint8_t* data, std::size_t length) {
    std::uint64_t hash = 0xCBF29CE484222325ull; // FNV-1a 64
    for (std::size_t i = 0; i < length; ++i) {
        hash ^= data[i];
        hash *= 0x100000001B3ull;
    }
    return splitmix64(hash ^ (length * 0x9E3779B97F4A7C15ull));
}

std::vector<std::uint64_t> build_sketch(const fs::path& path, const ClusterOptions& options,
                                        std::uint64_t& file_size, bool& sampled,
                                        std::size_t& shingle_count) {
    std::ifstream input(path, std::ios::binary);
    if (!input) fail("无法读取文件: " + path_to_utf8(path));

    input.seekg(0, std::ios::end);
    const std::streamoff size = input.tellg();
    input.seekg(0);
    file_size = size > 0 ? static_cast<std::uint64_t>(size) : 0;

    const std::size_t read_limit = static_cast<std::size_t>(
        std::min<std::uint64_t>(file_size, options.max_sample_bytes));
    Bytes buffer(read_limit);
    if (read_limit > 0) {
        input.read(reinterpret_cast<char*>(buffer.data()),
                   static_cast<std::streamsize>(read_limit));
        const std::streamsize got = input.gcount();
        if (got <= 0) fail("读取文件失败: " + path_to_utf8(path));
        buffer.resize(static_cast<std::size_t>(got));
    }
    sampled = file_size > buffer.size();

    std::vector<std::uint64_t> sketch;
    sketch.reserve(options.sketch_size);
    std::priority_queue<std::uint64_t> largest; // 大顶堆：堆顶为当前最大哈希
    std::unordered_set<std::uint64_t> seen;
    seen.reserve(options.sketch_size * 4);

    shingle_count = 0;
    if (buffer.size() >= options.shingle_size) {
        const std::size_t limit = buffer.size() - options.shingle_size + 1;
        for (std::size_t offset = 0; offset < limit; ++offset) {
            const std::uint64_t hash =
                hash_shingle(buffer.data() + offset, options.shingle_size);
            ++shingle_count;
            if (seen.count(hash) != 0) continue;
            if (largest.size() < options.sketch_size) {
                largest.push(hash);
                seen.insert(hash);
            } else if (hash < largest.top()) {
                seen.erase(largest.top());
                largest.pop();
                largest.push(hash);
                seen.insert(hash);
            }
        }
    }

    sketch.reserve(largest.size());
    while (!largest.empty()) {
        sketch.push_back(largest.top());
        largest.pop();
    }
    std::sort(sketch.begin(), sketch.end());
    return sketch;
}

} // namespace

ClusterOptions normalize_cluster_options(ClusterOptions options) {
    if (options.shingle_size < 2) options.shingle_size = 2;
    if (options.shingle_size > 64) options.shingle_size = 64;
    if (options.sketch_size < 16) options.sketch_size = 16;
    if (options.sketch_size > 4096) options.sketch_size = 4096;
    if (options.threshold < 0.0) options.threshold = 0.0;
    if (options.threshold > 1.0) options.threshold = 1.0;
    if (options.max_sample_bytes < 64 * 1024) options.max_sample_bytes = 64 * 1024;
    if (options.max_pairs < 1) options.max_pairs = 1;
    return options;
}

double estimate_jaccard(const std::vector<std::uint64_t>& a,
                        const std::vector<std::uint64_t>& b) {
    if (a.empty() || b.empty()) return 0.0;

    // bottom-k 估计：只比较两个草图公共阈值以内的元素。
    const std::uint64_t limit = std::min(a.back(), b.back());

    std::size_t index_a = 0;
    std::size_t index_b = 0;
    while (index_a < a.size() && a[index_a] <= limit) ++index_a;
    while (index_b < b.size() && b[index_b] <= limit) ++index_b;

    std::size_t i = 0;
    std::size_t j = 0;
    std::size_t common = 0;
    while (i < index_a && j < index_b) {
        if (a[i] == b[j]) {
            ++common;
            ++i;
            ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    const std::size_t union_count = index_a + index_b - common;
    if (union_count == 0) return 0.0;
    return static_cast<double>(common) / static_cast<double>(union_count);
}

ClusterResult cluster_files(const fs::path& root, const std::vector<fs::path>& files,
                            const ClusterOptions& raw_options) {
    const ClusterOptions options = normalize_cluster_options(raw_options);
    ClusterResult result;
    result.files.reserve(files.size());
    result.sketches.reserve(files.size());

    for (const fs::path& file : files) {
        ClusterFileInfo info;
        std::error_code error;
        const fs::path relative = fs::relative(file, root, error);
        info.path = error ? path_to_utf8(file.filename()) : path_to_utf8(relative);
        if (info.path == ".") info.path = path_to_utf8(file.filename());

        bool sampled = false;
        std::size_t shingle_count = 0;
        std::vector<std::uint64_t> sketch = build_sketch(
            file, options, info.size, sampled, shingle_count);
        info.sampled = sampled;
        info.shingle_count = shingle_count;
        result.files.push_back(std::move(info));
        result.sketches.push_back(std::move(sketch));
    }

    const std::size_t count = result.files.size();
    std::vector<std::size_t> parent(count);
    std::iota(parent.begin(), parent.end(), 0);
    auto find_root = [&parent](std::size_t value) {
        while (parent[value] != value) {
            parent[value] = parent[parent[value]];
            value = parent[value];
        }
        return value;
    };
    auto unite = [&](std::size_t a, std::size_t b) {
        const std::size_t root_a = find_root(a);
        const std::size_t root_b = find_root(b);
        if (root_a != root_b) parent[root_b] = root_a;
    };

    double similarity_sum = 0.0;
    std::size_t similarity_count = 0;

    for (std::size_t a = 0; a < count; ++a) {
        for (std::size_t b = a + 1; b < count; ++b) {
            const double similarity =
                estimate_jaccard(result.sketches[a], result.sketches[b]);
            similarity_sum += similarity;
            ++similarity_count;
            if (similarity >= options.threshold) {
                result.pairs.push_back(ClusterPair{a, b, similarity});
                unite(a, b);
            }
        }
    }
    result.total_pairs = result.pairs.size();
    result.average_similarity =
        similarity_count == 0 ? 0.0 : similarity_sum / static_cast<double>(similarity_count);

    std::sort(result.pairs.begin(), result.pairs.end(),
              [](const ClusterPair& left, const ClusterPair& right) {
                  return left.similarity > right.similarity;
              });
    if (result.pairs.size() > options.max_pairs) {
        result.pairs.resize(options.max_pairs);
    }

    // 生成聚类分组，按簇大小降序、最小成员下标升序排列。
    std::vector<std::vector<std::size_t>> members_by_root(count);
    for (std::size_t index = 0; index < count; ++index) {
        members_by_root[find_root(index)].push_back(index);
    }
    std::vector<std::size_t> roots;
    for (std::size_t index = 0; index < count; ++index) {
        if (!members_by_root[index].empty()) roots.push_back(index);
    }
    std::sort(roots.begin(), roots.end(), [&](std::size_t left, std::size_t right) {
        const auto& left_members = members_by_root[left];
        const auto& right_members = members_by_root[right];
        if (left_members.size() != right_members.size()) {
            return left_members.size() > right_members.size();
        }
        return left_members.front() < right_members.front();
    });

    for (std::size_t group_index = 0; group_index < roots.size(); ++group_index) {
        ClusterGroup group;
        group.id = static_cast<std::uint32_t>(group_index);
        group.members = members_by_root[roots[group_index]];
        for (const std::size_t member : group.members) {
            group.bytes += result.files[member].size;
            result.files[member].cluster = group.id;
        }
        result.groups.push_back(std::move(group));
    }
    return result;
}

// Prim on the implicit complete similarity graph. The display API's pair
// limit and clustering threshold must never truncate this graph.
FileTree maximum_file_tree(const std::vector<fs::path>& files,
                           const std::function<void()>& checkpoint) {
    FileTree tree;
    const auto n = files.size();
    if (!n) return tree;
    std::vector<std::vector<std::uint64_t>> sketches;
    for (const auto& path : files) {
        if (checkpoint) checkpoint();
        std::uint64_t size;
        bool sampled;
        std::size_t count;
        sketches.push_back(build_sketch(path, ClusterOptions{}, size, sampled, count));
    }
    std::vector<double> weights(n, -1.);
    std::vector<std::size_t> parent(n);
    std::vector<bool> used(n);
    std::vector<std::vector<std::size_t>> children(n);
    weights[0] = 1.;
    for (std::size_t step = 0; step < n; ++step) {
        if (checkpoint) checkpoint();
        auto u = n;
        for (std::size_t i = 0; i < n; ++i)
            if (!used[i] && (u == n || weights[i] > weights[u])) u = i;
        used[u] = true;
        if (step) {
            tree.edges.push_back({parent[u], u, weights[u]});
            children[parent[u]].push_back(u);
        }
        for (std::size_t i = 0; i < n; ++i) if (!used[i]) {
            const auto w = estimate_jaccard(sketches[u], sketches[i]);
            if (w > weights[i]) {
                weights[i] = w;
                parent[i] = u;
            }
        }
    }
    std::vector<std::size_t> stack{0};
    while (!stack.empty()) {
        auto u = stack.back();
        stack.pop_back();
        tree.order.push_back(u);
        // Siblings were selected in descending order of edge weight.
        stack.insert(stack.end(), children[u].rbegin(), children[u].rend());
    }
    return tree;
}
} // namespace ac
