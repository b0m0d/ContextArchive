// 自适应分块。
//
// V0.2 支持两种分块方式：
//   * Fixed   固定长度分块：实现简单，适合作为基线；
//   * FastCdc 内容定义分块：基于 Gear 滚动哈希，插入/删除数据后边界仍能对齐，
//             是跨文件去重与增量压缩的基础。
//
// 分块器只决定边界；压缩与去重由 ArchiveWriter 完成。
#pragma once

#include "ac/common.hpp"
#include "ac/platform.hpp"

#include <cstdint>
#include <fstream>
#include <string_view>
#include <vector>

namespace ac {

enum class ChunkerKind {
    Fixed,
    FastCdc,
};

std::string_view to_string(ChunkerKind kind);
ChunkerKind parse_chunker_kind(std::string_view text);

struct ChunkerOptions {
    ChunkerKind kind = ChunkerKind::Fixed;
    // Fixed：固定块大小；FastCDC：期望的平均块大小。
    std::uint64_t chunk_size = 1u << 20;
    // 以下参数为 0 时根据 chunk_size 自动推导。
    std::uint64_t min_size = 0;
    std::uint64_t max_size = 0;
    std::uint32_t mask_bits = 0;
};

// 校验并补全参数（同时把 chunk_size 限制在 1 KB .. 64 MB）。
ChunkerOptions normalize_chunker_options(ChunkerOptions options);

class Chunker {
public:
    explicit Chunker(ChunkerOptions options);

    const ChunkerOptions& options() const { return options_; }

    // 流式读取时需要的最大窗口（Fixed 为块大小，CDC 为最大块大小）。
    std::size_t window_size() const;

    // 在窗口数据中选择本块长度。window 应从当前块起点开始，
    // 且尽可能提供到 max_size（数据不足时提供到文件末尾即可）。
    std::size_t cut(ByteView window) const;

private:
    ChunkerOptions options_;
    std::uint64_t mask_small_ = 0;
    std::uint64_t mask_large_ = 0;
};

// 对内存数据分块，返回每块长度（便于测试与可视化）。
std::vector<std::size_t> split_chunks(ByteView data, const ChunkerOptions& options);

// 流式分块读取器：按块返回视图，视图在下一次 next() 前有效。
class ChunkStream {
public:
    ChunkStream(const fs::path& path, ChunkerOptions options);

    bool next(ByteView& block, uint64_t table_remaining=0);

    // Transfer the last complete fixed window. No view survives the handoff.
    bool can_take_fixed() const {
        return chunker_.options().kind==ChunkerKind::Fixed && end_ && start_==end_;
    }
    Bytes take_fixed(Bytes replacement);
    std::uint64_t bytes_read() const { return cursor_; }

private:
    std::ifstream input_;
    Chunker chunker_;
    Bytes buffer_;
    std::size_t start_ = 0;
    std::size_t end_ = 0;
    bool eof_ = false;
    std::uint64_t cursor_ = 0;
};

} // namespace ac
