#include "ac/chunker.hpp"
#include "ac/profile.hpp"
#include "ac/routes.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace ac {
namespace {

std::size_t log2_floor(std::uint64_t value) {
    std::size_t bits = 0;
    while (value > 1 && bits < 62) {
        value >>= 1;
        ++bits;
    }
    return bits;
}

// Gear 滚动哈希表：用 splitmix64 生成 256 个确定的 64 位常量，
// 保证跨平台、跨进程的分块结果完全一致。
const std::array<std::uint64_t, 256>& gear_table() {
    static const std::array<std::uint64_t, 256> table = [] {
        std::array<std::uint64_t, 256> values{};
        std::uint64_t state = 0x9E3779B97F4A7C15ull;
        for (std::size_t i = 0; i < values.size(); ++i) {
            std::uint64_t z = (state += 0x9E3779B97F4A7C15ull);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
            values[i] = z ^ (z >> 31);
        }
        return values;
    }();
    return table;
}

} // namespace

std::string_view to_string(ChunkerKind kind) {
    switch (kind) {
        case ChunkerKind::Fixed: return "fixed";
        case ChunkerKind::FastCdc: return "fastcdc";
    }
    return "fixed";
}

ChunkerKind parse_chunker_kind(std::string_view text) {
    if (text == "fixed" || text == "固定") return ChunkerKind::Fixed;
    if (text == "cdc" || text == "fastcdc" || text == "内容定义") return ChunkerKind::FastCdc;
    fail("未知的分块方式: " + std::string(text));
}

ChunkerOptions normalize_chunker_options(ChunkerOptions options) {
    if (options.chunk_size < 1024) options.chunk_size = 1024;
    if (options.chunk_size > 128ull * 1024ull * 1024ull) {
        options.chunk_size = 128ull * 1024ull * 1024ull;
    }

    if (options.kind == ChunkerKind::Fixed) {
        options.min_size = options.chunk_size;
        options.max_size = options.chunk_size;
        options.mask_bits = 0;
        return options;
    }

    if (options.min_size == 0) {
        options.min_size = std::max<std::uint64_t>(options.chunk_size / 4, 1024);
    }
    if (options.max_size == 0) {
        options.max_size = std::min<std::uint64_t>(options.chunk_size * 4,
                                                   256ull * 1024ull * 1024ull);
    }
    if (options.max_size <= options.min_size) {
        options.max_size = options.min_size * 2;
    }
    if (options.mask_bits == 0) {
        options.mask_bits = static_cast<std::uint32_t>(log2_floor(options.chunk_size));
    }
    if (options.mask_bits < 4) options.mask_bits = 4;
    if (options.mask_bits > 40) options.mask_bits = 40;
    return options;
}

Chunker::Chunker(ChunkerOptions options) : options_(normalize_chunker_options(options)) {
    const int bits = static_cast<int>(options_.mask_bits);
    const int small_bits = std::min(bits + 2, 62);
    const int large_bits = std::max(bits - 2, 2);
    mask_small_ = (1ull << small_bits) - 1ull;
    mask_large_ = (1ull << large_bits) - 1ull;
}

std::size_t Chunker::window_size() const {
    if (options_.kind == ChunkerKind::Fixed) {
        return static_cast<std::size_t>(options_.chunk_size);
    }
    return static_cast<std::size_t>(options_.max_size);
}

std::size_t Chunker::cut(ByteView window) const {
    const std::size_t available = window.size();
    if (available == 0) return 0;

    if (options_.kind == ChunkerKind::Fixed) {
        return std::min<std::size_t>(available, static_cast<std::size_t>(options_.chunk_size));
    }

    // 数据不足最小块长时不可能再切分，整段作为最后一块。
    if (available <= options_.min_size) return available;

    const std::size_t limit = std::min<std::size_t>(
        available, static_cast<std::size_t>(options_.max_size));
    const auto& gear = gear_table();
    std::uint64_t hash = 0;

    for (std::size_t index = 0; index < limit; ++index) {
        hash = (hash << 1) + gear[window[index]];
        const std::size_t length = index + 1;
        if (length < options_.min_size) continue;

        // FastCDC 规范化：小于平均块长时更难切分，大于平均块长时更易切分。
        const std::uint64_t mask =
            (length < options_.chunk_size) ? mask_small_ : mask_large_;
        if ((hash & mask) == 0 || length >= options_.max_size) return length;
    }
    return limit;
}

std::vector<std::size_t> split_chunks(ByteView data, const ChunkerOptions& options) {
    const Chunker chunker(options);
    std::vector<std::size_t> sizes;
    std::size_t offset = 0;
    while (offset < data.size()) {
        const std::size_t remaining = data.size() - offset;
        const std::size_t window =
            std::min<std::size_t>(remaining, chunker.window_size());
        const std::size_t cut =
            chunker.cut(data.subspan(offset, window));
        if (cut == 0) fail("分块器返回了 0 长度");
        sizes.push_back(cut);
        offset += cut;
    }
    return sizes;
}

ChunkStream::ChunkStream(const fs::path& path, ChunkerOptions options)
    : chunker_(options) {
    input_.open(path, std::ios::binary);
    if (!input_) fail("无法打开输入文件: " + path_to_utf8(path));
    buffer_.resize(chunker_.window_size());
}

Bytes ChunkStream::take_fixed(Bytes replacement) {
    if (!can_take_fixed())
        fail("cannot transfer partial chunk window");
    const auto n=buffer_.size();
    // Leave a little headroom for a compressed frame. The backend checks
    // its own exact bound before recycling. Read length is still n.
    if (replacement.capacity()<n) replacement.reserve(n+n/128+1024);
    replacement.resize(n);
    buffer_.swap(replacement);
    replacement.resize(end_);
    start_=end_=0;
    return replacement;
}

bool ChunkStream::next(ByteView& block,uint64_t table_remaining) {
    profile::Timer timer(profile::input);
    // 把上一块剩余的数据移到缓冲区头部。
    if (start_ > 0) {
        const std::size_t remaining = end_ - start_;
        if (remaining > 0) {
            std::memmove(buffer_.data(), buffer_.data() + start_, remaining);
        }
        end_ = remaining;
        start_ = 0;
    }

    while (end_ < buffer_.size() && !eof_) {
        input_.read(reinterpret_cast<char*>(buffer_.data() + end_),
                    static_cast<std::streamsize>(buffer_.size() - end_));
        const std::streamsize got = input_.gcount();
        if (got <= 0) {
            eof_ = true;
            break;
        }
        end_ += static_cast<std::size_t>(got);
        if (input_.eof()) eof_ = true;
    }

    if (end_ == 0) return false;

    std::size_t cut = chunker_.cut(ByteView(buffer_.data(), end_));
    if (table_remaining>cut && table_prefix(ByteView(buffer_.data(),cut)))
        cut=record_boundary(ByteView(buffer_.data(),cut));
    if (cut == 0 || cut > end_) fail("分块器返回了非法长度");
    block = ByteView(buffer_.data(), cut);
    start_ = cut;
    cursor_ += cut;
    return true;
}

} // namespace ac
