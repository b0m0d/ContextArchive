// LZ77 + 动态 Huffman 组件（lz77h.v1）。
//
// 这是 V0.1 的核心压缩算法，结构类似 DEFLATE：
//   1. LZ77 哈希链寻找重复串，产生 literal / (length, distance) 记号；
//   2. 对 “literal+长度” 与 “距离” 两套字母表分别建立规范 Huffman 码；
//   3. 码长表直接写入数据块头部（每块约 316 字节开销）。
//
// 参数：
//   level    1..9  压缩级别（越大搜索越充分）
//   max_chain 可选  手动指定哈希链搜索深度
#include "ac/registry.hpp"

#include <algorithm>
#include <array>
#include <queue>
#include <future>
#include "entropy_budget.hpp"
#include "match_schedule.inc"
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
#include <immintrin.h>
#endif
#include <bit>
#include <cstring>
#include <vector>

namespace ac {
namespace {
constexpr std::size_t kLegacyStageLimit = std::size_t(256) << 20;

constexpr int kLitLenSize = 286; // 0..255 literal, 256 结束, 257..285 长度
constexpr int kDistSize = 30;
constexpr int kMaxCodeLen = 15;
constexpr int kMinMatch = 3;
constexpr int kMaxMatch = 258;
constexpr int kWindow = 32768;
constexpr int kEndSymbol = 256;

struct CodeSpec {
    std::uint16_t base;
    std::uint8_t extra;
};

// DEFLATE 长度码表（257..285）。
constexpr CodeSpec kLengthTable[29] = {
    {3, 0},   {4, 0},   {5, 0},   {6, 0},   {7, 0},   {8, 0},   {9, 0},   {10, 0},
    {11, 1},  {13, 1},  {15, 1},  {17, 1},  {19, 2},  {23, 2},  {27, 2},  {31, 2},
    {35, 3},  {43, 3},  {51, 3},  {59, 3},  {67, 4},  {83, 4},  {99, 4},  {115, 4},
    {131, 5}, {163, 5}, {195, 5}, {227, 5}, {258, 0},
};

// DEFLATE 距离码表（0..29）。
constexpr CodeSpec kDistTable[30] = {
    {1, 0},     {2, 0},     {3, 0},     {4, 0},     {5, 1},     {7, 1},
    {9, 2},     {13, 2},    {17, 3},    {25, 3},    {33, 4},    {49, 4},
    {65, 5},    {97, 5},    {129, 6},   {193, 6},   {257, 7},   {385, 7},
    {513, 8},   {769, 8},   {1025, 9},  {1537, 9},  {2049, 10}, {3073, 10},
    {4097, 11}, {6145, 11}, {8193, 12}, {12289, 12},{16385, 13},{24577, 13},
};

struct Token {
    std::uint16_t symbol = 0; // <256 literal, 257..285 长度码
    std::uint8_t extra_len = 0;
    std::uint8_t dist_code = 0;
    std::uint16_t extra_dist = 0;
};

int length_code_index(int length) {
    int lo = 0;
    int hi = 28;
    while (lo < hi) {
        const int mid = (lo + hi + 1) / 2;
        if (kLengthTable[mid].base <= length) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    return lo;
}

int distance_code_index(int distance) {
    int lo = 0;
    int hi = 29;
    while (lo < hi) {
        const int mid = (lo + hi + 1) / 2;
        if (kDistTable[mid].base <= distance) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    return lo;
}

// ------------------------------------------------------------- match finder
class MatchFinder {
public:
    MatchFinder(ByteView data, int max_chain, int nice_length)
        : data_(data), size_(data.size()), max_chain_(max_chain), nice_length_(nice_length) {
        head_.assign(kHashSize, -1);
        previous_.resize(std::min<std::size_t>(size_, kWindow * 2));
    }

    // 插入位置 pos，返回插入之前的链头（即最近的同哈希位置）。
    std::int32_t insert(std::size_t pos) {
        if (pos + kMinMatch > size_) return -1;
        const std::uint32_t hash_value = hash(pos);
        const std::int32_t candidate = head_[hash_value];
        previous_[pos & (2 * kWindow - 1)] = candidate;
        head_[hash_value] = static_cast<std::int32_t>(pos);
        return candidate;
    }

    std::int32_t previous_of(std::size_t pos) const { return previous_[pos & (2 * kWindow - 1)]; }

    void search(std::size_t pos, std::int32_t candidate, int& best_length,
                int& best_distance) const {
        best_length = 0;
        best_distance = 0;
        const int max_length =
            static_cast<int>(std::min<std::size_t>(kMaxMatch, size_ - pos));
        if (max_length < kMinMatch || candidate < 0) return;

        int chain = max_chain_;
        while (candidate >= 0 && chain-- > 0) {
            const std::size_t candidate_position = static_cast<std::size_t>(candidate);
            if (candidate_position >= pos) break;
            if (pos - candidate_position > static_cast<std::size_t>(kWindow)) break;

            // 先比较 best_length 处的字节，快速跳过不可能更优的候选。
            if (best_length > 0 && static_cast<std::size_t>(best_length) < size_ - pos &&
                static_cast<std::size_t>(best_length) < size_ - candidate_position &&
                data_[candidate_position + static_cast<std::size_t>(best_length)] !=
                    data_[pos + static_cast<std::size_t>(best_length)]) {
                candidate = previous_[candidate_position & (2 * kWindow - 1)];
                continue;
            }

            int length = 0;
            // Unaligned reads through memcpy keep the final short match in bounds.
            if constexpr (std::endian::native == std::endian::little) {
                while (length + 8 <= max_length) {
                    uint64_t a, b;
                    std::memcpy(&a, data_.data()+pos+length, 8);
                    std::memcpy(&b, data_.data()+candidate_position+length, 8);
                    if (a != b) {
                        length += std::countr_zero(a ^ b) / 8;
                        break;
                    }
                    length += 8;
                }
            }
            while (length < max_length &&
                   data_[candidate_position + static_cast<std::size_t>(length)] ==
                       data_[pos + static_cast<std::size_t>(length)]) {
                ++length;
            }
            if (length > best_length && length >= kMinMatch) {
                best_length = length;
                best_distance = static_cast<int>(pos - candidate_position);
                if (length >= nice_length_ || length == max_length) break;
            }
            candidate = previous_[candidate_position & (2 * kWindow - 1)];
        }
    }

private:
    static constexpr int kHashBits = 16;
    static constexpr int kHashSize = 1 << kHashBits;

    std::uint32_t hash(std::size_t pos) const {
        const std::uint32_t value = (static_cast<std::uint32_t>(data_[pos]) << 16) |
                                    (static_cast<std::uint32_t>(data_[pos + 1]) << 8) |
                                    static_cast<std::uint32_t>(data_[pos + 2]);
        return (value * 2654435761u) >> (32 - kHashBits);
    }

    ByteView data_;
    std::size_t size_;
    int max_chain_;
    int nice_length_;
    std::vector<std::int32_t> head_;
    std::vector<std::int32_t> previous_;
};

template<class Match, class Literal>
void parse_lz(ByteView input, int level, bool use_lazy, Match emit_match, Literal emit_literal) {
    const std::size_t n = input.size();
    // 各压缩级别的搜索参数，参考 zlib 的配置表：
    //   chain = 哈希链最大搜索深度，nice = 足够好即可停止的长度，lazy = 惰性阈值
    struct LevelConfig {
        int chain;
        int nice;
        int lazy;
    };
    static constexpr LevelConfig kLevels[10] = {
        {4, 8, 4},        // 0（未使用）
        {4, 8, 4},        // 1
        {8, 16, 5},       // 2
        {16, 32, 6},      // 3
        {16, 16, 4},      // 4
        {32, 32, 16},     // 5
        {128, 128, 32},   // 6
        {256, 128, 32},   // 7
        {512, 258, 128},  // 8
        {1024, 258, 258}, // 9
    };
    const LevelConfig config = kLevels[std::clamp(level, 1, 9)];
    const int max_chain = config.chain;
    const int nice_length = config.nice;
    const int max_lazy = config.lazy;

    MatchFinder finder(input, max_chain, nice_length);

    // 与 zlib deflate_slow 等价的“一步延迟”惰性匹配状态机：
    // 每次在 pos 处计算匹配，随后与 pos-1 处的待定匹配比较；
    // 若新的匹配不更长，就输出 pos-1 的匹配并跳过；否则输出 pos-1 的字面量。
    std::size_t pos = 0;

    if (level <= 5 || !use_lazy) {
        // 低级别或显式关闭惰性匹配时使用贪心算法：实现简单、速度快，适合快速压缩模式。
        while (pos < n) {
            const std::int32_t candidate = finder.insert(pos);
            int match_length = 0;
            int match_distance = 0;
            if (candidate >= 0) finder.search(pos, candidate, match_length, match_distance);
            if (match_length >= kMinMatch) {
                for (std::size_t insert_at = pos + 1;
                     insert_at < pos + static_cast<std::size_t>(match_length); ++insert_at) {
                    finder.insert(insert_at);
                }
                emit_match(match_length, match_distance);
                pos += static_cast<std::size_t>(match_length);
            } else {
                emit_literal(input[pos]);
                ++pos;
            }
        }
        return;
    }

    bool match_available = false;
    int pending_length = 0; // pos-1 处的匹配长度
    int pending_distance = 0;

    while (pos < n) {
        const std::int32_t candidate = finder.insert(pos);
        const int previous_length = pending_length;
        const int previous_distance = pending_distance;

        int match_length = 0;
        int match_distance = 0;
        if (candidate >= 0 && previous_length < max_lazy) {
            finder.search(pos, candidate, match_length, match_distance);
        }

        if (previous_length >= kMinMatch && match_length <= previous_length) {
            // 输出 pos-1 处的匹配，并插入被跳过位置的哈希链。
            emit_match(previous_length, previous_distance);
            const std::size_t next_position =
                pos + static_cast<std::size_t>(previous_length) - 1;
            for (std::size_t insert_at = pos + 1; insert_at < next_position; ++insert_at) {
                finder.insert(insert_at);
            }
            pos = next_position;
            match_available = false;
            pending_length = 0;
            pending_distance = 0;
        } else if (match_available) {
            emit_literal(input[pos - 1]);
            pending_length = match_length;
            pending_distance = match_distance;
            ++pos;
        } else {
            match_available = true;
            pending_length = match_length;
            pending_distance = match_distance;
            ++pos;
        }
    }
    if (match_available) emit_literal(input[pos - 1]);
}

void build_tokens(ByteView input, int level, bool use_lazy, std::vector<Token>& tokens) {
    const std::size_t n = input.size();
    tokens.clear();
    tokens.reserve(n / 2 + 16);

    auto emit_match = [&](int length, int distance) {
        const int length_index = length_code_index(length);
        const int dist_index = distance_code_index(distance);
        Token token;
        token.symbol = static_cast<std::uint16_t>(257 + length_index);
        token.extra_len = static_cast<std::uint8_t>(length - kLengthTable[length_index].base);
        token.dist_code = static_cast<std::uint8_t>(dist_index);
        token.extra_dist =
            static_cast<std::uint16_t>(distance - kDistTable[dist_index].base);
        tokens.push_back(token);
    };
    auto emit_literal = [&](std::uint8_t value) {
        Token token;
        token.symbol = value;
        tokens.push_back(token);
    };

    parse_lz(input, level, use_lazy, emit_match, emit_literal);
}

// ----------------------------------------------------------- huffman lengths
std::vector<std::uint8_t> balanced_lengths(const std::vector<int>& used, int max_len) {
    std::vector<std::uint8_t> result;
    const std::size_t n = used.size();
    if (n == 0) return result;
    if (n == 1) {
        result.assign(1, 1);
        return result;
    }
    int length = 0;
    while ((static_cast<std::size_t>(1) << length) < n) ++length;
    const std::size_t short_count = (static_cast<std::size_t>(1) << length) - n;
    result.assign(n, static_cast<std::uint8_t>(length));
    for (std::size_t i = 0; i < short_count; ++i) result[i] = static_cast<std::uint8_t>(length - 1);
    (void)max_len;
    return result;
}

bool kraft_valid(const std::vector<std::uint8_t>& lengths, int max_len) {
    std::uint64_t sum = 0;
    for (const std::uint8_t length : lengths) {
        if (length == 0) continue;
        if (length > max_len) return false;
        sum += static_cast<std::uint64_t>(1) << (max_len - length);
    }
    return sum == (static_cast<std::uint64_t>(1) << max_len);
}

std::vector<std::uint8_t> build_code_lengths(const std::vector<std::uint64_t>& frequencies,
                                             int max_length) {
    const int n = static_cast<int>(frequencies.size());
    std::vector<std::uint8_t> result(n, 0);
    std::vector<int> used;
    used.reserve(n);
    for (int i = 0; i < n; ++i) {
        if (frequencies[i] != 0) used.push_back(i);
    }
    if (used.empty()) return result;
    if (used.size() == 1) {
        result[used[0]] = 1;
        return result;
    }

    struct Node {
        std::uint64_t frequency;
        int symbol;
        int left;
        int right;
    };
    std::vector<Node> nodes;
    nodes.reserve(used.size() * 2);
    for (const int symbol : used) nodes.push_back(Node{frequencies[symbol], symbol, -1, -1});

    const auto compare = [&nodes](int a, int b) {
        if (nodes[a].frequency != nodes[b].frequency) return nodes[a].frequency > nodes[b].frequency;
        return nodes[a].symbol > nodes[b].symbol;
    };
    std::priority_queue<int, std::vector<int>, decltype(compare)> queue(compare);
    for (int i = 0; i < static_cast<int>(used.size()); ++i) queue.push(i);

    while (queue.size() > 1) {
        const int a = queue.top();
        queue.pop();
        const int b = queue.top();
        queue.pop();
        Node node;
        node.frequency = nodes[a].frequency + nodes[b].frequency;
        node.symbol = -1;
        node.left = a;
        node.right = b;
        nodes.push_back(node);
        queue.push(static_cast<int>(nodes.size()) - 1);
    }

    std::vector<int> depth(nodes.size(), 0);
    std::vector<int> leaf_depth(n, 0);
    std::vector<int> stack{static_cast<int>(nodes.size()) - 1};
    while (!stack.empty()) {
        const int index = stack.back();
        stack.pop_back();
        if (nodes[index].symbol >= 0) {
            leaf_depth[nodes[index].symbol] = depth[index];
            continue;
        }
        depth[nodes[index].left] = depth[index] + 1;
        depth[nodes[index].right] = depth[index] + 1;
        stack.push_back(nodes[index].left);
        stack.push_back(nodes[index].right);
    }

    std::vector<int> length_count(max_length + 1, 0);
    std::vector<int> lengths(n, 0);
    int max_depth = 0;
    int overflow = 0;
    for (const int symbol : used) {
        int d = leaf_depth[symbol];
        max_depth = std::max(max_depth, d);
        if (d > max_length) {
            d = max_length;
            ++overflow;
        }
        lengths[symbol] = d;
        ++length_count[d];
    }

    if (max_depth <= max_length) {
        std::vector<std::uint8_t> casted;
        casted.reserve(static_cast<std::size_t>(n));
        for (const int value : lengths) casted.push_back(static_cast<std::uint8_t>(value));
        if (kraft_valid(casted, max_length)) return casted;
    }

    // 超长码长修复（参考 zlib 的溢出处理），失败则退回均匀码长。
    if (overflow > 0) {
        while (overflow > 0) {
            int bits = max_length - 1;
            while (bits > 0 && length_count[bits] == 0) --bits;
            if (bits == 0) break;
            --length_count[bits];
            length_count[bits + 1] += 2;
            --length_count[max_length];
            overflow -= 2;
        }
        std::vector<int> order = used;
        std::sort(order.begin(), order.end(), [&](int a, int b) {
            if (frequencies[a] != frequencies[b]) return frequencies[a] < frequencies[b];
            return a < b;
        });
        std::vector<std::uint8_t> repaired(n, 0);
        std::size_t cursor = 0;
        for (int bits = max_length; bits >= 1; --bits) {
            for (int count = 0; count < length_count[bits] && cursor < order.size();
                 ++count) {
                repaired[order[cursor++]] = static_cast<std::uint8_t>(bits);
            }
        }
        while (cursor < order.size()) repaired[order[cursor++]] = 1;
        if (kraft_valid(repaired, max_length)) return repaired;
    }

    // 保底：均匀码长（Shannon 码），一定满足 Kraft 不等式。
    std::vector<std::uint8_t> fallback(n, 0);
    const std::vector<std::uint8_t> uniform = balanced_lengths(used, max_length);
    for (std::size_t i = 0; i < used.size(); ++i) fallback[used[i]] = uniform[i];
    return fallback;
}

// ----------------------------------------------------------- huffman coding
std::uint32_t reverse_bits(std::uint32_t code, int length) {
    std::uint32_t result = 0;
    for (int i = 0; i < length; ++i) {
        result = (result << 1) | (code & 1u);
        code >>= 1;
    }
    return result;
}

struct HuffmanEncoder {
    std::vector<std::uint16_t> codes;
    std::vector<std::uint8_t> lengths;
};

HuffmanEncoder build_encoder(const std::vector<std::uint8_t>& lengths) {
    int max_length = 0;
    for (const std::uint8_t length : lengths) max_length = std::max(max_length, static_cast<int>(length));

    std::vector<int> count(static_cast<std::size_t>(max_length) + 1, 0);
    for (const std::uint8_t length : lengths) {
        if (length != 0) ++count[length];
    }
    std::vector<int> next_code(static_cast<std::size_t>(max_length) + 1, 0);
    int code = 0;
    for (int bits = 1; bits <= max_length; ++bits) {
        code = (code + count[bits - 1]) << 1;
        next_code[bits] = code;
    }

    HuffmanEncoder encoder;
    encoder.codes.assign(lengths.size(), 0);
    encoder.lengths = lengths;
    for (std::size_t symbol = 0; symbol < lengths.size(); ++symbol) {
        const int length = lengths[symbol];
        if (length == 0) continue;
        const int assigned = next_code[length]++;
        if (assigned >= (1 << length)) fail("Huffman 码字分配越界");
        encoder.codes[symbol] = static_cast<std::uint16_t>(reverse_bits(assigned, length));
    }
    return encoder;
}

struct HuffmanDecoder {
    int max_length = 0;
    std::array<int, kMaxCodeLen + 1> count{};
    std::array<int, kMaxCodeLen + 1> first{};
    std::array<int, kMaxCodeLen + 1> offset{};
    std::vector<std::uint16_t> symbols;

    bool empty() const { return symbols.empty(); }
};

HuffmanDecoder build_decoder(const std::vector<std::uint8_t>& lengths) {
    HuffmanDecoder decoder;
    for (const std::uint8_t length : lengths) {
        if (length == 0) continue;
        if (length > kMaxCodeLen) fail("Huffman 码长超过上限");
        ++decoder.count[length];
        decoder.max_length = std::max(decoder.max_length, static_cast<int>(length));
    }
    std::size_t total = 0;
    for (int bits = 1; bits <= decoder.max_length; ++bits) {
        decoder.offset[bits] = decoder.offset[bits - 1] + decoder.count[bits - 1];
        decoder.first[bits] = (decoder.first[bits - 1] + decoder.count[bits - 1]) << 1;
        if (decoder.first[bits]+decoder.count[bits]>(1<<bits)) fail("oversubscribed Huffman tree");
        total += static_cast<std::size_t>(decoder.count[bits]);
    }
    decoder.symbols.assign(total, 0);
    std::array<int, kMaxCodeLen + 1> cursor = decoder.offset;
    for (std::size_t symbol = 0; symbol < lengths.size(); ++symbol) {
        const int length = lengths[symbol];
        if (length == 0) continue;
        decoder.symbols[static_cast<std::size_t>(cursor[length]++)] =
            static_cast<std::uint16_t>(symbol);
    }
    return decoder;
}

int decode_symbol(BitReader& reader, const HuffmanDecoder& decoder) {
    std::uint32_t code = 0;
    for (int length = 1; length <= decoder.max_length; ++length) {
        std::uint32_t bit = 0;
        if (!reader.read(bit, 1)) return -1;
        code = (code << 1) | bit;
        const int index = static_cast<int>(code) - decoder.first[length];
        if (index >= 0 && index < decoder.count[length]) {
            return decoder.symbols[static_cast<std::size_t>(decoder.offset[length] + index)];
        }
    }
    return -1;
}

// ------------------------------------------------------------------- codec
class Lz77HuffmanCodec final : public ICodec {
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id = "lz77h.v1";
        d.name = "LZ77 + Huffman";
        d.kind = CodecKind::Complete;
        d.version = 1;
        d.invertible = true;
        d.params = {{"level", "int", "6", "压缩级别 1..9；越大压缩率越高、速度越慢", "1", "9", ""},
                    {"lazy", "bool", "auto", "是否启用惰性匹配；默认 6 级及以上启用", "",
                     "", "auto,true,false,1,0,yes,no"}};
        d.description = "哈希链 LZ77 匹配 + 动态规范 Huffman 编码（DEFLATE 风格）。";
        return d;
    }

    EncodeResult encode(ByteView input, const CodecParams& params) override {
        if (input.size()>kLegacyStageLimit) fail("lz77h v1 input exceeds stage limit");
        const long long raw_level = params.get_int("level", 6);
        const int level = static_cast<int>(std::clamp<long long>(raw_level, 1, 9));

        const bool use_lazy = params.get_bool("lazy", level >= 6);

        std::vector<Token> tokens;
        build_tokens(input, level, use_lazy, tokens);

        std::vector<std::uint64_t> litlen_freq(kLitLenSize, 0);
        std::vector<std::uint64_t> dist_freq(kDistSize, 0);
        for (const Token& token : tokens) {
            ++litlen_freq[token.symbol];
            if (token.symbol > kEndSymbol) {
                if (token.dist_code >= kDistSize) fail("距离码越界");
                ++dist_freq[token.dist_code];
            }
        }
        ++litlen_freq[kEndSymbol];

        const std::vector<std::uint8_t> litlen_lengths =
            build_code_lengths(litlen_freq, kMaxCodeLen);
        const std::vector<std::uint8_t> dist_lengths = build_code_lengths(dist_freq, kMaxCodeLen);

        const HuffmanEncoder litlen_encoder = build_encoder(litlen_lengths);
        const HuffmanEncoder dist_encoder = build_encoder(dist_lengths);

        Bytes out;
        out.reserve(input.size() / 2 + 512);
        put_u8(out, 1); // 子版本
        put_u32(out, static_cast<std::uint32_t>(input.size()));
        put_u16(out, kLitLenSize);
        out.insert(out.end(), litlen_lengths.begin(), litlen_lengths.end());
        put_u16(out, kDistSize);
        out.insert(out.end(), dist_lengths.begin(), dist_lengths.end());

        BitWriter writer(out);
        for (const Token& token : tokens) {
            const std::uint16_t symbol = token.symbol;
            writer.write(litlen_encoder.codes[symbol], litlen_encoder.lengths[symbol]);
            if (symbol <= 255) continue;

            const int length_index = symbol - 257;
            if (length_index < 0 || length_index >= 29) fail("长度码越界");
            if (kLengthTable[length_index].extra != 0) {
                writer.write(token.extra_len, kLengthTable[length_index].extra);
            }
            const int dist_index = token.dist_code;
            writer.write(dist_encoder.codes[dist_index], dist_encoder.lengths[dist_index]);
            if (kDistTable[dist_index].extra != 0) {
                writer.write(token.extra_dist, kDistTable[dist_index].extra);
            }
        }
        writer.write(litlen_encoder.codes[kEndSymbol], litlen_encoder.lengths[kEndSymbol]);
        writer.flush();

        EncodeResult result;
        result.data = std::move(out);
        return result;
    }

    DecodeResult decode(ByteView input, ByteView metadata, const CodecParams&) override {
        if (!metadata.empty()) fail("lz77h v1 metadata must be empty");
        Reader reader(input);
        const std::uint8_t subversion = reader.u8();
        if (subversion != 1) fail("lz77h 子版本不支持");
        const std::uint32_t raw_size = reader.u32();
        if (raw_size>kLegacyStageLimit) fail("lz77h v1 output exceeds stage limit");

        const std::uint16_t litlen_count = reader.u16();
        if (litlen_count == 0 || litlen_count > kLitLenSize) fail("长度字母表大小非法");
        std::vector<std::uint8_t> litlen_lengths(litlen_count);
        for (auto& length : litlen_lengths) length = reader.u8();

        const std::uint16_t dist_count = reader.u16();
        if (dist_count == 0 || dist_count > kDistSize) fail("距离字母表大小非法");
        std::vector<std::uint8_t> dist_lengths(dist_count);
        for (auto& length : dist_lengths) length = reader.u8();

        const HuffmanDecoder litlen_decoder = build_decoder(litlen_lengths);
        const HuffmanDecoder dist_decoder = build_decoder(dist_lengths);

        // Generous maximum expansion: even a 258-byte match consumes
        // at least one bit; a payload byte can contain at most 8 such bits.
        constexpr std::uint64_t max_per_byte=258u*8u;
        if ((std::uint64_t(raw_size)+max_per_byte-1)/max_per_byte>reader.remaining())
            fail("lz77h v1 impossible decoded size");
        BitReader bits(reader.bytes(reader.remaining()));
        Bytes out;
        out.reserve(std::min<std::size_t>(raw_size,1u<<20));

        while (true) {
            const int symbol = decode_symbol(bits, litlen_decoder);
            if (symbol < 0) fail("Huffman 码流损坏或提前结束");
            if (symbol < 256) {
                if (out.size() >= raw_size) fail("解压输出超过预期长度");
                out.push_back(static_cast<std::uint8_t>(symbol));
                continue;
            }
            if (symbol == kEndSymbol) break;

            const int length_index = symbol - 257;
            if (length_index < 0 || length_index >= 29) fail("长度码非法");
            std::uint32_t length_extra = 0;
            if (kLengthTable[length_index].extra != 0 &&
                !bits.read(length_extra, kLengthTable[length_index].extra)) {
                fail("长度附加位读取失败");
            }
            const int length = kLengthTable[length_index].base + static_cast<int>(length_extra);

            const int dist_symbol = decode_symbol(bits, dist_decoder);
            if (dist_symbol < 0 || dist_symbol >= kDistSize) fail("距离码非法");
            std::uint32_t dist_extra = 0;
            if (kDistTable[dist_symbol].extra != 0 &&
                !bits.read(dist_extra, kDistTable[dist_symbol].extra)) {
                fail("距离附加位读取失败");
            }
            const int distance = kDistTable[dist_symbol].base + static_cast<int>(dist_extra);
            if (distance <= 0 || static_cast<std::size_t>(distance) > out.size()) {
                fail("匹配距离越界");
            }
            if (out.size() + static_cast<std::size_t>(length) > raw_size) {
                fail("解压输出超过预期长度");
            }
            for (int i = 0; i < length; ++i) {
                const std::uint8_t byte = out[out.size() - static_cast<std::size_t>(distance)];
                out.push_back(byte);
            }
        }

        if (out.size() != raw_size) {
            fail("lz77h 解码长度不匹配: 期望 " + std::to_string(raw_size) + " 实际 " +
                 std::to_string(out.size()));
        }
        DecodeResult result;
        result.data = std::move(out);
        return result;
    }
};

// Literal runs, literal bytes, match lengths and the high/low distance
// bytes are independent streams. Each stream may bypass rANS if it expands.
class LzRans final : public ICodec {
    static constexpr size_t limit=64u<<20;
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="lzrans.v1";
        d.name="LZ77 + rANS";
        d.kind=CodecKind::Complete;
        d.description="按字面量、连续长度和距离拆分五路，独立选择 rANS 或原样存储";
        d.params={{"level","int","3","匹配搜索级别","1","9",""}};
        return d;
    }
    EncodeResult encode(ByteView input,const CodecParams& params) override {
        if (input.size()>limit) fail("LZ-rANS 输入过大");
        const int level=int(params.get_int("level",3));
        std::array<Bytes,5> lanes;
        // Emit the five lanes directly, without a Huffman token round trip.
        lanes[0].reserve(input.size()/4);
        for (size_t i=1;i<5;++i) lanes[i].reserve(input.size()/8);
        size_t run=0;
        parse_lz(input,level,level>=6,[&](int length,int distance) {
            put_varint(lanes[1],run);
            run=0;
            --distance;
            lanes[2].push_back(uint8_t(length-3));
            lanes[3].push_back(uint8_t(distance>>8));
            lanes[4].push_back(uint8_t(distance));
        },[&](uint8_t byte) {
            lanes[0].push_back(byte);
            ++run;
        });
        put_varint(lanes[1],run);
        Bytes frame;
        put_u32(frame,uint32_t(input.size()));
        auto& rans=CodecRegistry::instance().require("rans.v1");
        for (const auto& lane:lanes) {
            Bytes packed;
            if (lane.size()>=64) packed=rans.encode(lane,{}).data;
            const bool use=!packed.empty() && packed.size()<lane.size();
            put_u8(frame,use);
            put_bytes32(frame,use ? packed : lane);
        }
        return {std::move(frame),{}};
    }
    DecodeResult decode(ByteView input,ByteView meta,const CodecParams&) override {
        Reader r(input);
        const size_t size=r.u32();
        if (size>limit || !meta.empty()) fail("LZ-rANS 头部无效");
        std::array<Bytes,5> lanes;
        auto& rans=CodecRegistry::instance().require("rans.v1");
        for (size_t i=0;i<lanes.size();++i) {
            const auto flag=r.u8();
            const auto lane=r.bytes(r.u32());
            const size_t cap=i>=2 ? size/3 : size+1;
            if (flag>1 || lane.size()>cap) fail("LZ-rANS 流长度无效");
            if (flag) {
                if (Reader(lane).u32()>cap) fail("rANS 展开长度异常");
                lanes[i]=rans.decode(lane,{},{}).data;
            } else lanes[i].assign(lane.begin(),lane.end());
        }
        r.expect_end();
        const size_t matches=lanes[2].size();
        if (lanes[3].size()!=matches || lanes[4].size()!=matches) fail("距离数量无效");
        Reader literals(lanes[0]),runs(lanes[1]);
        Bytes out(size);
        size_t written=0;
        for (size_t i=0;i<=matches;++i) {
            const auto n=runs.varint();
            if (n>size-written) fail("字面量越界");
            auto bytes=literals.bytes(size_t(n));
            if (n) std::memcpy(out.data()+written,bytes.data(),size_t(n));
            written+=size_t(n);
            if (i==matches) break;
            const size_t distance=1+256u*lanes[3][i]+lanes[4][i];
            const size_t length=3u+lanes[2][i];
            const size_t start=written;
            if (distance>start || distance>kWindow || length>size-start) fail("匹配越界");
            written+=length;
            for (size_t copied=0;copied<length;) {
                const auto amount=std::min(distance+copied,length-copied);
                std::memcpy(out.data()+start+copied,out.data()+start-distance,amount);
                copied+=amount;
            }
        }
        literals.expect_end();
        runs.expect_end();
        if (written!=size) fail("LZ-rANS 长度错误");
        return {std::move(out)};
    }
};

// Two hash lengths retain both local four-byte matches and distant long ones.
// Distances use repeat codes or log2 buckets + a densely packed remainder.
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
// Only called for long matches. Never load beyond the current block.
__attribute__((target("avx2")))
size_t extend32(const uint8_t* a,const uint8_t* b,size_t remain) {
    size_t i=0;
    while (remain-i>=32) {
        auto x=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(a+i));
        auto y=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(b+i));
        uint32_t different=~uint32_t(_mm256_movemask_epi8(_mm256_cmpeq_epi8(x,y)));
        if (different) return i+std::countr_zero(different);
        i+=32;
    }
    return i;
}
#endif

class WideLz final : public ICodec {
    static constexpr size_t limit=64u<<20;
    static constexpr uint32_t window=4u<<20;
    static uint64_t load(const uint8_t* p) {
        uint64_t v;
        std::memcpy(&v,p,8);
        return v;
    }
    static void length(Bytes& dest,size_t n) {
        if (n<255) dest.push_back(uint8_t(n));
        else {
            dest.push_back(255);
            put_varint(dest,n-255);
        }
    }
public:
    CodecDescriptor describe() const override {
        CodecDescriptor d;
        d.id="lzrans.v2";
        d.version=2;
        d.name="Wide LZ77 + interleaved rANS";
        d.kind=CodecKind::Complete;
        d.description="Dual hash, repeat distances and interleaved rANS";
        d.params={{"lazy","int","1","Look ahead one byte","0","1",""}};
        return d;
    }
    EncodeResult encode(ByteView input,const CodecParams& params) override {
        const size_t n=input.size();
        if (n>limit) fail("LZ v2 block too large");
        const bool lazy=params.get_int("lazy",1)!=0;
#if defined(AC_TRAIN_MATCHER)
        const bool two_stage=AC_TRAIN_MATCHER!=0;
#else
        const bool two_stage=n>=65536 && n<=(1u<<20) && use_tiered(input);
#endif
        if (two_stage && n<=(1u<<20))
            return parse<true>(input,lazy);
        return parse<false>(input,lazy);
    }
private:
    template<bool tiered>
    static EncodeResult parse(ByteView input,bool lazy) {
        const size_t n=input.size();
        const unsigned bits=std::clamp<unsigned>(std::bit_width(n),10,19);
        // The largest recorded offset+1 is n-7. The spare six bits in
        // tiered blocks form a generation counter; clear only on wrap.
        constexpr uint32_t mask=(1u<<(tiered ? 20 : 26))-1;
        struct Tables {
            std::vector<uint32_t> near,far;
            uint32_t generation=0;
        };
        Tables local;
        auto& tables=[&]() -> Tables& {
            if constexpr (tiered) {
                static thread_local Tables scratch;
                return scratch;
            } else return local;
        }();
        auto& shortTab=tables.near;
        auto& longTab=tables.far;
        const size_t slots=1u<<bits;
        if (!tiered || tables.generation==63) {
            shortTab.assign(slots,0);
            longTab.assign(slots,0);
            tables.generation=0;
        } else {
            if (slots>shortTab.size()) shortTab.resize(slots);
            if (slots>longTab.size()) longTab.resize(slots);
        }
        const auto epoch=tiered ? ++tables.generation<<20 : 0u;
        auto nearHash=[&](uint64_t v){return (uint32_t(v)*2654435761u)>>(32-bits);};
        auto farHash=[&](uint64_t v){return (v*11400714819323198485ull)>>(64-bits);};
        auto tag=[epoch](uint64_t v) {
            return ((uint32_t(v)*2246822519u)&0xfc000000u)|epoch;
        };
        std::array<Bytes,5> lanes;
        auto& [literals,runs,lens,codes,extra]=lanes;
        if constexpr (tiered) {
            literals.reserve(n/3);
            runs.reserve(n/6);
            lens.reserve(n/6);
            codes.reserve(n/6);
            extra.reserve(n/4);
        } else for (auto& lane:lanes) lane.reserve(n/6);
        uint64_t buffer=0;
        unsigned pending=0;
        uint32_t rep=1,prev=4;
        const auto* data=input.data();
        size_t pos=0,anchor=0;
        struct Match {size_t len=0; uint32_t dist=0;};
        struct Probe { uint64_t word; size_t near,far; };
        auto probe=[&](size_t at) {
            auto v=load(data+at);
            return Probe{v,nearHash(v),size_t(farHash(v))};
        };
        auto find=[&](size_t at,bool update,Probe q) {
            Match m;
            auto v=q.word;
            auto& a=shortTab[q.near];
            auto& b=longTab[q.far];
            auto check=[&](uint32_t ref) {
                if (!ref) return;
                const auto from=ref-1;
                if constexpr (!tiered) {
                    if (from>=at || at-from>window) return;
                }
                const auto delta=v^load(data+from);
                size_t len=0;
                if constexpr (std::endian::native==std::endian::little) {
                    if (uint32_t(delta)) return;
                    if (delta) {
                        len=std::countr_zero(delta)/8;
                        if (len>m.len) m={len,uint32_t(at-from)};
                        return;
                    } else {
                        len=8;
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
                        if (at+48<=n && load(data+at+8)==load(data+from+8) &&
                            __builtin_cpu_supports("avx2")) {
                            len=16+extend32(data+at+16,data+from+16,n-at-16);
                        }
#endif
                        while (at+len+8<=n) {
                            auto diff=load(data+at+len)^load(data+from+len);
                            if (diff) { len+=std::countr_zero(diff)/8; break; }
                            len+=8;
                        }
                    }
                }
                while (at+len<n && data[from+len]==data[at+len]) ++len;
                if (len>=4 && len>m.len) m={len,uint32_t(at-from)};
            };
            // Tiered blocks never exceed 1 MiB, so all inserted
            // references are within the 4 MiB window.
            const uint32_t key=tag(v);
            const auto near=a,far=b;
            if (update) a=b=uint32_t(at+1)|key;
            if ((near&~mask)==key) check(near&mask);
            // Both tables are updated together. A full primary hit is
            // already the latest possible reference for the eight-byte key.
            if ((!tiered || m.len<8) && far!=near && (far&~mask)==key) check(far&mask);
            return m;
        };
        // Pipeline hashes, but read references only after prior updates.
        Probe current{};
        bool ready=false;
        while (pos+8<=n) {
            if (!ready) current=probe(pos);
            Probe ahead{};
            ready=tiered && pos+9<=n;
            if (ready) {
                ahead=probe(pos+1);
#if defined(__GNUC__) && !defined(AC_PORTABLE)
                __builtin_prefetch(&shortTab[ahead.near],1,2);
                __builtin_prefetch(&longTab[ahead.far],1,2);
#endif
            }
            auto m=find(pos,true,current);
            if (!m.len || (m.len==4 && m.dist>65535)) {
                current=ahead;
                ++pos;
                continue;
            }
            ready=false;
            if (lazy && m.len<16 && pos+9<=n) {
                auto next=find(pos+1,false,tiered ? ahead : probe(pos+1));
                if (next.len>m.len) {
                    ++pos;
                    m=next;
                }
            }
            while (pos>anchor && pos>m.dist && data[pos-1]==data[pos-1-m.dist]) {
                --pos;
                ++m.len;
            }
            length(runs,pos-anchor);
            if (anchor!=pos) {
                const size_t run=pos-anchor;
                if (run<=4) {
                    for (size_t j=anchor;j<pos;++j) literals.push_back(data[j]);
                } else literals.insert(literals.end(),input.begin()+anchor,input.begin()+pos);
            }
            length(lens,m.len-4);
            if (m.dist==rep) codes.push_back(0);
            else {
                if (m.dist==prev) codes.push_back(1);
                else {
                    const unsigned k=std::bit_width(m.dist)-1;
                    codes.push_back(uint8_t(2+k));
                    buffer|=uint64_t(m.dist-(1u<<k))<<pending;
                    pending+=k;
                    while (pending>=8) {
                        extra.push_back(uint8_t(buffer));
                        buffer>>=8;
                        pending-=8;
                    }
                }
                prev=rep;
                rep=m.dist;
            }
            size_t end=pos+m.len;
            const size_t stop=std::min(end,n-7);
            for (size_t j=std::max(pos+1,end>64 ? end-64 : size_t(0));j<stop;++j) {
                auto v=load(data+j);
                const auto bucket=nearHash(v);
                shortTab[bucket]=longTab[farHash(v)]=uint32_t(j+1)|tag(v);
            }
            anchor=pos=end;
        }
        if (pending) extra.push_back(uint8_t(buffer));
        length(runs,n-anchor);
        literals.insert(literals.end(),input.begin()+anchor,input.end());
        Bytes frame;
        frame.reserve(n/2);
        put_u32(frame,uint32_t(n));
        auto& coder=CodecRegistry::instance().require("rans.v2");
        for (auto& lane:lanes) {
            Bytes compressed;
            if (&lane!=&extra && lane.size()>=64) compressed=coder.encode(lane,{}).data;
            const bool packed=!compressed.empty() && compressed.size()<lane.size();
            put_u8(frame,packed);
            put_bytes32(frame,packed ? compressed : lane);
        }
        return {std::move(frame),{}};
    }
    DecodeResult decode(ByteView data,ByteView meta,const CodecParams&) override {
        Reader r(data);
        const size_t n=r.u32();
        if (n>limit || !meta.empty()) fail("invalid LZ v2 header");
        std::array<Bytes,5> owned;
        std::array<ByteView,5> lanes;
        auto& coder=CodecRegistry::instance().require("rans.v2");
        std::array<size_t,5> packed{};
        std::array<uint32_t,5> sizes{};
        size_t count=0;
        for (size_t j=0;j<5;++j) {
            const auto flag=r.u8();
            auto bytes=r.bytes(r.u32());
            const auto cap=j==3 ? n/4 : n+1;
            if (flag>1 || bytes.size()>cap) fail("invalid LZ v2 lane");
            if (flag) {
                sizes[j]=Reader(bytes).u32();
                if (sizes[j]>cap) fail("oversized LZ v2 lane");
                packed[count++]=j;
            }
            lanes[j]=bytes;
        }
        r.expect_end();
        auto decode_lane=[&](size_t j) {
            owned[j]=coder.decode(lanes[j],{},{}).data;
            lanes[j]=owned[j];
        };
        if (entropy_threads>1 && count>=2 && n>=(512u<<10)) {
            // Independent compressed substreams, each with four interleaved
            // states. Keep one large stream local and bound asynchronous work.
            for (size_t i=1;i<count;++i)
                for (size_t j=i;j && sizes[packed[j]]>sizes[packed[j-1]];--j)
                    std::swap(packed[j],packed[j-1]);
            std::array<std::future<void>,3> jobs;
            size_t launched=0;
            while (launched+1<count && launched+1<size_t(entropy_threads) &&
                   sizes[packed[launched+1]]>=65536) {
                try {
                    jobs[launched]=std::async(std::launch::async,decode_lane,packed[launched]);
                } catch (const std::system_error&) { break; }
                ++launched;
            }
            for (size_t k=launched;k<count;++k) decode_lane(packed[k]);
            for (size_t k=0;k<launched;++k) jobs[k].get();
        } else {
            for (size_t k=0;k<count;++k) decode_lane(packed[k]);
        }
        auto& [literals,runs,lens,codes,extra]=lanes;
        auto take=[](ByteView& src)->size_t {
            if (src.empty()) fail("missing LZ length");
            auto v=src.front();
            src=src.subspan(1);
            if (v!=255) return v;
            Reader rd(src);
            const auto value=rd.varint();
            if (value>limit) fail("excessive LZ length");
            src=src.subspan(rd.pos());
            return 255+size_t(value);
        };
        Bytes out(n);
        size_t pos=0,bitpos=0;
        uint32_t rep=1,prev=4;
        for (size_t i=0;;++i) {
            auto run=take(runs);
            if (run>literals.size() || run>n-pos) fail("invalid literal run");
            // Overcopy only within allocated buffers. The next match or run
            // overwrites the speculative bytes before they can be referenced.
            if (run<=8 && literals.size()>=8 && n-pos>=8)
                std::memcpy(out.data()+pos,literals.data(),8);
            else if (run) std::memcpy(out.data()+pos,literals.data(),run);
            pos+=run;
            literals=literals.subspan(run);
            if (i==codes.size()) break;
            size_t len=4+take(lens);
            if (codes[i]==1) std::swap(rep,prev);
            else if (codes[i]>1) {
                unsigned k=codes[i]-2;
                if (k>22) fail("invalid distance bit count");
                // A distance uses at most 22 bits plus 7 bits of alignment.
                const size_t byte=bitpos>>3;
                uint32_t word=0;
                if constexpr (std::endian::native==std::endian::little) {
                    if (byte+4<=extra.size()) {
                        std::memcpy(&word,extra.data()+byte,4);
                    } else {
                        if (bitpos+k>extra.size()*8) fail("truncated distance");
                        for (size_t j=byte;j<extra.size();++j)
                            word|=uint32_t(extra[j])<<(8*(j-byte));
                    }
                } else {
                    if (bitpos+k>extra.size()*8) fail("truncated distance");
                    for (size_t j=byte;j<std::min(byte+4,extra.size());++j)
                        word|=uint32_t(extra[j])<<(8*(j-byte));
                }
                prev=rep;
                const uint32_t base=1u<<k;
                rep=base+((word>>(bitpos&7))&(base-1));
                bitpos+=k;
            }
            if (rep>window || rep>pos || len>n-pos) fail("invalid LZ v2 match");
            auto* dst=out.data()+pos;
            if (len<=16 && rep>=8 && n-pos>=16) {
                std::memcpy(dst,dst-rep,8);
                std::memcpy(dst+8,dst+8-rep,8);
            } else if (rep<8 && len<=16 && n-pos>=16) {
                // Seed four bytes in sequence. Each stride is the smallest
                // multiple of the period at least as large as the copy.
                static constexpr unsigned stride4[]={0,4,4,6,4,5,6,7};
                static constexpr unsigned stride8[]={0,8,8,9,8,10,12,14};
                auto* src=dst-rep;
                dst[0]=src[0]; dst[1]=src[1];
                dst[2]=src[2]; dst[3]=src[3];
                std::memcpy(dst+4,dst+4-stride4[rep],4);
                std::memcpy(dst+8,dst+8-stride8[rep],8);
            } else if (rep>=len) std::memcpy(dst,dst-rep,len);
            else if (rep==1) std::memset(dst,dst[-1],len);
            else {
                for (size_t done=0;done<len;) {
                    auto count=std::min(rep+done,len-done);
                    std::memcpy(dst+done,dst-rep,count);
                    done+=count;
                }
            }
            pos+=len;
        }
        if (pos!=n || !runs.empty() || !lens.empty() || !literals.empty() ||
            (bitpos+7)/8!=extra.size() ||
            ((bitpos&7) && (extra.back()>>(bitpos&7)))) fail("LZ v2 stream mismatch");
        return {std::move(out)};
    }
};

} // namespace

#include "bare_huffman.inc"

void register_lz77h_codec() {
    CodecRegistry::instance().add(std::make_unique<BareHuffman>());
    CodecRegistry::instance().add(std::make_unique<Lz77HuffmanCodec>());
    CodecRegistry::instance().add(std::make_unique<LzRans>());
    CodecRegistry::instance().add(std::make_unique<WideLz>());
}

} // namespace ac
