#include "ac/profile.hpp"
#include "ac/analyzer.hpp"

#include <cmath>
#include <cstdio>
#include <string>

namespace ac {
namespace {

bool looks_like_executable(ByteView data) {
    if (data.size() < 4) return false;
    const std::uint8_t* p = data.data();
    if (p[0] == 'M' && p[1] == 'Z') return true;                 // PE / DOS
    if (p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') return true;
    // Mach-O 32/64 位、大端/小端。
    if ((p[0] == 0xFE && p[1] == 0xED && p[2] == 0xFA && p[3] == 0xCE) ||
        (p[0] == 0xCE && p[1] == 0xFA && p[2] == 0xED && p[3] == 0xFE) ||
        (p[0] == 0xFE && p[1] == 0xED && p[2] == 0xFA && p[3] == 0xCF) ||
        (p[0] == 0xCF && p[1] == 0xFA && p[2] == 0xED && p[3] == 0xFE)) {
        return true;
    }
    return false;
}

double entropy_from_counts(const std::uint64_t* counts, std::uint64_t total,
                           std::size_t alphabet) {
    if (total == 0) return 0.0;
    double entropy = 0.0;
    const double inverse_total = 1.0 / static_cast<double>(total);
    for (std::size_t i = 0; i < alphabet; ++i) {
        const std::uint64_t count = counts[i];
        if (count == 0) continue;
        const double probability = static_cast<double>(count) * inverse_total;
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

bool is_text_byte(std::uint8_t byte) {
    if (byte >= 32 && byte <= 126) return true;
    return byte == '\n' || byte == '\r' || byte == '\t' || byte == '\f' || byte == 8;
}

bool is_text_symbol(std::uint8_t byte) {
    if (byte >= 'a' && byte <= 'z') return true;
    if (byte >= 'A' && byte <= 'Z') return true;
    if (byte >= '0' && byte <= '9') return true;
    switch (byte) {
        case ' ':
        case '\n':
        case '\r':
        case '\t':
        case ',':
        case '.':
        case ';':
        case ':':
        case '\'':
        case '"':
        case '(':
        case ')':
        case '[':
        case ']':
        case '{':
        case '}':
        case '<':
        case '>':
        case '=':
        case '+':
        case '-':
        case '*':
        case '/':
        case '\\':
        case '|':
        case '_':
        case '!':
        case '?':
        case '@':
        case '#':
        case '$':
        case '%':
        case '^':
        case '&':
        case '~':
        case '`':
            return true;
        default:
            return false;
    }
}

// 合法的 UTF-8 多字节序列在前导字节处返回序列长度，否则返回 0。
int utf8_sequence_length(std::uint8_t lead) {
    if (lead < 0x80) return 1;
    if ((lead & 0xE0u) == 0xC0u) return 2;
    if ((lead & 0xF0u) == 0xE0u) return 3;
    if ((lead & 0xF8u) == 0xF0u) return 4;
    return 0;
}

bool valid_utf8_at(ByteView data, std::size_t index, int length) {
    if (length <= 1) return false;
    if (index + static_cast<std::size_t>(length) > data.size()) return false;
    for (int offset = 1; offset < length; ++offset) {
        if ((data[index + static_cast<std::size_t>(offset)] & 0xC0u) != 0x80u) return false;
    }
    return true;
}

} // namespace

Features analyze(ByteView data) {
    profile::Timer timer(profile::analyze);
    Features features;
    features.size = data.size();
    if (data.empty()) return features;

    for (const std::uint8_t byte : data) ++features.histogram[byte];

    features.entropy = entropy_from_counts(features.histogram.data(), data.size(), 256);
    features.zero_ratio =
        static_cast<double>(features.histogram[0]) / static_cast<double>(data.size());
    features.executable_hint = looks_like_executable(data);

    // 差分熵：d[i] = (x[i] - x[i-1]) mod 256，衡量 Delta 变换价值。
    std::array<std::uint64_t, 256> delta_counts{};
    for (std::size_t i = 1; i < data.size(); ++i) {
        ++delta_counts[static_cast<std::uint8_t>(data[i] - data[i - 1])];
    }
    if (data.size() > 1) {
        features.delta_entropy =
            entropy_from_counts(delta_counts.data(), data.size() - 1, 256);
    }

    // 游程比例与字符比例。
    std::size_t run_bytes = 0;
    std::size_t printable = 0;
    std::size_t text = 0;
    std::size_t newlines = 0;
    std::size_t index = 0;
    const std::size_t n = data.size();
    while (index < n) {
        std::size_t run = 1;
        while (index + run < n && data[index + run] == data[index]) ++run;
        if (run >= 3) run_bytes += run;
        index += run;
    }
    for (const std::uint8_t byte : data) {
        if (is_text_byte(byte)) ++printable;
        if (byte == '\n') ++newlines;
    }
    // 文本比例：ASCII 可读符号按字节计数，合法 UTF-8 多字节字符按字符计数，
    // 避免中文文本因为字节数多而被误判为二进制。
    for (std::size_t i = 0; i < data.size();) {
        const std::uint8_t byte = data[i];
        if (byte < 0x80) {
            if (is_text_symbol(byte)) ++text;
            ++i;
            continue;
        }
        const int length = utf8_sequence_length(byte);
        if (valid_utf8_at(data, i, length)) {
            ++text;
            ++printable;
            i += static_cast<std::size_t>(length);
        } else {
            ++i;
        }
    }
    features.run_ratio = static_cast<double>(run_bytes) / static_cast<double>(n);
    features.printable_ratio = static_cast<double>(printable) / static_cast<double>(n);
    features.text_ratio = static_cast<double>(text) / static_cast<double>(n);
    features.newline_ratio = static_cast<double>(newlines) / static_cast<double>(n);
    return features;
}

std::string features_to_json(const Features& features) {
    char buffer[512];
    std::snprintf(buffer, sizeof(buffer),
                  "{\"size\":%llu,\"entropy\":%.4f,\"delta_entropy\":%.4f,"
                  "\"zero_ratio\":%.4f,\"run_ratio\":%.4f,\"printable_ratio\":%.4f,"
                  "\"text_ratio\":%.4f,\"newline_ratio\":%.4f,\"executable\":%s}",
                  static_cast<unsigned long long>(features.size), features.entropy,
                  features.delta_entropy, features.zero_ratio, features.run_ratio,
                  features.printable_ratio, features.text_ratio, features.newline_ratio,
                  features.executable_hint ? "true" : "false");
    return std::string(buffer);
}

} // namespace ac
