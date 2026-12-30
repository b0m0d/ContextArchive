#include "ac/profile.hpp"
#include "ac/common.hpp"

#include <array>
#include <cstdio>
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
#include <nmmintrin.h>
#include <cstring>
#endif

namespace ac {

namespace {

// CRC32C 查表实现。表在首次调用时生成，避免静态初始化顺序问题。
const std::array<std::uint32_t, 256>& crc32c_table() {
    static const std::array<std::uint32_t, 256> table = [] {
        std::array<std::uint32_t, 256> t{};
        constexpr std::uint32_t poly = 0x82F63B78u; // 反射后的 Castagnoli 多项式
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t crc = i;
            for (int bit = 0; bit < 8; ++bit) {
                crc = (crc & 1u) ? (crc >> 1) ^ poly : (crc >> 1);
            }
            t[i] = crc;
        }
        return t;
    }();
    return table;
}

#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
__attribute__((target("sse4.2")))
uint32_t hardware_crc(uint32_t crc,ByteView data) {
    uint64_t state=~crc;
    size_t i=0;
    for (;i+8<=data.size();i+=8) {
        uint64_t word;
        std::memcpy(&word,data.data()+i,8);
        state=_mm_crc32_u64(state,word);
    }
    for (;i<data.size();++i) state=_mm_crc32_u8(uint32_t(state),data[i]);
    return ~uint32_t(state);
}
#endif

} // namespace

std::uint32_t crc32c_update(std::uint32_t crc, ByteView data) {
#if defined(__GNUC__) && defined(__x86_64__) && !defined(AC_PORTABLE)
    if (__builtin_cpu_supports("sse4.2")) return hardware_crc(crc,data);
#endif
    const auto& table = crc32c_table();
    crc = ~crc;
    for (std::uint8_t byte : data) {
        crc = table[(crc ^ byte) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
}

std::uint32_t crc32c(ByteView data, std::uint32_t seed) {
    profile::Timer timer(profile::crc);
    return crc32c_update(seed, data);
}

void put_u16(Bytes& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
}

void put_u32(Bytes& out, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFu));
    }
}

void put_u64(Bytes& out, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFu));
    }
}

void put_varint(Bytes& out, std::uint64_t value) {
    while (value >= 0x80u) {
        out.push_back(static_cast<std::uint8_t>((value & 0x7Fu) | 0x80u));
        value >>= 7;
    }
    out.push_back(static_cast<std::uint8_t>(value));
}

void put_string8(Bytes& out, std::string_view value) {
    if (value.size() > 0xFFu) fail("字符串长度超出 u8 范围");
    put_u8(out, static_cast<std::uint8_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

void put_string16(Bytes& out, std::string_view value) {
    if (value.size() > 0xFFFFu) fail("字符串长度超出 u16 范围");
    put_u16(out, static_cast<std::uint16_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

void put_bytes32(Bytes& out, ByteView value) {
    if (value.size() > 0xFFFFFFFFu) fail("字节串长度超出 u32 范围");
    put_u32(out, static_cast<std::uint32_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

std::uint8_t Reader::u8() {
    need(1);
    return data_[pos_++];
}

std::uint16_t Reader::u16() {
    need(2);
    std::uint16_t value = static_cast<std::uint16_t>(data_[pos_] | (data_[pos_ + 1] << 8));
    pos_ += 2;
    return value;
}

std::uint32_t Reader::u32() {
    need(4);
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(data_[pos_ + i]) << (8 * i);
    pos_ += 4;
    return value;
}

std::uint64_t Reader::u64() {
    need(8);
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(data_[pos_ + i]) << (8 * i);
    pos_ += 8;
    return value;
}

std::uint64_t Reader::varint() {
    std::uint64_t value = 0;
    int shift = 0;
    while (true) {
        const std::uint8_t byte = u8();
        if (shift==63 && (byte&0x7Fu)>1) fail("varint overflow");
        value |= static_cast<std::uint64_t>(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) break;
        shift += 7;
        if (shift > 63) fail("varint 编码非法");
    }
    return value;
}

ByteView Reader::bytes(std::size_t count) {
    need(count);
    ByteView view = data_.subspan(pos_, count);
    pos_ += count;
    return view;
}

std::string Reader::string8() {
    const std::size_t length = u8();
    need(length);
    std::string value(reinterpret_cast<const char*>(data_.data() + pos_), length);
    pos_ += length;
    return value;
}

std::string Reader::string16() {
    const std::size_t length = u16();
    need(length);
    std::string value(reinterpret_cast<const char*>(data_.data() + pos_), length);
    pos_ += length;
    return value;
}

void Reader::skip(std::size_t count) {
    need(count);
    pos_ += count;
}

void Reader::expect_end() const {
    if (pos_ != data_.size()) {
        fail("数据尾部存在多余字节: " + std::to_string(data_.size() - pos_));
    }
}

void BitWriter::write(std::uint32_t value, int bits) {
    if (bits < 0 || bits > 32) fail("无效的位宽");
    if (bits == 0) return;
    const std::uint64_t mask = bits == 32 ? 0xFFFFFFFFull : ((1ull << bits) - 1ull);
    buffer_ |= (static_cast<std::uint64_t>(value) & mask) << count_;
    count_ += bits;
    total_bits_ += static_cast<std::uint64_t>(bits);
    while (count_ >= 8) {
        out_.push_back(static_cast<std::uint8_t>(buffer_ & 0xFFu));
        buffer_ >>= 8;
        count_ -= 8;
    }
}

void BitWriter::align() {
    if (count_ > 0) {
        out_.push_back(static_cast<std::uint8_t>(buffer_ & 0xFFu));
        buffer_ = 0;
        count_ = 0;
    }
}

void BitWriter::flush() { align(); }

bool BitReader::read(std::uint32_t& value, int bits) {
    if (bits < 0 || bits > 32) fail("无效的位宽");
    if (pos_ + static_cast<std::size_t>(bits) > in_.size() * 8) return false;
    std::uint64_t accumulator = 0;
    for (int i = 0; i < bits; ++i) {
        const std::size_t byte_index = pos_ >> 3;
        const int bit_index = static_cast<int>(pos_ & 7u);
        const std::uint64_t bit = (in_[byte_index] >> bit_index) & 1u;
        accumulator |= bit << i;
        ++pos_;
    }
    value = static_cast<std::uint32_t>(accumulator);
    return true;
}

void BitReader::align() { pos_ = (pos_ + 7u) & ~static_cast<std::size_t>(7u); }

std::string hex32(std::uint32_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "%08X", value);
    return std::string(buffer);
}

std::string format_bytes(std::uint64_t bytes) {
    static const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    char buffer[64];
    if (unit == 0) {
        std::snprintf(buffer, sizeof(buffer), "%llu B", static_cast<unsigned long long>(bytes));
    } else {
        std::snprintf(buffer, sizeof(buffer), "%.2f %s", value, units[unit]);
    }
    return std::string(buffer);
}

std::string base64_encode(ByteView data) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::uint32_t b0 = data[i];
        const std::uint32_t b1 = i + 1 < data.size() ? data[i + 1] : 0;
        const std::uint32_t b2 = i + 2 < data.size() ? data[i + 2] : 0;
        const std::uint32_t value = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(alphabet[(value >> 18) & 0x3F]);
        out.push_back(alphabet[(value >> 12) & 0x3F]);
        out.push_back(i + 1 < data.size() ? alphabet[(value >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < data.size() ? alphabet[value & 0x3F] : '=');
    }
    return out;
}

Bytes base64_decode(std::string_view text) {
    auto value_of = [](char character) -> int {
        if (character >= 'A' && character <= 'Z') return character - 'A';
        if (character >= 'a' && character <= 'z') return character - 'a' + 26;
        if (character >= '0' && character <= '9') return character - '0' + 52;
        if (character == '+') return 62;
        if (character == '/') return 63;
        return -1;
    };

    std::size_t length = text.size();
    while (length > 0 && text[length - 1] == '=') --length;
    if (length % 4 == 1) fail("base64 长度非法");
    Bytes out;
    out.reserve((length * 3) / 4);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (std::size_t i = 0; i < length; ++i) {
        const int value = value_of(text[i]);
        if (value < 0) fail("base64 包含非法字符");
        buffer = (buffer << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xFFu));
        }
    }
    return out;
}

} // namespace ac
