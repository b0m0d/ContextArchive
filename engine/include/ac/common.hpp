// AdaptiveCompress - common utilities
//
// 智能无损文件压缩系统：基础类型、校验、字节序读写、位流读写。
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace ac {

using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;
using MutByteView = std::span<std::uint8_t>;

// 统一异常类型：所有可预期错误都通过 ac::Error 抛出。
class Error : public std::runtime_error {
public:
    explicit Error(const std::string& message) : std::runtime_error(message) {}
};

[[noreturn]] inline void fail(const std::string& message) { throw Error(message); }

// ---------------------------------------------------------------- checksum
// CRC32C (Castagnoli, 多项式 0x1EDC6F41)，用于数据块及归档完整性校验。
std::uint32_t crc32c(ByteView data, std::uint32_t seed = 0);
std::uint32_t crc32c_update(std::uint32_t crc, ByteView data);

// ------------------------------------------------------------ little endian
inline void put_u8(Bytes& out, std::uint8_t value) { out.push_back(value); }
void put_u16(Bytes& out, std::uint16_t value);
void put_u32(Bytes& out, std::uint32_t value);
void put_u64(Bytes& out, std::uint64_t value);
void put_varint(Bytes& out, std::uint64_t value);
void put_string8(Bytes& out, std::string_view value);
void put_string16(Bytes& out, std::string_view value);
void put_bytes32(Bytes& out, ByteView value);

// 安全读取器：越界读取直接抛出 ac::Error，绝不产生未定义行为。
class Reader {
public:
    explicit Reader(ByteView data) : data_(data) {}
    explicit Reader(const Bytes& data) : data_(data) {}

    std::size_t pos() const { return pos_; }
    std::size_t size() const { return data_.size(); }
    std::size_t remaining() const { return data_.size() - pos_; }
    bool eof() const { return pos_ >= data_.size(); }

    std::uint8_t u8();
    std::uint16_t u16();
    std::uint32_t u32();
    std::uint64_t u64();
    std::uint64_t varint();
    ByteView bytes(std::size_t count);
    std::string string8();
    std::string string16();
    void skip(std::size_t count);
    void expect_end() const;

private:
    void need(std::size_t count) const {
        if (count > data_.size() - pos_) {
            fail("数据读取越界: 需要 " + std::to_string(count) + " 字节, 剩余 " +
                 std::to_string(data_.size() - pos_) + " 字节");
        }
    }

    ByteView data_;
    std::size_t pos_ = 0;
};

// ------------------------------------------------------------ bit io (LSB)
// Huffman/ANS 等熵编码使用的位流：低位优先写入，与 DEFLATE 一致。
class BitWriter {
public:
    explicit BitWriter(Bytes& out) : out_(out) {}
    // 写入 value 的低 bits 位（bits 取值 0..32）。
    void write(std::uint32_t value, int bits);
    void align();
    void flush();
    std::uint64_t bit_count() const { return total_bits_; }

private:
    Bytes& out_;
    std::uint64_t buffer_ = 0;
    int count_ = 0;
    std::uint64_t total_bits_ = 0;
};

class BitReader {
public:
    explicit BitReader(ByteView in) : in_(in) {}
    // 读取 bits 位（1..32），越界返回 false。
    bool read(std::uint32_t& value, int bits);
    void align();
    std::size_t bit_position() const { return pos_; }

private:
    ByteView in_;
    std::size_t pos_ = 0; // 当前位位置
};

// ------------------------------------------------------------------ helpers
std::string hex32(std::uint32_t value);
std::string format_bytes(std::uint64_t bytes);

// 标准 base64（含 '=' 填充），用于把共享字典嵌入计算图参数。
std::string base64_encode(ByteView data);
Bytes base64_decode(std::string_view text);

} // namespace ac
