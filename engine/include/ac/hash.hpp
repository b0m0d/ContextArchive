// SHA-256 哈希。
//
// 用于跨文件块级去重索引与归档内容标识。选择 SHA-256 而不是 CRC32C，
// 是因为去重必须抵抗碰撞：两个内容不同但哈希相同的块会被错误合并。
#pragma once

#include "ac/common.hpp"

#include <array>
#include <cstdint>
#include <string>

namespace ac {

struct Sha256Digest {
    std::array<std::uint8_t, 32> bytes{};

    bool operator==(const Sha256Digest& other) const { return bytes == other.bytes; }
    bool operator!=(const Sha256Digest& other) const { return bytes != other.bytes; }
    bool operator<(const Sha256Digest& other) const { return bytes < other.bytes; }
};

Sha256Digest sha256(ByteView data);
std::string sha256_hex(const Sha256Digest& digest);

} // namespace ac
