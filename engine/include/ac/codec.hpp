// 统一算法组件接口。
//
// 所有压缩组件（预处理、变换、字典、熵编码、完整压缩器）都实现 ICodec，
// 并通过 CodecRegistry 注册。组件以“多输入多输出”为长期目标，当前版本
// 先用单流接口 + 元数据，方便实现与验证。
#pragma once

#include "ac/common.hpp"

#include <initializer_list>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ac {

enum class CodecKind {
    Transform,  // 可逆预处理 / 变换（Delta、XOR、BWT、MTF...）
    Dictionary, // 字典匹配（LZ77、LZMA...）
    Entropy,    // 熵编码（Huffman、rANS...）
    Complete,   // 完整压缩器（Zstd、LZ4...）
    Store,      // 原始存储
    Container,  // 结构化解析 / 容器
};

std::string_view to_string(CodecKind kind);

struct ParamSpec {
    std::string name;
    std::string type; // "int" / "string" / "bool"
    std::string default_value;
    std::string description;
    std::string min_value;     // int 下界（含），空表示不限制
    std::string max_value;     // int 上界（含），空表示不限制
    std::string allowed_values; // 逗号分隔的枚举值，空表示不限制
};

struct CodecDescriptor {
    std::string id;       // 算法唯一 ID，例如 "delta.v1"
    std::string name;     // 便于展示的名称
    CodecKind kind = CodecKind::Transform;
    std::uint32_t version = 1;
    bool invertible = true;
    std::vector<ParamSpec> params;
    std::string description;
};

// 组件参数：字符串键值表，写入归档的计算图表。
class CodecParams {
public:
    CodecParams() = default;
    explicit CodecParams(std::map<std::string, std::string> values) : values_(std::move(values)) {}
    CodecParams(std::initializer_list<std::pair<std::string, std::string>> values) {
        for (const auto& [name, value] : values) values_[name] = value;
    }

    bool has(std::string_view name) const { return values_.count(std::string(name)) != 0; }
    std::string get(std::string_view name, std::string_view fallback) const {
        auto it = values_.find(std::string(name));
        return it == values_.end() ? std::string(fallback) : it->second;
    }
    long long get_int(std::string_view name, long long fallback) const {
        auto it = values_.find(std::string(name));
        if (it == values_.end()) return fallback;
        try {
            return std::stoll(it->second);
        } catch (...) {
            fail("参数 " + std::string(name) + " 不是合法整数: " + it->second);
        }
    }
    bool get_bool(std::string_view name, bool fallback) const {
        const std::string value = get(name, fallback ? "true" : "false");
        return value == "true" || value == "1" || value == "yes";
    }
    const std::map<std::string, std::string>& values() const { return values_; }
    std::string key() const; // 稳定序列化，用作计算图去重键

private:
    std::map<std::string, std::string> values_;
};

struct EncodeResult {
    Bytes data;
    // 解码所需的附加信息（例如结构解析的字段表）。大多数组件为空。
    Bytes metadata;
};

struct DecodeResult {
    Bytes data;
};

class ICodec {
public:
    virtual ~ICodec() = default;

    virtual CodecDescriptor describe() const = 0;

    // 单流编码。编码结果必须自描述（包含原始长度等校验信息）。
    virtual EncodeResult encode(ByteView input, const CodecParams& params) = 0;

    // 单流解码。input 为 encode 的输出，metadata 为 encode 返回的 metadata，
    // params 为计算图中的同一组参数（例如共享字典）。
    virtual DecodeResult decode(ByteView input, ByteView metadata,
                                const CodecParams& params) = 0;

    // The caller relinquishes ownership of the previous output. Decoders
    // must overwrite it completely, including after decoding a shorter frame.
    virtual DecodeResult decode_reuse(ByteView input, ByteView metadata,
                                      const CodecParams& params, Bytes /*previous*/) {
        return decode(input,metadata,params);
    }
};

} // namespace ac
