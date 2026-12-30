// 算法组件注册表：按 ID 查找组件，供规划器、归档读写和 CLI 使用。
#pragma once

#include "ac/codec.hpp"

#include <map>
#include <memory>
#include <string_view>
#include <vector>

namespace ac {

class CodecRegistry {
public:
    static CodecRegistry& instance();

    void add(std::unique_ptr<ICodec> codec);

    // Test-only unregistration (G1/G2 plugin experiment); production paths do
    // not call this. Returns true if the component was present.
    bool remove(std::string_view id);

    ICodec* find(std::string_view id) const;

    // 找不到组件时抛出 ac::Error。
    ICodec& require(std::string_view id) const;

    std::vector<CodecDescriptor> descriptors() const;

private:
    CodecRegistry() = default;
    std::map<std::string, std::unique_ptr<ICodec>> codecs_;
};

// 注册所有内置组件；程序入口调用一次即可（重复调用无副作用）。
void register_builtin_codecs();

} // namespace ac
