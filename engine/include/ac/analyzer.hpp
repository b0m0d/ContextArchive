// 数据特征分析引擎。
//
// 把原始字节转换为压缩规划所需的统计特征：信息熵、差分熵、重复率、
// 游程比例、可打印字符比例、零字节比例等。这些特征是 V0.2/V0.4 中
// 规则决策与机器学习性能预测的输入。
#pragma once

#include "ac/common.hpp"

#include <array>
#include <cstdint>

namespace ac {

struct Features {
    std::uint64_t size = 0;
    double entropy = 0.0;         // 字节零阶信息熵，0..8 bit/byte
    double delta_entropy = 0.0;   // 相邻字节差值的信息熵
    double zero_ratio = 0.0;      // 零字节比例
    double run_ratio = 0.0;       // 长度 >= 3 的游程覆盖的字节比例
    double printable_ratio = 0.0; // ASCII 可打印字符（含空白）比例
    double text_ratio = 0.0;      // 字母/数字/空白/常见标点比例
    double newline_ratio = 0.0;   // 换行符比例
    bool executable_hint = false;  // 文件头是否像 x86 PE / ELF / Mach-O
    std::array<std::uint64_t, 256> histogram{};
};

Features analyze(ByteView data);

// 便捷输出（用于 CLI 的 --verbose 与 JSON）。
std::string features_to_json(const Features& features);

} // namespace ac
