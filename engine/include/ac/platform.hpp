// 平台相关辅助：UTF-8 命令行、路径转换、控制台编码。
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ac {

namespace fs = std::filesystem;

// 获取 UTF-8 命令行参数。Windows 下通过 GetCommandLineW 获取宽字符参数，
// 避免中文/Unicode 路径在 ANSI 代码页下损坏；其他平台直接使用 argv。
std::vector<std::string> collect_arguments(int argc, char** argv);

// UTF-8 字符串与 std::filesystem::path 互转。
fs::path path_from_utf8(std::string_view text);
std::string path_to_utf8(const fs::path& path);

// 将 Windows 控制台输入/输出代码页设置为 UTF-8（其他平台无操作）。
void configure_console_utf8();

// 毫秒时间戳 -> "YYYY-MM-DD HH:MM:SS"。
std::string format_time_ms(std::uint64_t milliseconds);

// Apply an OS limit to the dedicated compression CLI process.
void limit_process_memory(std::uint64_t bytes);

// Publish a completed sibling file without deleting the previous output first.
void publish_file(const fs::path& source, const fs::path& target, bool overwrite);

} // namespace ac
