#include "ac/platform.hpp"

#include <chrono>
#include <ctime>
#include <stdexcept>
#include <limits>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#elif defined(__linux__)
#include <sys/resource.h>
#endif

namespace ac {

std::vector<std::string> collect_arguments(int argc, char** argv) {
#ifdef _WIN32
    (void)argc;
    (void)argv;
    std::vector<std::string> arguments;
    int wide_count = 0;
    wchar_t** wide_arguments = CommandLineToArgvW(GetCommandLineW(), &wide_count);
    if (wide_arguments == nullptr) {
        return {"acompress"};
    }
    arguments.reserve(static_cast<std::size_t>(wide_count));
    for (int i = 0; i < wide_count; ++i) {
        const int length = WideCharToMultiByte(CP_UTF8, 0, wide_arguments[i], -1, nullptr, 0,
                                               nullptr, nullptr);
        std::string text;
        if (length > 0) {
            text.resize(static_cast<std::size_t>(length));
            WideCharToMultiByte(CP_UTF8, 0, wide_arguments[i], -1, text.data(), length, nullptr,
                                nullptr);
            text.pop_back(); // 去掉结尾的 '\0'
        }
        arguments.push_back(std::move(text));
    }
    LocalFree(wide_arguments);
    return arguments;
#else
    std::vector<std::string> arguments;
    arguments.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) arguments.emplace_back(argv[i]);
    return arguments;
#endif
}

fs::path path_from_utf8(std::string_view text) {
    const std::u8string utf8(reinterpret_cast<const char8_t*>(text.data()), text.size());
    return fs::path(utf8);
}

std::string path_to_utf8(const fs::path& path) {
    const std::u8string utf8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(utf8.data()), utf8.size());
}

void configure_console_utf8() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif
}

std::string format_time_ms(std::uint64_t milliseconds) {
    if (milliseconds == 0) return "-";
    const std::time_t seconds = static_cast<std::time_t>(milliseconds / 1000);
    std::tm tm_value{};
#ifdef _WIN32
    localtime_s(&tm_value, &seconds);
#else
    localtime_r(&seconds, &tm_value);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &tm_value);
    return std::string(buffer);
}

void limit_process_memory(std::uint64_t bytes) {
    if (!bytes) return;
    if (bytes < (32ull << 20) || bytes > std::numeric_limits<std::size_t>::max())
        throw std::runtime_error("进程内存上限至少为 32 MiB，且不能超过平台地址范围");
#ifdef _WIN32
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) throw std::runtime_error("创建内存限制任务失败");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.ProcessMemoryLimit = static_cast<SIZE_T>(bytes);
    const bool applied = SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                                 &limits, sizeof(limits)) &&
                         AssignProcessToJobObject(job, GetCurrentProcess());
    CloseHandle(job);
    if (!applied) throw std::runtime_error("系统无法应用进程内存上限");
#elif defined(__linux__)
    struct rlimit limits{};
    if (getrlimit(RLIMIT_AS, &limits) != 0)
        throw std::runtime_error("读取进程地址空间限制失败");
    if (bytes < limits.rlim_cur) limits.rlim_cur = bytes;
    if (setrlimit(RLIMIT_AS, &limits) != 0)
        throw std::runtime_error("应用进程地址空间限制失败");
#else
    throw std::runtime_error("当前平台不支持硬内存上限");
#endif
}

void publish_file(const fs::path& source, const fs::path& target, bool overwrite) {
#ifdef _WIN32
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (overwrite) flags |= MOVEFILE_REPLACE_EXISTING;
    if (!MoveFileExW(source.c_str(), target.c_str(), flags)) {
        const DWORD code = GetLastError();
        if (code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION)
            throw std::runtime_error("无法发布到目标：文件正被其他程序使用。请关闭占用后重试，或选择其他目标。");
        if (code == ERROR_ACCESS_DENIED)
            throw std::runtime_error("无法发布到目标：访问被拒绝。请检查父目录和目标的写入权限。");
        throw fs::filesystem_error("publish", source, target,
                                   std::error_code(code, std::system_category()));
    }
#else
    if (overwrite) {
        fs::rename(source, target);
    } else {
        // link is atomic and fails if another writer has already published target.
        fs::create_hard_link(source, target);
        // A shared staging directory must not truncate the previous inode.
        if (!fs::remove(source)) throw std::runtime_error("无法释放已发布的临时硬链接");
    }
#endif
}

} // namespace ac
