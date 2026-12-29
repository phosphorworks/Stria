// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

extern char** environ;

namespace StriaTest {

class TempDirGuard
{
public:
    explicit TempDirGuard(std::filesystem::path dir)
        : m_dir(std::move(dir))
    {
    }
    ~TempDirGuard()
    {
        if (!m_dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(m_dir, ec);
        }
    }
    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;

    const std::filesystem::path& path() const
    {
        return m_dir;
    }

private:
    std::filesystem::path m_dir;
};

inline std::filesystem::path makeUniqueTempDir(const char* prefix)
{
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    if (ec || base.empty()) {
        return {};
    }
    const std::string tmplStr = (base / (std::string(prefix) + "_XXXXXX")).string();
    std::vector<char> tmpl(tmplStr.begin(), tmplStr.end());
    tmpl.push_back('\0');
    char* created = mkdtemp(tmpl.data());
    if (!created) {
        return {};
    }
    return std::filesystem::path(created);
}

struct ProcResult
{
    int exitCode = -1;
    std::string stdoutText;
    std::string stderrText;
};

inline ProcResult runCommand(const std::vector<std::string>& args)
{
    ProcResult res;
    if (args.empty()) {
        return res;
    }

    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    if (pipe(outPipe) != 0) {
        return res;
    }
    if (pipe(errPipe) != 0) {
        close(outPipe[0]);
        close(outPipe[1]);
        return res;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, outPipe[0]);
    posix_spawn_file_actions_addclose(&actions, outPipe[1]);
    posix_spawn_file_actions_addclose(&actions, errPipe[0]);
    posix_spawn_file_actions_addclose(&actions, errPipe[1]);

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(outPipe[1]);
    close(errPipe[1]);

    if (rc != 0) {
        close(outPipe[0]);
        close(errPipe[0]);
        return res;
    }

    // Drain stdout and stderr concurrently with poll() to prevent pipe-buffer deadlocks.
    pollfd fds[2];
    fds[0].fd = outPipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = errPipe[0];
    fds[1].events = POLLIN;
    int openCount = 2;
    char buf[4096];

    while (openCount > 0) {
        const int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0) {
                continue;
            }
            if ((fds[i].revents & POLLNVAL) != 0) {
                fds[i].fd = -1;
                --openCount;
                continue;
            }
            if ((fds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                const ssize_t n = read(fds[i].fd, buf, sizeof(buf));
                if (n > 0) {
                    if (i == 0) {
                        res.stdoutText.append(buf, static_cast<size_t>(n));
                    } else {
                        res.stderrText.append(buf, static_cast<size_t>(n));
                    }
                } else if (n == 0 || errno != EINTR) {
                    close(fds[i].fd);
                    fds[i].fd = -1;
                    --openCount;
                }
            }
        }
    }
    if (fds[0].fd >= 0) {
        close(fds[0].fd);
    }
    if (fds[1].fd >= 0) {
        close(fds[1].fd);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return res;
        }
    }
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exitCode = 128 + WTERMSIG(status);
    }
    return res;
}

inline bool writeTextFile(const std::filesystem::path& filePath, std::string_view content)
{
    std::error_code ec;
    std::filesystem::create_directories(filePath.parent_path(), ec);
    if (ec) {
        return false;
    }
    std::ofstream out(filePath, std::ios::binary);
    out << content;
    return out.good();
}

inline bool hasExecutableInPath(std::string_view exe)
{
    if (exe.empty()) {
        return false;
    }
    if (exe.find('/') != std::string_view::npos) {
        return ::access(std::string(exe).c_str(), X_OK) == 0;
    }
    const char* pathEnv = std::getenv("PATH");
    if (pathEnv == nullptr) {
        return false;
    }
    std::stringstream ss(pathEnv);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) {
            continue;
        }
        const auto candidate = std::filesystem::path(dir) / std::string(exe);
        if (::access(candidate.c_str(), X_OK) == 0) {
            return true;
        }
    }
    return false;
}

class ScopedUnsetEnv
{
public:
    explicit ScopedUnsetEnv(const char* name)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        ::unsetenv(m_name.c_str());
    }
    ~ScopedUnsetEnv()
    {
        if (m_hadPrev) {
            ::setenv(m_name.c_str(), m_prevVal.c_str(), 1);
        } else {
            ::unsetenv(m_name.c_str());
        }
    }
    ScopedUnsetEnv(const ScopedUnsetEnv&) = delete;
    ScopedUnsetEnv& operator=(const ScopedUnsetEnv&) = delete;

private:
    std::string m_name;
    std::string m_prevVal;
    bool m_hadPrev = false;
};

class ScopedSetEnv
{
public:
    ScopedSetEnv(std::string_view name, std::string_view value)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        const std::string valStr(value);
        ::setenv(m_name.c_str(), valStr.c_str(), 1);
    }
    ~ScopedSetEnv()
    {
        if (m_hadPrev) {
            ::setenv(m_name.c_str(), m_prevVal.c_str(), 1);
        } else {
            ::unsetenv(m_name.c_str());
        }
    }
    ScopedSetEnv(const ScopedSetEnv&) = delete;
    ScopedSetEnv& operator=(const ScopedSetEnv&) = delete;

private:
    std::string m_name;
    std::string m_prevVal;
    bool m_hadPrev = false;
};

inline constexpr bool kSanitizersActive =
#if defined(__SANITIZE_ADDRESS__)
    true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    true;
#else
    false;
#endif
#else
    false;
#endif

struct SelfHostBinaries
{
    std::filesystem::path cacheDir;
    std::filesystem::path stdDir;
    std::filesystem::path gen1;
    std::filesystem::path gen2;
    std::filesystem::path gen1C;
    std::filesystem::path native;
};

inline std::vector<std::string> detectCCompilers()
{
    std::vector<std::string> compilers;
    if constexpr (kSanitizersActive) {
        // Sanitizer jobs verify emitted C11 with the matching host compiler only.
        // Non-sanitizer CI jobs verify both gcc and clang across the full suite.
#if defined(__clang__)
        if (hasExecutableInPath("clang")) {
            compilers.emplace_back("clang");
        } else if (hasExecutableInPath("gcc")) {
            compilers.emplace_back("gcc");
        }
#else
        if (hasExecutableInPath("gcc")) {
            compilers.emplace_back("gcc");
        } else if (hasExecutableInPath("clang")) {
            compilers.emplace_back("clang");
        }
#endif
    } else {
        if (hasExecutableInPath("gcc")) {
            compilers.emplace_back("gcc");
        }
        if (hasExecutableInPath("clang")) {
            compilers.emplace_back("clang");
        }
    }
    if (compilers.empty()) {
        if (const char* ccEnv = std::getenv("CC"); ccEnv != nullptr && hasExecutableInPath(ccEnv)) {
            compilers.emplace_back(ccEnv);
        } else if (hasExecutableInPath("cc")) {
            compilers.emplace_back("cc");
        }
    }
    return compilers;
}

#if defined(__linux__) && defined(__x86_64__)
std::expected<SelfHostBinaries, std::string> ensureSelfHostGen2(const std::string& cc = {});
std::expected<SelfHostBinaries, std::string> ensureSelfHostNative(const std::string& cc = {});
#endif

} // namespace StriaTest
