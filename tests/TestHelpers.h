// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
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

inline ProcResult runCommandImpl(const std::vector<std::string>& args, char* const* envp)
{
    ProcResult res;
    if (args.empty()) {
        return res;
    }

    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    pid_t pid = 0;
    int rc = 0;

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    if (pipe2(outPipe, O_CLOEXEC) != 0) {
        return res;
    }
    if (pipe2(errPipe, O_CLOEXEC) != 0) {
        close(outPipe[0]);
        close(outPipe[1]);
        return res;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);

    rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), envp);
    posix_spawn_file_actions_destroy(&actions);
    close(outPipe[1]);
    close(errPipe[1]);
#else
    {
        static std::mutex s_spawnPipeMu;
        std::lock_guard<std::mutex> lock(s_spawnPipeMu);
        if (pipe(outPipe) != 0) {
            return res;
        }
        if (pipe(errPipe) != 0) {
            close(outPipe[0]);
            close(outPipe[1]);
            return res;
        }
        (void)fcntl(outPipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(outPipe[1], F_SETFD, FD_CLOEXEC);
        (void)fcntl(errPipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(errPipe[1], F_SETFD, FD_CLOEXEC);

        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);

        rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), envp);
        posix_spawn_file_actions_destroy(&actions);
        close(outPipe[1]);
        close(errPipe[1]);
    }
#endif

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

inline ProcResult runCommand(const std::vector<std::string>& args)
{
    return runCommandImpl(args, environ);
}

using EnvOverride = std::pair<std::string, std::optional<std::string>>;

// Thread-safe command runner that applies environment overrides without mutating global environ.
inline ProcResult runCommandWithEnv(const std::vector<std::string>& args, const std::vector<EnvOverride>& overrides)
{
    std::vector<std::string> envStorage;
    if (environ != nullptr) {
        for (char** ep = environ; *ep != nullptr; ++ep) {
            const std::string_view entry(*ep);
            const size_t eqPos = entry.find('=');
            const std::string_view key = (eqPos == std::string_view::npos) ? entry : entry.substr(0, eqPos);
            bool overridden = false;
            for (const auto& ov : overrides) {
                if (ov.first == key) {
                    overridden = true;
                    break;
                }
            }
            if (!overridden) {
                envStorage.emplace_back(entry);
            }
        }
    }
    for (size_t i = 0; i < overrides.size(); ++i) {
        bool shadowed = false;
        for (size_t j = i + 1U; j < overrides.size(); ++j) {
            if (overrides[j].first == overrides[i].first) {
                shadowed = true;
                break;
            }
        }
        if (!shadowed && overrides[i].second.has_value()) {
            envStorage.push_back(overrides[i].first + "=" + *overrides[i].second);
        }
    }
    std::vector<char*> envp;
    envp.reserve(envStorage.size() + 1U);
    for (auto& s : envStorage) {
        envp.push_back(s.data());
    }
    envp.push_back(nullptr);
    return runCommandImpl(args, envp.data());
}

template<typename Fn>
inline void runInParallel(size_t count, Fn&& fn, size_t maxWorkers = 4U)
{
    if (count == 0U) {
        return;
    }
    const size_t workers = std::min(count, std::max<size_t>(1U, maxWorkers));
    if (workers <= 1U) {
        for (size_t i = 0; i < count; ++i) {
            fn(i);
        }
        return;
    }
    std::atomic<size_t> nextIdx{0U};
    std::atomic<bool> failed{false};
    std::mutex errMu;
    std::exception_ptr firstErr;
    auto workerLoop = [&]() {
        try {
            while (!failed.load(std::memory_order_relaxed)) {
                const size_t idx = nextIdx.fetch_add(1U, std::memory_order_relaxed);
                if (idx >= count) {
                    break;
                }
                fn(idx);
            }
        } catch (...) {
            std::lock_guard<std::mutex> lock(errMu);
            if (!firstErr) {
                firstErr = std::current_exception();
            }
            failed.store(true, std::memory_order_relaxed);
        }
    };
    {
        struct ThreadJoinGuard
        {
            std::vector<std::thread> threads;
            ~ThreadJoinGuard()
            {
                for (auto& t : threads) {
                    if (t.joinable()) {
                        t.join();
                    }
                }
            }
        } guard;
        guard.threads.reserve(workers - 1U);
        for (size_t w = 1U; w < workers; ++w) {
            guard.threads.emplace_back(workerLoop);
        }
        workerLoop();
    }
    if (firstErr) {
        std::rethrow_exception(firstErr);
    }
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

inline std::string findGnuObjdump()
{
    static const std::string kGnuObjdump = []() -> std::string {
        std::vector<std::string> candidates;
#if defined(__FreeBSD__)
        candidates.emplace_back("/usr/local/bin/objdump");
#endif
        candidates.emplace_back("objdump");
        candidates.emplace_back("/usr/bin/objdump");
        for (const std::string& cand : candidates) {
            if (!hasExecutableInPath(cand)) {
                continue;
            }
            const ProcResult ver = runCommand({cand, "--version"});
            if (ver.exitCode == 0 && ver.stdoutText.find("GNU objdump") != std::string::npos) {
                return cand;
            }
        }
        return {};
    }();
    return kGnuObjdump;
}

inline bool hasGnuObjdump()
{
    return !findGnuObjdump().empty();
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
std::expected<SelfHostBinaries, std::string> ensureSelfHostGen2(const std::string& cc = {});
std::expected<SelfHostBinaries, std::string> ensureSelfHostNative(const std::string& cc = {});
#endif

} // namespace StriaTest
