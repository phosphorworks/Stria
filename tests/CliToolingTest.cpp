// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Formatter.h"
#include "Lockfile.h"
#include "LspServer.h"
#include "McpServer.h"
#include "Query.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__) || defined(__LP64__))
#include <elf.h>
#endif

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace CliToolingDetail {

using Stria::JsonValue;
using Stria::parseJson;

class ScopedSetEnv
{
public:
    ScopedSetEnv(const char* name, const std::string& value)
        : m_name(name)
    {
        if (const char* cur = std::getenv(m_name.c_str()); cur != nullptr) {
            m_hadPrev = true;
            m_prevVal = cur;
        }
        ::setenv(m_name.c_str(), value.c_str(), 1);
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

std::string readBytes(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

const JsonValue* findPath(const JsonValue* root, std::initializer_list<std::string_view> keys)
{
    const JsonValue* cur = root;
    for (std::string_view k : keys) {
        if (cur == nullptr || cur->kind != JsonValue::Kind::Object) {
            return nullptr;
        }
        cur = cur->find(k);
    }
    return cur;
}

#if defined(__unix__) || defined(__APPLE__)

class ScopedIgnoreSigpipe
{
public:
    ScopedIgnoreSigpipe()
        : m_prev(::signal(SIGPIPE, SIG_IGN))
    {
    }
    ~ScopedIgnoreSigpipe()
    {
        if (m_prev != SIG_ERR) {
            ::signal(SIGPIPE, m_prev);
        }
    }
    ScopedIgnoreSigpipe(const ScopedIgnoreSigpipe&) = delete;
    ScopedIgnoreSigpipe& operator=(const ScopedIgnoreSigpipe&) = delete;

private:
    void (*m_prev)(int);
};

StriaTest::ProcResult runWithStdin(const std::vector<std::string>& args, std::string_view stdinPayload)
{
    StriaTest::ProcResult res;
    if (args.empty()) {
        return res;
    }

    int inPipe[2] = {-1, -1};
    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    if (pipe(inPipe) != 0) {
        return res;
    }
    if (pipe(outPipe) != 0) {
        close(inPipe[0]);
        close(inPipe[1]);
        return res;
    }
    if (pipe(errPipe) != 0) {
        close(inPipe[0]);
        close(inPipe[1]);
        close(outPipe[0]);
        close(outPipe[1]);
        return res;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, inPipe[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, inPipe[0]);
    posix_spawn_file_actions_addclose(&actions, inPipe[1]);
    posix_spawn_file_actions_addclose(&actions, outPipe[0]);
    posix_spawn_file_actions_addclose(&actions, outPipe[1]);
    posix_spawn_file_actions_addclose(&actions, errPipe[0]);
    posix_spawn_file_actions_addclose(&actions, errPipe[1]);

    std::vector<char*> argv;
    argv.reserve(args.size() + 1U);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(inPipe[0]);
    close(outPipe[1]);
    close(errPipe[1]);

    if (rc != 0) {
        close(inPipe[1]);
        close(outPipe[0]);
        close(errPipe[0]);
        return res;
    }

    const ScopedIgnoreSigpipe ignorePipe;
    const int flags = fcntl(inPipe[1], F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(inPipe[1], F_SETFL, flags | O_NONBLOCK);
    }

    size_t written = 0;
    int stdinFd = inPipe[1];
    if (stdinPayload.empty()) {
        close(stdinFd);
        stdinFd = -1;
    }

    pollfd fds[3];
    fds[0].fd = outPipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = errPipe[0];
    fds[1].events = POLLIN;
    fds[2].fd = stdinFd;
    fds[2].events = POLLOUT;

    int openReaders = 2;
    char buf[4096];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    bool timedOut = false;

    while (openReaders > 0 || fds[2].fd >= 0) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timedOut = true;
            break;
        }
        const auto remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int timeoutMs = static_cast<int>(std::clamp<int64_t>(remainingMs, 1, 15000));
        const int pr = poll(fds, 3, timeoutMs);
        if (pr == 0) {
            timedOut = true;
            break;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (fds[2].fd >= 0) {
            if ((fds[2].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(fds[2].fd);
                fds[2].fd = -1;
            } else if ((fds[2].revents & POLLOUT) != 0) {
                const ssize_t n = write(fds[2].fd, stdinPayload.data() + written, stdinPayload.size() - written);
                if (n > 0) {
                    written += static_cast<size_t>(n);
                    if (written >= stdinPayload.size()) {
                        close(fds[2].fd);
                        fds[2].fd = -1;
                    }
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(fds[2].fd);
                    fds[2].fd = -1;
                }
            }
        }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0) {
                continue;
            }
            if ((fds[i].revents & POLLNVAL) != 0) {
                fds[i].fd = -1;
                --openReaders;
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
                    --openReaders;
                }
            }
        }
    }
    for (int i = 0; i < 3; ++i) {
        if (fds[i].fd >= 0) {
            close(fds[i].fd);
        }
    }

    if (timedOut) {
        (void)::kill(pid, SIGKILL);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return res;
        }
    }
    if (timedOut) {
        res.exitCode = -1;
        res.stderrText += "\nrunWithStdin: child timed out and was killed\n";
        return res;
    }
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exitCode = 128 + WTERMSIG(status);
    }
    return res;
}

#endif // defined(__unix__) || defined(__APPLE__)

std::string frameLsp(std::string_view json)
{
    return "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + std::string(json);
}

bool decodeLspFrames(std::string_view wire, std::vector<JsonValue>& outMsgs, std::string& errOut)
{
    outMsgs.clear();
    size_t pos = 0;
    while (pos < wire.size()) {
        const size_t hdrEnd = wire.find("\r\n\r\n", pos);
        if (hdrEnd == std::string_view::npos) {
            errOut = "missing CRLF header terminator in LSP output";
            return false;
        }
        const std::string_view hdr = wire.substr(pos, hdrEnd - pos);
        if (!hdr.starts_with("Content-Length: ")) {
            errOut = "unexpected header prefix in LSP output: " + std::string(hdr);
            return false;
        }
        const std::string_view lenSv = hdr.substr(16);
        size_t len = 0;
        const auto [ptr, ec] = std::from_chars(lenSv.data(), lenSv.data() + lenSv.size(), len);
        if (ec != std::errc{} || ptr != lenSv.data() + lenSv.size()) {
            errOut = "invalid Content-Length in LSP output";
            return false;
        }
        const size_t bodyStart = hdrEnd + 4U;
        if (bodyStart + len > wire.size()) {
            errOut = "truncated LSP body";
            return false;
        }
        const std::string_view body = wire.substr(bodyStart, len);
        JsonValue val;
        if (!parseJson(body, val, errOut, Stria::kLspMaxMessageBytes)) {
            return false;
        }
        outMsgs.push_back(std::move(val));
        pos = bodyStart + len;
    }
    return true;
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__) || defined(__LP64__))

struct ElfDebugInspection
{
    bool isValidElf64 = false;
    bool hasDebugInfo = false;
    bool hasDebugLine = false;
    bool debugSectionsContainNeedle = false;
};

ElfDebugInspection inspectElf64Debug(const std::filesystem::path& binPath, std::string_view needle)
{
    ElfDebugInspection info;
    const std::string bytes = readBytes(binPath);
    if (bytes.size() < sizeof(Elf64_Ehdr)) {
        return info;
    }
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (ehdr.e_ident[EI_MAG0] != ELFMAG0 || ehdr.e_ident[EI_MAG1] != ELFMAG1 || ehdr.e_ident[EI_MAG2] != ELFMAG2
        || ehdr.e_ident[EI_MAG3] != ELFMAG3 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return info;
    }
    if (ehdr.e_shoff == 0 || ehdr.e_shentsize != sizeof(Elf64_Shdr) || ehdr.e_shnum == 0
        || ehdr.e_shstrndx >= ehdr.e_shnum) {
        return info;
    }
    const uint64_t shTableBytes = static_cast<uint64_t>(ehdr.e_shnum) * sizeof(Elf64_Shdr);
    if (ehdr.e_shoff > bytes.size() || shTableBytes > bytes.size() - ehdr.e_shoff) {
        return info;
    }
    info.isValidElf64 = true;

    auto readShdr = [&](uint16_t idx) -> Elf64_Shdr {
        Elf64_Shdr sh{};
        std::memcpy(&sh, bytes.data() + ehdr.e_shoff + static_cast<size_t>(idx) * sizeof(Elf64_Shdr), sizeof(sh));
        return sh;
    };

    const Elf64_Shdr shstr = readShdr(ehdr.e_shstrndx);
    if (shstr.sh_offset > bytes.size() || shstr.sh_size > bytes.size() - shstr.sh_offset) {
        return info;
    }
    const std::string_view strTab(bytes.data() + shstr.sh_offset, shstr.sh_size);

    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        const Elf64_Shdr sh = readShdr(i);
        if (sh.sh_name >= strTab.size()) {
            continue;
        }
        const char* namePtr = strTab.data() + sh.sh_name;
        const size_t maxLen = strTab.size() - sh.sh_name;
        const std::string_view tail(namePtr, maxLen);
        const size_t nulPos = tail.find('\0');
        const std::string_view name = (nulPos == std::string_view::npos) ? tail : tail.substr(0, nulPos);

        if (name == ".debug_info") {
            info.hasDebugInfo = true;
        } else if (name == ".debug_line") {
            info.hasDebugLine = true;
        }

        if (name.starts_with(".debug_") && sh.sh_offset <= bytes.size() && sh.sh_size <= bytes.size() - sh.sh_offset) {
            const std::string_view secData(bytes.data() + sh.sh_offset, sh.sh_size);
            if (!needle.empty() && secData.find(needle) != std::string_view::npos) {
                info.debugSectionsContainNeedle = true;
            }
        }
    }
    return info;
}

#endif // defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__) || defined(__LP64__))

const JsonValue* findResponseById(const std::vector<JsonValue>& msgs, int64_t id)
{
    for (const auto& m : msgs) {
        const JsonValue* idVal = m.find("id");
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::Int && idVal->intVal == id) {
            return &m;
        }
    }
    return nullptr;
}

} // namespace CliToolingDetail

TEST(CliToolingTest, Sha256StandardVectors)
{
    EXPECT_EQ(Stria::sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(Stria::sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(Stria::sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST(CliToolingTest, LockfileOfflineVerificationAndDepOverride)
{
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lock_test");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto zetaDir = guard.path() / "zeta";
    const auto alphaDir = guard.path() / "alpha";
    const auto alphaAltDir = guard.path() / "alpha_alt";
    const auto appDir = guard.path() / "app";

    ASSERT_TRUE(StriaTest::writeTextFile(zetaDir / "stria.toml", R"([package]
name = "zeta"
version = "0.1.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(zetaDir / "src" / "lib.stria", R"(module lib

pub fn bonus() -> i32 {
    10
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(alphaDir / "stria.toml", R"([package]
name = "alpha"
version = "0.1.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(alphaDir / "src" / "lib.stria", R"(module lib

pub fn value() -> i32 {
    32
}
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(alphaAltDir / "stria.toml", R"([package]
name = "alpha"
version = "0.2.0"
edition = "2026"
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(alphaAltDir / "src" / "lib.stria", R"(module lib

pub fn value() -> i32 {
    90
}
)"));

    const std::string appToml = R"([package]
name = "lock_app"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"

[dependencies]
zeta = { path = "../zeta" }
alpha = { path = "../alpha" }
)";
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "stria.toml", appToml));
    ASSERT_TRUE(StriaTest::writeTextFile(appDir / "src" / "main.stria", R"(module main

import alpha
import zeta

fn main() -> i32 {
    io.println(alpha.value() + zeta.bonus())
    0
}

test "sum matches" {
    assert(alpha.value() + zeta.bonus() == 42)
}
)"));

    // 1. `--offline` fails clearly before `stria.lock` exists.
    const auto missingLockCheck = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appDir.string()});
    EXPECT_NE(missingLockCheck.exitCode, 0);
    EXPECT_NE(missingLockCheck.stderrText.find("stria.lock"), std::string::npos) << missingLockCheck.stderrText;

    const auto missingLockCmd = StriaTest::runCommand({STRIA_BIN_PATH, "lock", "--offline", appDir.string()});
    EXPECT_NE(missingLockCmd.exitCode, 0);

    // Explicit non-existent path passed to `stria lock` fails instead of walking upward.
    const auto missingTargetLock =
        StriaTest::runCommand({STRIA_BIN_PATH, "lock", (appDir / "nonexistent_subdir").string()});
    EXPECT_NE(missingTargetLock.exitCode, 0);
    EXPECT_FALSE(std::filesystem::exists(appDir / "stria.lock"));

    // 2. `stria lock` generates deterministic sorted `stria.lock`.
    const auto lockRes1 = StriaTest::runCommand({STRIA_BIN_PATH, "lock", appDir.string()});
    ASSERT_EQ(lockRes1.exitCode, 0) << lockRes1.stderrText;
    const auto lockPath = appDir / "stria.lock";
    ASSERT_TRUE(std::filesystem::is_regular_file(lockPath));
    const std::string lockText1 = readBytes(lockPath);
    EXPECT_NE(lockText1.find("version = 1"), std::string::npos);
    EXPECT_NE(lockText1.find("digest = \"sha256:"), std::string::npos);
    const size_t alphaPos = lockText1.find("name = \"alpha\"");
    const size_t zetaPos = lockText1.find("name = \"zeta\"");
    ASSERT_NE(alphaPos, std::string::npos);
    ASSERT_NE(zetaPos, std::string::npos);
    EXPECT_LT(alphaPos, zetaPos); // Sorted lexicographically by name.

    // Re-running `stria lock` yields byte-for-byte identical output.
    const auto lockRes2 = StriaTest::runCommand({STRIA_BIN_PATH, "lock", appDir.string()});
    ASSERT_EQ(lockRes2.exitCode, 0) << lockRes2.stderrText;
    EXPECT_EQ(readBytes(lockPath), lockText1);

    // 3. `--offline` succeeds on lock, check, emit-c, build, run, and test.
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "lock", "--offline", appDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appDir.string()}).exitCode, 0);
    EXPECT_EQ(StriaTest::runCommand({STRIA_BIN_PATH, "emit-c", "--offline", appDir.string()}).exitCode, 0);
    const auto offlineBin = guard.path() / "offline_app_bin";
    const auto offlineBuild =
        StriaTest::runCommand({STRIA_BIN_PATH, "build", "--offline", appDir.string(), "-o", offlineBin.string()});
    ASSERT_EQ(offlineBuild.exitCode, 0) << offlineBuild.stderrText;
    const auto offlineRun = StriaTest::runCommand({STRIA_BIN_PATH, "run", "--offline", appDir.string()});
    ASSERT_EQ(offlineRun.exitCode, 0) << offlineRun.stderrText;
    EXPECT_EQ(offlineRun.stdoutText, "42\n");
    const auto offlineTest = StriaTest::runCommand({STRIA_BIN_PATH, "test", "--offline", appDir.string()});
    ASSERT_EQ(offlineTest.exitCode, 0) << offlineTest.stderrText;

    // 4. `--override name=path` redirects dependency without modifying stria.toml or stria.lock.
    const auto overrideRun =
        StriaTest::runCommand({STRIA_BIN_PATH, "run", "--override", "alpha=" + alphaAltDir.string(), appDir.string()});
    ASSERT_EQ(overrideRun.exitCode, 0) << overrideRun.stderrText;
    EXPECT_EQ(overrideRun.stdoutText, "100\n");
    EXPECT_EQ(readBytes(appDir / "stria.toml"), appToml);
    EXPECT_EQ(readBytes(lockPath), lockText1);

    // Reject invalid `--override` arguments cleanly.
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--override", "badformat", appDir.string()}).exitCode, 0);
    EXPECT_NE(
        StriaTest::runCommand({STRIA_BIN_PATH, "check", "--override", "=" + alphaAltDir.string(), appDir.string()})
            .exitCode,
        0);
    EXPECT_NE(StriaTest::runCommand({STRIA_BIN_PATH, "check", "--override",
                                     "alpha=" + (guard.path() / "does_not_exist").string(), appDir.string()})
                  .exitCode,
              0);

    // 5. `--offline` rejects an extra stale package entry in `stria.lock`.
    const std::string staleLock = lockText1
        + "\n[[package]]\nname = \"stale\"\nsource = \"path:../stale\"\ndigest = "
          "\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n";
    ASSERT_TRUE(StriaTest::writeTextFile(lockPath, staleLock));
    const auto staleCheck = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appDir.string()});
    EXPECT_NE(staleCheck.exitCode, 0);
    EXPECT_NE(staleCheck.stderrText.find("stale"), std::string::npos) << staleCheck.stderrText;
    ASSERT_TRUE(StriaTest::writeTextFile(lockPath, lockText1));

    // 6. Tampering with a dependency source causes `--offline` digest mismatch failure.
    ASSERT_TRUE(StriaTest::writeTextFile(alphaDir / "src" / "lib.stria", R"(module lib

pub fn value() -> i32 {
    999
}
)"));
    const auto tamperedCheck = StriaTest::runCommand({STRIA_BIN_PATH, "check", "--offline", appDir.string()});
    EXPECT_NE(tamperedCheck.exitCode, 0);
    EXPECT_NE(tamperedCheck.stderrText.find("mismatch"), std::string::npos) << tamperedCheck.stderrText;

    const auto tamperedLock = StriaTest::runCommand({STRIA_BIN_PATH, "lock", "--offline", appDir.string()});
    EXPECT_NE(tamperedLock.exitCode, 0);
    EXPECT_NE(tamperedLock.stderrText.find("mismatch"), std::string::npos) << tamperedLock.stderrText;
}

TEST(CliToolingTest, LockfileParserValidationAndSymlinkSkipping)
{
    const auto root = StriaTest::makeUniqueTempDir("stria_lock_edge");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    // `parseLockfile` rejects duplicate keys and invalid digests.
    const std::string validDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    EXPECT_FALSE(Stria::parseLockfile("version = 1\nversion = 1\n").has_value());
    EXPECT_FALSE(Stria::parseLockfile("version = 1\n[[package]]\nname = \"a\"\nname = \"b\"\nsource = \"path:a\"\n"
                                      "digest = \""
                                      + validDigest + "\"\n")
                     .has_value());
    EXPECT_FALSE(Stria::parseLockfile("version = 1\n[[package]]\nname = \"a\"\nsource = \"path:a\"\n"
                                      "source = \"path:b\"\ndigest = \""
                                      + validDigest + "\"\n")
                     .has_value());
    EXPECT_FALSE(Stria::parseLockfile("version = 1\n[[package]]\nname = \"a\"\nsource = \"path:a\"\n"
                                      "digest = \""
                                      + validDigest + "\"\ndigest = \"" + validDigest + "\"\n")
                     .has_value());
    EXPECT_FALSE(
        Stria::parseLockfile("version = 1\n[[package]]\nname = \"a\"\nsource = \"path:a\"\ndigest = \"sha256:XYZ\"\n")
            .has_value());
    EXPECT_FALSE(
        Stria::parseLockfile("version = 1\n[[package]]\nname = \"a\"\nsource = \"path:a\"\n"
                             "digest = \"sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\"\n")
            .has_value());

    // `computeDependencyDigest` skips symlinks inside a dependency directory.
    const auto depDir = guard.path() / "dep";
    const auto externalFile = guard.path() / "outside.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(depDir / "stria.toml", "[package]\nname = \"dep\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(depDir / "src" / "lib.stria", "module lib\npub fn f() -> i32 { 1 }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(externalFile, "module outside\npub fn secret() -> i32 { 7 }\n"));

    const auto digestBefore = Stria::computeDependencyDigest(depDir);
    ASSERT_TRUE(digestBefore.has_value()) << digestBefore.error().message;

    std::error_code symEc;
    std::filesystem::create_symlink(externalFile, depDir / "src" / "linked.stria", symEc);
    if (!symEc) {
        const auto digestAfter = Stria::computeDependencyDigest(depDir);
        ASSERT_TRUE(digestAfter.has_value()) << digestAfter.error().message;
        EXPECT_EQ(*digestAfter, *digestBefore);
    }
}

TEST(CliToolingTest, SymbolsEmitLineDirectivesAndDwarfDebugSections)
{
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_symbols_test");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    const auto srcFile = guard.path() / "dwarf_sample.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcFile, R"(module dwarf_sample

fn compute(x: i32) -> i32 {
    let doubled: i32 = x * 2
    let bumped: i32 = doubled + 5
    bumped
}

fn main() -> i32 {
    let res: i32 = compute(18)
    io.println(res)
    0
}

test "compute works" {
    assert(compute(10) == 25)
}
)"));

    // Without `--symbols`, emit-c produces no `#line` directives.
    const auto plainEmit = StriaTest::runCommand({STRIA_BIN_PATH, "emit-c", srcFile.string()});
    ASSERT_EQ(plainEmit.exitCode, 0) << plainEmit.stderrText;
    EXPECT_EQ(plainEmit.stdoutText.find("#line "), std::string::npos);

    // With `--symbols`, emit-c emits `#line` directives referencing `dwarf_sample.stria`.
    const auto symEmit = StriaTest::runCommand({STRIA_BIN_PATH, "emit-c", "--symbols", srcFile.string()});
    ASSERT_EQ(symEmit.exitCode, 0) << symEmit.stderrText;
    EXPECT_NE(symEmit.stdoutText.find("#line 3 \""), std::string::npos) << symEmit.stdoutText;
    EXPECT_NE(symEmit.stdoutText.find("dwarf_sample.stria\""), std::string::npos) << symEmit.stdoutText;

    // `stria build --symbols` embeds DWARF `.debug_info` and `.debug_line` with `.stria` source filename.
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto outBin = guard.path() / ("dwarf_sample_" + cc);
        const auto buildRes = StriaTest::runCommand(
            {STRIA_BIN_PATH, "build", "--symbols", "--cc", cc, srcFile.string(), "-o", outBin.string()});
        EXPECT_EQ(buildRes.exitCode, 0) << cc << ": " << buildRes.stderrText;
        if (buildRes.exitCode != 0) {
            continue;
        }

        const auto execRes = StriaTest::runCommand({outBin.string()});
        EXPECT_EQ(execRes.exitCode, 0) << cc;
        EXPECT_EQ(execRes.stdoutText, "41\n") << cc;

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__) || defined(__LP64__))
        const ElfDebugInspection elf = inspectElf64Debug(outBin, "dwarf_sample.stria");
        EXPECT_TRUE(elf.isValidElf64) << cc;
        EXPECT_TRUE(elf.hasDebugInfo) << cc;
        EXPECT_TRUE(elf.hasDebugLine) << cc;
        EXPECT_TRUE(elf.debugSectionsContainNeedle) << cc;

        if (StriaTest::hasExecutableInPath("readelf")) {
            const auto reRes = StriaTest::runCommand({"readelf", "--debug-dump=decodedline", outBin.string()});
            EXPECT_EQ(reRes.exitCode, 0) << cc << ": " << reRes.stderrText;
            EXPECT_NE(reRes.stdoutText.find("dwarf_sample.stria"), std::string::npos) << cc << ": " << reRes.stdoutText;
        }
#endif
    }

    // `stria run --symbols` and `stria test --symbols` also succeed.
    const auto runSym = StriaTest::runCommand({STRIA_BIN_PATH, "run", "--symbols", srcFile.string()});
    EXPECT_EQ(runSym.exitCode, 0) << runSym.stderrText;
    EXPECT_EQ(runSym.stdoutText, "41\n");

    const auto testSym = StriaTest::runCommand({STRIA_BIN_PATH, "test", "--symbols", srcFile.string()});
    EXPECT_EQ(testSym.exitCode, 0) << testSym.stderrText;
}

TEST(CliToolingTest, LspUriFramingLifecycleAndEdgeCasesUnit)
{
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    auto decoded = Stria::decodeFileUri("file:///tmp/my%20dir/test%2Bfile.stria");
    ASSERT_TRUE(decoded.has_value()) << decoded.error();
    EXPECT_EQ(decoded->string(), "/tmp/my dir/test+file.stria");

    auto localhostDecoded = Stria::decodeFileUri("file://localhost/tmp/foo.stria");
    ASSERT_TRUE(localhostDecoded.has_value());
    EXPECT_EQ(localhostDecoded->string(), "/tmp/foo.stria");

    EXPECT_FALSE(Stria::decodeFileUri("http://example.com/foo.stria").has_value());
    EXPECT_FALSE(Stria::decodeFileUri("file:///tmp/bad%00.stria").has_value());

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_edge");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const std::string docUri = Stria::encodeFileUri(guard.path() / "edge.stria");
    const std::string parseErrUri = Stria::encodeFileUri(guard.path() / "broken.stria");
    const std::string noNlUri = Stria::encodeFileUri(guard.path() / "nonl.stria");

    auto makeJsonStr = [](std::string_view s) {
        std::string out;
        Stria::appendJsonString(out, s);
        return out;
    };

    // Exercises:
    // - Pre-initialize request -> -32002, pre-initialize notification silently dropped
    // - LF-only header framing (\n\n)
    // - Duplicate initialize -> -32600
    // - Invalid URI -> -32602
    // - PatternPath enum variant hover/def (no misindexing of locals)
    // - UTF-16 surrogate pair (`😀`, 2 UTF-16 units) before identifier on same line
    // - Parse-error file still yields documentSymbol and completion AST fallbacks
    // - Formatting a buffer with no trailing newline
    // - Post-shutdown requests (`initialize`, `shutdown`, `hover`) -> -32600, notifications dropped
    const std::string edgeSource =
        "module edge\n"
        "enum Color { Red, Green }\n"
        "fn classify(c: Color) -> i32 {\n"
        "    match c {\n"
        "        Color.Red => 1,\n"
        "        Color.Green => 2,\n"
        "    }\n"
        "}\n"
        "fn pick(tag: str, val: i32) -> i32 {\n"
        "    val\n"
        "}\n"
        "fn main() -> i32 {\n"
        "    pick(\"😀\", classify(Color.Red))\n"
        "}\n";
    // Line 12 UTF-16 positions:
    // `    pick("` = 10 units (0..9), `😀` = 2 units (10..11), `", ` = 3 units (12..14), `classify` starts at 15.

    const std::string syntaxBrokenSource =
        "module broken\n"
        "fn valid_top() -> i32 { 1 }\n"
        "fn bad_fn( {\n";

    const std::string noTrailingNlSource = "module nonl\nfn f() -> i32 {\n  1\n}";

    auto lfFrame = [](std::string_view body) {
        return "Content-Length: " + std::to_string(body.size()) + "\n\n" + std::string(body);
    };

    std::string input;
    // 1. Pre-initialize notification (dropped) + request (-32002).
    input += lfFrame(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"languageId":"stria","version":1,"text":"module x\n"}}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":1,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":0,"character":0}}})");
    // 2. initialize (id=2) + duplicate initialize (id=3 -> -32600).
    input += lfFrame(R"({"jsonrpc":"2.0","id":2,"method":"initialize","params":{}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":3,"method":"initialize","params":{}})");
    // 3. Invalid non-file URI request (id=4 -> -32602).
    input += lfFrame(
        R"({"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{"textDocument":{"uri":"untitled:foo"},"position":{"line":0,"character":0}}})");
    // 4. Open edgeSource (PatternPath enum variant + UTF-16 surrogate pair).
    input += lfFrame(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(edgeSource)
                     + R"(}}})");
    // Hover on `Color.Red` pattern at line 4, char 14 (id=5).
    input += lfFrame(R"({"jsonrpc":"2.0","id":5,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":4,"character":14}}})");
    // Definition on `Color.Red` pattern at line 4, char 14 (id=6 -> line 1).
    input += lfFrame(R"({"jsonrpc":"2.0","id":6,"method":"textDocument/definition","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":4,"character":14}}})");
    // Hover on `classify` after UTF-16 surrogate pair at line 12, char 16 (id=7).
    input += lfFrame(R"({"jsonrpc":"2.0","id":7,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":12,"character":16}}})");
    // 5. Open syntax-broken source and test documentSymbol (id=8) and completion (id=9) AST fallbacks.
    input += lfFrame(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(parseErrUri) + R"(,"languageId":"stria","version":1,"text":)"
                     + makeJsonStr(syntaxBrokenSource) + R"(}}})");
    input +=
        lfFrame(R"({"jsonrpc":"2.0","id":8,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":)"
                + makeJsonStr(parseErrUri) + R"(}}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":9,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(parseErrUri) + R"(},"position":{"line":1,"character":0}}})");
    // 6. Open buffer without trailing newline and format it (id=10).
    input += lfFrame(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(noNlUri) + R"(,"languageId":"stria","version":1,"text":)"
                     + makeJsonStr(noTrailingNlSource) + R"(}}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":)"
                     + makeJsonStr(noNlUri) + R"(},"options":{"tabSize":4,"insertSpaces":true}}})");
    // 7. shutdown (id=11), then post-shutdown notification (dropped), post-shutdown initialize (id=12 -> -32600),
    //    post-shutdown shutdown (id=13 -> -32600), then exit (0).
    input += lfFrame(R"({"jsonrpc":"2.0","id":11,"method":"shutdown"})");
    input += lfFrame(R"({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(}}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":12,"method":"initialize","params":{}})");
    input += lfFrame(R"({"jsonrpc":"2.0","id":13,"method":"shutdown"})");
    input += lfFrame(R"({"jsonrpc":"2.0","method":"exit"})");

    std::istringstream iss(input);
    std::ostringstream oss;
    const int rc = Stria::runLspServer(iss, oss);
    EXPECT_EQ(rc, 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    // Expect 3 publishDiagnostics notifications from post-initialize didOpen calls.
    // The server drops pre-init and post-shutdown notifications.
    size_t diagCount = 0;
    for (const auto& m : msgs) {
        const JsonValue* meth = findPath(&m, {"method"});
        if (meth != nullptr && meth->kind == JsonValue::Kind::String
            && meth->strVal == "textDocument/publishDiagnostics") {
            ++diagCount;
        }
    }
    EXPECT_EQ(diagCount, 3U);

    const JsonValue* preInitErr = findPath(findResponseById(msgs, 1), {"error", "code"});
    ASSERT_NE(preInitErr, nullptr);
    EXPECT_EQ(preInitErr->intVal, -32002);

    ASSERT_NE(findPath(findResponseById(msgs, 2), {"result", "capabilities"}), nullptr);

    const JsonValue* dupInitErr = findPath(findResponseById(msgs, 3), {"error", "code"});
    ASSERT_NE(dupInitErr, nullptr);
    EXPECT_EQ(dupInitErr->intVal, -32600);

    const JsonValue* badUriErr = findPath(findResponseById(msgs, 4), {"error", "code"});
    ASSERT_NE(badUriErr, nullptr);
    EXPECT_EQ(badUriErr->intVal, -32602);

    const JsonValue* patHover = findPath(findResponseById(msgs, 5), {"result", "contents", "value"});
    ASSERT_NE(patHover, nullptr);
    EXPECT_NE(patHover->strVal.find("Color"), std::string::npos) << patHover->strVal;

    const JsonValue* patDefLine = findPath(findResponseById(msgs, 6), {"result", "range", "start", "line"});
    ASSERT_NE(patDefLine, nullptr);
    EXPECT_EQ(patDefLine->intVal, 1);

    const JsonValue* utf16Hover = findPath(findResponseById(msgs, 7), {"result", "contents", "value"});
    ASSERT_NE(utf16Hover, nullptr);
    EXPECT_NE(utf16Hover->strVal.find("fn classify(c: Color) -> i32"), std::string::npos) << utf16Hover->strVal;

    const JsonValue* brokenSyms = findPath(findResponseById(msgs, 8), {"result"});
    ASSERT_NE(brokenSyms, nullptr);
    ASSERT_EQ(brokenSyms->kind, JsonValue::Kind::Array);
    bool foundValidTopSym = false;
    for (const auto& sym : brokenSyms->arrVal) {
        const JsonValue* nm = findPath(&sym, {"name"});
        if (nm != nullptr && nm->kind == JsonValue::Kind::String && nm->strVal == "valid_top") {
            foundValidTopSym = true;
        }
    }
    EXPECT_TRUE(foundValidTopSym);

    const JsonValue* brokenComp = findPath(findResponseById(msgs, 9), {"result", "items"});
    ASSERT_NE(brokenComp, nullptr);
    ASSERT_EQ(brokenComp->kind, JsonValue::Kind::Array);
    bool foundValidTopComp = false;
    for (const auto& item : brokenComp->arrVal) {
        const JsonValue* lbl = findPath(&item, {"label"});
        if (lbl != nullptr && lbl->kind == JsonValue::Kind::String && lbl->strVal == "valid_top") {
            foundValidTopComp = true;
        }
    }
    EXPECT_TRUE(foundValidTopComp);

    const JsonValue* fmtEdits = findPath(findResponseById(msgs, 10), {"result"});
    ASSERT_NE(fmtEdits, nullptr);
    ASSERT_EQ(fmtEdits->kind, JsonValue::Kind::Array);
    ASSERT_EQ(fmtEdits->arrVal.size(), 1U);
    const JsonValue* fmtEndLine = findPath(&fmtEdits->arrVal[0], {"range", "end", "line"});
    const JsonValue* fmtEndChar = findPath(&fmtEdits->arrVal[0], {"range", "end", "character"});
    const JsonValue* fmtNewText = findPath(&fmtEdits->arrVal[0], {"newText"});
    ASSERT_NE(fmtEndLine, nullptr);
    ASSERT_NE(fmtEndChar, nullptr);
    ASSERT_NE(fmtNewText, nullptr);
    EXPECT_EQ(fmtEndLine->intVal, 3);
    EXPECT_EQ(fmtEndChar->intVal, 1);
    EXPECT_TRUE(fmtNewText->strVal.ends_with("    1\n}\n")) << fmtNewText->strVal;

    const JsonValue* shutRes = findPath(findResponseById(msgs, 11), {"result"});
    ASSERT_NE(shutRes, nullptr);
    EXPECT_EQ(shutRes->kind, JsonValue::Kind::Null);

    const JsonValue* postShutInitErr = findPath(findResponseById(msgs, 12), {"error", "code"});
    ASSERT_NE(postShutInitErr, nullptr);
    EXPECT_EQ(postShutInitErr->intVal, -32600);

    const JsonValue* postShutShutErr = findPath(findResponseById(msgs, 13), {"error", "code"});
    ASSERT_NE(postShutShutErr, nullptr);
    EXPECT_EQ(postShutShutErr->intVal, -32600);
}

TEST(CliToolingTest, LspEndToEndOverPipes)
{
#if !(defined(__unix__) || defined(__APPLE__))
    GTEST_SKIP() << "POSIX pipes are required for end-to-end LSP subprocess test";
#else
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetCacheEnv("STRIA_CACHE_DIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_test");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto xdgCache = guard.path() / "xdg_cache";
    const ScopedSetEnv setXdg("XDG_CACHE_HOME", xdgCache.string());

    // Create a two-module folder so completion and definition exercise imported modules.
    const auto helperFile = guard.path() / "helper.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(helperFile, R"(module helper

pub fn triple(n: i32) -> i32 {
    n * 3
}
)"));

    const auto docFile = guard.path() / "main.stria";
    const std::string docUri = Stria::encodeFileUri(docFile);

    const std::string brokenSource =
        "module main\n"
        "\n"
        "fn add(a: i32, b: i32) -> i32 {\n"
        "    a + b\n"
        "}\n"
        "\n"
        "fn main() -> i32 {\n"
        "    let bad: i32 = true\n"
        "    bad\n"
        "}\n";

    // Line-numbered layout for exact 0-based LSP positions:
    // 0: module main
    // 1: (empty)
    // 2: import helper
    // 3: (empty)
    // 4: pub const LIMIT: i32 = 10
    // 5: (empty)
    // 6: struct Point {
    // 7:     x: i32,
    // 8:     y: i32,
    // 9: }
    // 10: (empty)
    // 11: enum Color {
    // 12:     Red,
    // 13:     Green,
    // 14: }
    // 15: (empty)
    // 16: table Units {
    // 17:     hp: i32,
    // 18: }
    // 19: (empty)
    // 20: fn add(a: i32, b: i32) -> i32 {
    // 21:   a + b
    // 22: }
    // 23: (empty)
    // 24: fn main() -> i32 {
    // 25:     let p: Point = Point.{ x: 1, y: 2 }
    // 26:     let s: i32 = add(p.x, helper.triple(LIMIT))
    // 27:     s
    // 28: }
    // 29: (empty)
    // 30: test "basic" {
    // 31:     assert(add(1, 2) == 3)
    // 32: }
    const std::string fixedUnformattedSource =
        "module main\n"
        "\n"
        "import helper\n"
        "\n"
        "pub const LIMIT: i32 = 10\n"
        "\n"
        "struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "\n"
        "enum Color {\n"
        "    Red,\n"
        "    Green,\n"
        "}\n"
        "\n"
        "table Units {\n"
        "    hp: i32,\n"
        "}\n"
        "\n"
        "fn add(a: i32, b: i32) -> i32 {\n"
        "  a + b\n"
        "}\n"
        "\n"
        "fn main() -> i32 {\n"
        "    let p: Point = Point.{ x: 1, y: 2 }\n"
        "    let s: i32 = add(p.x, helper.triple(LIMIT))\n"
        "    s\n"
        "}\n"
        "\n"
        "test \"basic\" {\n"
        "    assert(add(1, 2) == 3)\n"
        "}\n";

    auto makeJsonStr = [](std::string_view s) {
        std::string out;
        Stria::appendJsonString(out, s);
        return out;
    };

    std::string wire;
    wire += frameLsp(
        R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"processId":null,"rootUri":null,"capabilities":{}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"initialized","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":999}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"custom/ignoredNotification","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(brokenSource)
                     + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"version":2},"contentChanges":[{"text":)"
                     + makeJsonStr(fixedUnformattedSource) + R"(}]}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":26,"character":18}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":3,"method":"textDocument/definition","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":26,"character":18}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":4,"method":"textDocument/definition","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":26,"character":35}}})");
    wire +=
        frameLsp(R"({"jsonrpc":"2.0","id":5,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":)"
                 + makeJsonStr(docUri) + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":6,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":27,"character":4}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":7,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"position":{"line":26,"character":35}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":8,"method":"textDocument/formatting","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"options":{"tabSize":4,"insertSpaces":true}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":9,"method":"textDocument/nonexistentFeature","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":10,"method":"shutdown"})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");

    const auto proc = runWithStdin({STRIA_BIN_PATH, "lsp"}, wire);
    EXPECT_EQ(proc.exitCode, 0) << proc.stderrText;
    EXPECT_TRUE(proc.stderrText.empty()) << proc.stderrText;

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(proc.stdoutText, msgs, decodeErr)) << decodeErr;

    // Verify initialize response (id=1).
    const JsonValue* initResp = findResponseById(msgs, 1);
    const JsonValue* syncOpenClose = findPath(initResp, {"result", "capabilities", "textDocumentSync", "openClose"});
    const JsonValue* syncChange = findPath(initResp, {"result", "capabilities", "textDocumentSync", "change"});
    const JsonValue* syncSaveIncludeText =
        findPath(initResp, {"result", "capabilities", "textDocumentSync", "save", "includeText"});
    const JsonValue* hoverCap = findPath(initResp, {"result", "capabilities", "hoverProvider"});
    const JsonValue* defCap = findPath(initResp, {"result", "capabilities", "definitionProvider"});
    const JsonValue* symCap = findPath(initResp, {"result", "capabilities", "documentSymbolProvider"});
    const JsonValue* compCap = findPath(initResp, {"result", "capabilities", "completionProvider"});
    const JsonValue* fmtCap = findPath(initResp, {"result", "capabilities", "documentFormattingProvider"});
    ASSERT_NE(syncOpenClose, nullptr);
    ASSERT_NE(syncChange, nullptr);
    ASSERT_NE(syncSaveIncludeText, nullptr);
    ASSERT_NE(hoverCap, nullptr);
    ASSERT_NE(defCap, nullptr);
    ASSERT_NE(symCap, nullptr);
    ASSERT_NE(compCap, nullptr);
    ASSERT_NE(fmtCap, nullptr);
    EXPECT_TRUE(syncOpenClose->boolVal);
    EXPECT_EQ(syncChange->intVal, 1);
    EXPECT_TRUE(syncSaveIncludeText->boolVal);
    EXPECT_TRUE(hoverCap->boolVal);
    EXPECT_TRUE(defCap->boolVal);
    EXPECT_TRUE(symCap->boolVal);
    EXPECT_TRUE(fmtCap->boolVal);

    // Collect publishDiagnostics notifications: [0] didOpen (error), [1] didChange (empty), [2] didClose (empty).
    std::vector<const JsonValue*> diagNotifs;
    for (const auto& m : msgs) {
        const JsonValue* meth = findPath(&m, {"method"});
        if (meth != nullptr && meth->kind == JsonValue::Kind::String
            && meth->strVal == "textDocument/publishDiagnostics") {
            diagNotifs.push_back(&m);
        }
    }
    ASSERT_EQ(diagNotifs.size(), 3U);

    const JsonValue* openDiags = findPath(diagNotifs[0], {"params", "diagnostics"});
    ASSERT_NE(openDiags, nullptr);
    ASSERT_EQ(openDiags->kind, JsonValue::Kind::Array);
    ASSERT_FALSE(openDiags->arrVal.empty());
    const JsonValue* diagSev = findPath(&openDiags->arrVal[0], {"severity"});
    const JsonValue* diagLine = findPath(&openDiags->arrVal[0], {"range", "start", "line"});
    const JsonValue* diagCode = findPath(&openDiags->arrVal[0], {"code"});
    ASSERT_NE(diagSev, nullptr);
    ASSERT_NE(diagLine, nullptr);
    ASSERT_NE(diagCode, nullptr);
    EXPECT_EQ(diagSev->intVal, 1);
    EXPECT_EQ(diagLine->intVal, 7);

    const JsonValue* fixedDiags = findPath(diagNotifs[1], {"params", "diagnostics"});
    ASSERT_NE(fixedDiags, nullptr);
    EXPECT_TRUE(fixedDiags->arrVal.empty());

    const JsonValue* closeDiags = findPath(diagNotifs[2], {"params", "diagnostics"});
    ASSERT_NE(closeDiags, nullptr);
    EXPECT_TRUE(closeDiags->arrVal.empty());

    // Verify hover (id=2).
    const JsonValue* hoverVal = findPath(findResponseById(msgs, 2), {"result", "contents", "value"});
    ASSERT_NE(hoverVal, nullptr);
    EXPECT_NE(hoverVal->strVal.find("fn add(a: i32, b: i32) -> i32"), std::string::npos) << hoverVal->strVal;

    // Verify local definition (id=3 -> line 20).
    const JsonValue* defUriVal = findPath(findResponseById(msgs, 3), {"result", "uri"});
    const JsonValue* defLineVal = findPath(findResponseById(msgs, 3), {"result", "range", "start", "line"});
    ASSERT_NE(defUriVal, nullptr);
    ASSERT_NE(defLineVal, nullptr);
    EXPECT_EQ(defUriVal->strVal, docUri);
    EXPECT_EQ(defLineVal->intVal, 20);

    // Verify cross-module definition (id=4 -> helper.stria line 2).
    const JsonValue* xdefUriVal = findPath(findResponseById(msgs, 4), {"result", "uri"});
    const JsonValue* xdefLineVal = findPath(findResponseById(msgs, 4), {"result", "range", "start", "line"});
    ASSERT_NE(xdefUriVal, nullptr);
    ASSERT_NE(xdefLineVal, nullptr);
    EXPECT_EQ(xdefUriVal->strVal, Stria::encodeFileUri(helperFile));
    EXPECT_EQ(xdefLineVal->intVal, 2);

    // Verify documentSymbol (id=5) includes const, struct, enum, table, fns, and test.
    const JsonValue* symArr = findPath(findResponseById(msgs, 5), {"result"});
    ASSERT_NE(symArr, nullptr);
    ASSERT_EQ(symArr->kind, JsonValue::Kind::Array);
    std::vector<std::string> symNames;
    for (const auto& s : symArr->arrVal) {
        if (const JsonValue* n = findPath(&s, {"name"}); n != nullptr && n->kind == JsonValue::Kind::String) {
            symNames.push_back(n->strVal);
        }
    }
    auto hasSym = [&](std::string_view expected) {
        return std::find(symNames.begin(), symNames.end(), expected) != symNames.end();
    };
    EXPECT_TRUE(hasSym("LIMIT"));
    EXPECT_TRUE(hasSym("Point"));
    EXPECT_TRUE(hasSym("Color"));
    EXPECT_TRUE(hasSym("Units"));
    EXPECT_TRUE(hasSym("add"));
    EXPECT_TRUE(hasSym("main"));
    EXPECT_TRUE(hasSym("test \"basic\""));

    // Verify general completion (id=6) contains keywords, in-scope items, and no leaked locals from `add`.
    const JsonValue* compItems = findPath(findResponseById(msgs, 6), {"result", "items"});
    ASSERT_NE(compItems, nullptr);
    ASSERT_EQ(compItems->kind, JsonValue::Kind::Array);
    auto hasLabel = [](const JsonValue& arr, std::string_view label) {
        for (const auto& item : arr.arrVal) {
            if (const JsonValue* l = findPath(&item, {"label"});
                l != nullptr && l->kind == JsonValue::Kind::String && l->strVal == label) {
                return true;
            }
        }
        return false;
    };
    EXPECT_TRUE(hasLabel(*compItems, "fn"));
    EXPECT_TRUE(hasLabel(*compItems, "add"));
    EXPECT_TRUE(hasLabel(*compItems, "Point"));
    EXPECT_TRUE(hasLabel(*compItems, "helper"));
    EXPECT_TRUE(hasLabel(*compItems, "p"));
    EXPECT_FALSE(hasLabel(*compItems, "a"));

    // Verify module dot completion (id=7) contains `triple`.
    const JsonValue* dotItems = findPath(findResponseById(msgs, 7), {"result", "items"});
    ASSERT_NE(dotItems, nullptr);
    ASSERT_EQ(dotItems->kind, JsonValue::Kind::Array);
    EXPECT_TRUE(hasLabel(*dotItems, "triple"));

    // Verify formatting (id=8) returns one full-document TextEdit fixing 2-space indent to 4 spaces.
    const JsonValue* fmtEdits = findPath(findResponseById(msgs, 8), {"result"});
    ASSERT_NE(fmtEdits, nullptr);
    ASSERT_EQ(fmtEdits->kind, JsonValue::Kind::Array);
    ASSERT_EQ(fmtEdits->arrVal.size(), 1U);
    const JsonValue* fmtText = findPath(&fmtEdits->arrVal[0], {"newText"});
    ASSERT_NE(fmtText, nullptr);
    EXPECT_NE(fmtText->strVal.find("    a + b\n"), std::string::npos);

    // Verify unknown method (id=9) returns -32601.
    const JsonValue* unkCode = findPath(findResponseById(msgs, 9), {"error", "code"});
    ASSERT_NE(unkCode, nullptr);
    EXPECT_EQ(unkCode->intVal, -32601);

    // Verify shutdown (id=10) returns null.
    const JsonValue* shutRes = findPath(findResponseById(msgs, 10), {"result"});
    ASSERT_NE(shutRes, nullptr);
    EXPECT_EQ(shutRes->kind, JsonValue::Kind::Null);

    // Verify `exit` without prior `shutdown` returns exit code 1.
    const std::string abruptWire = frameLsp(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})")
        + frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");
    const auto abruptProc = runWithStdin({STRIA_BIN_PATH, "lsp"}, abruptWire);
    EXPECT_EQ(abruptProc.exitCode, 1) << abruptProc.stderrText;
#endif
}

TEST(CliToolingTest, FormatterMultiOpenerLogicContinuationAndLspParity)
{
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");

    // 1. Multiple openers on one line add one indent step, while distinct lines add one step each.
    const std::string multiOpenerInput =
        "module fmt_multi\n"
        "\n"
        "fn demo(inout v: Vec[Item], x: i32) -> i32 {\n"
        "  Vec.push(inout v, Item.{\n"
        "          a: x,\n"
        "      b: 1,\n"
        "  })\n"
        "  let _ = (do_work() catch |e| {\n"
        "      match e {\n"
        "          .Err => {\n"
        "              log(e)\n"
        "          }\n"
        "          _ => {},\n"
        "      }\n"
        "  })\n"
        "  foo(\n"
        "  bar(\n"
        "      1,\n"
        "  ),\n"
        "  )\n"
        "  0\n"
        "}\n";

    const std::string multiOpenerExpected =
        "module fmt_multi\n"
        "\n"
        "fn demo(inout v: Vec[Item], x: i32) -> i32 {\n"
        "    Vec.push(inout v, Item.{\n"
        "        a: x,\n"
        "        b: 1,\n"
        "    })\n"
        "    let _ = (do_work() catch |e| {\n"
        "        match e {\n"
        "            .Err => {\n"
        "                log(e)\n"
        "            }\n"
        "            _ => {},\n"
        "        }\n"
        "    })\n"
        "    foo(\n"
        "        bar(\n"
        "            1,\n"
        "        ),\n"
        "    )\n"
        "    0\n"
        "}\n";

    std::string formatted;
    std::string err;
    ASSERT_TRUE(Stria::formatStriaSource(multiOpenerInput, formatted, err)) << err;
    EXPECT_EQ(formatted, multiOpenerExpected);

    std::string formattedAgain;
    ASSERT_TRUE(Stria::formatStriaSource(formatted, formattedAgain, err)) << err;
    EXPECT_EQ(formattedAgain, multiOpenerExpected);

    // 2. Trailing `and` / `or` indents continuation lines by one step (including chained continuations
    //    and intervening comments) and returns to base indent on the following statement.
    const std::string logicInput =
        "module fmt_logic\n"
        "\n"
        "fn check(a: bool, b: bool, c: bool, d: bool) -> bool {\n"
        "  let ok = a and\n"
        "  b\n"
        "  let also = a or\n"
        "      // explain middle term\n"
        "  b or\n"
        "          c\n"
        "  if a and\n"
        "  b and\n"
        "      c or\n"
        "  d {\n"
        "  return ok and also\n"
        "  }\n"
        "  false\n"
        "}\n";

    const std::string logicExpected =
        "module fmt_logic\n"
        "\n"
        "fn check(a: bool, b: bool, c: bool, d: bool) -> bool {\n"
        "    let ok = a and\n"
        "        b\n"
        "    let also = a or\n"
        "        // explain middle term\n"
        "        b or\n"
        "        c\n"
        "    if a and\n"
        "        b and\n"
        "        c or\n"
        "        d {\n"
        "        return ok and also\n"
        "    }\n"
        "    false\n"
        "}\n";

    ASSERT_TRUE(Stria::formatStriaSource(logicInput, formatted, err)) << err;
    EXPECT_EQ(formatted, logicExpected);

    ASSERT_TRUE(Stria::formatStriaSource(formatted, formattedAgain, err)) << err;
    EXPECT_EQ(formattedAgain, logicExpected);

    // 3. An opener with trailing `and` or `or` adds one indent step.
    //    Also cover close-reopen lines, blank lines in chains, leading closers after `and`, and extra closers.
    const std::string edgeInput =
        "module fmt_edge\n"
        "\n"
        "fn edge(a: bool, b: bool, c: bool) -> bool {\n"
        "  assert(a and\n"
        "  b and\n"
        "          c)\n"
        "  if (a and\n"
        "  b) or\n"
        "  c {\n"
        "  return true\n"
        "  } else {\n"
        "  let keep = a and\n"
        "\n"
        "  b\n"
        "  let grouped = (\n"
        "  a and\n"
        "  )\n"
        "  return keep\n"
        "  }\n"
        "}\n"
        "  }})\n"
        "  let after = 1\n";

    const std::string edgeExpected =
        "module fmt_edge\n"
        "\n"
        "fn edge(a: bool, b: bool, c: bool) -> bool {\n"
        "    assert(a and\n"
        "        b and\n"
        "        c)\n"
        "    if (a and\n"
        "        b) or\n"
        "        c {\n"
        "        return true\n"
        "    } else {\n"
        "        let keep = a and\n"
        "\n"
        "            b\n"
        "        let grouped = (\n"
        "            a and\n"
        "        )\n"
        "        return keep\n"
        "    }\n"
        "}\n"
        "}})\n"
        "let after = 1\n";

    ASSERT_TRUE(Stria::formatStriaSource(edgeInput, formatted, err)) << err;
    EXPECT_EQ(formatted, edgeExpected);

    ASSERT_TRUE(Stria::formatStriaSource(formatted, formattedAgain, err)) << err;
    EXPECT_EQ(formattedAgain, edgeExpected);

    // 4. `stria lsp` textDocument/formatting matches `formatStriaSource` and is idempotent.
    const auto root = StriaTest::makeUniqueTempDir("stria_lsp_fmt_indent");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);
    const std::string docUri = Stria::encodeFileUri(guard.path() / "indent.stria");

    const std::string lspInput =
        "module lsp_fmt\n"
        "\n"
        "fn f(a: bool, b: bool) -> bool {\n"
        "  push(Box.{\n"
        "          v: 1,\n"
        "  })\n"
        "  if a and\n"
        "  b {\n"
        "      return true\n"
        "  }\n"
        "  false\n"
        "}\n";

    const std::string lspExpected =
        "module lsp_fmt\n"
        "\n"
        "fn f(a: bool, b: bool) -> bool {\n"
        "    push(Box.{\n"
        "        v: 1,\n"
        "    })\n"
        "    if a and\n"
        "        b {\n"
        "        return true\n"
        "    }\n"
        "    false\n"
        "}\n";

    auto makeJsonStr = [](std::string_view s) {
        std::string out;
        Stria::appendJsonString(out, s);
        return out;
    };

    std::string wire;
    wire += frameLsp(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(lspInput)
                     + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"options":{"tabSize":4,"insertSpaces":true}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(,"version":2},"contentChanges":[{"text":)" + makeJsonStr(lspExpected)
                     + R"(}]}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":)"
                     + makeJsonStr(docUri) + R"(},"options":{"tabSize":4,"insertSpaces":true}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":4,"method":"shutdown"})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");

    std::istringstream iss(wire);
    std::ostringstream oss;
    EXPECT_EQ(Stria::runLspServer(iss, oss), 0);

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(oss.str(), msgs, decodeErr)) << decodeErr;

    const JsonValue* fmtEdits = findPath(findResponseById(msgs, 2), {"result"});
    ASSERT_NE(fmtEdits, nullptr);
    ASSERT_EQ(fmtEdits->kind, JsonValue::Kind::Array);
    ASSERT_EQ(fmtEdits->arrVal.size(), 1U);
    const JsonValue* fmtNewText = findPath(&fmtEdits->arrVal[0], {"newText"});
    ASSERT_NE(fmtNewText, nullptr);
    EXPECT_EQ(fmtNewText->strVal, lspExpected);

    const JsonValue* idempotentEdits = findPath(findResponseById(msgs, 3), {"result"});
    ASSERT_NE(idempotentEdits, nullptr);
    ASSERT_EQ(idempotentEdits->kind, JsonValue::Kind::Array);
    EXPECT_TRUE(idempotentEdits->arrVal.empty());
}

TEST(CliToolingTest, LspBootstrapIndexedReceiverAndStrTraitCompletions)
{
#if !(defined(__unix__) || defined(__APPLE__))
    GTEST_SKIP() << "POSIX pipe stdin test runs on POSIX hosts";
#else
    using namespace CliToolingDetail;
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto root = StriaTest::makeUniqueTempDir("stria_boot_lsp_idx");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto modelPath = guard.path() / "model.stria";
    const auto appPath = guard.path() / "app.stria";
    const auto noTraitsPath = guard.path() / "no_traits.stria";
    const auto neverCleanPath = guard.path() / "never_clean.stria";
    const std::string appUri = Stria::encodeFileUri(appPath);
    const std::string noTraitsUri = Stria::encodeFileUri(noTraitsPath);
    const std::string neverCleanUri = Stria::encodeFileUri(neverCleanPath);

    const std::string modelSrc =
        "module model\n"
        "\n"
        "pub struct StructInfo {\n"
        "    name: u32,\n"
        "    is_pub: bool,\n"
        "}\n"
        "\n"
        "pub struct TypePool {\n"
        "    structs: Vec[StructInfo],\n"
        "}\n"
        "\n"
        "pub struct SemaResult {\n"
        "    types: TypePool,\n"
        "    fn_count: usize,\n"
        "}\n"
        "\n"
        "pub struct Checker {\n"
        "    out: Vec[SemaResult],\n"
        "}\n";

    // Include a same-named local SemaResult, a struct with a `col` field, and nested tables.
    const std::string cleanAppSrc =
        "module app\n"
        "\n"
        "import model\n"
        "import std/traits as traits\n"
        "\n"
        "struct SemaResult {\n"
        "    wrong_field: i32,\n"
        "}\n"
        "\n"
        "struct Pos {\n"
        "    line: u32,\n"
        "    offset: u32,\n"
        "}\n"
        "\n"
        "struct Cursor {\n"
        "    col: Pos,\n"
        "}\n"
        "\n"
        "table Units {\n"
        "    hp: i32,\n"
        "    speed: f32,\n"
        "}\n"
        "\n"
        "struct World {\n"
        "    entities: Units,\n"
        "}\n"
        "\n"
        "fn work(inout ck: model.Checker, arr: [model.StructInfo; 2], sl: view [model.StructInfo], pair: "
        "(Vec[model.StructInfo], i32), matrix: Vec[Vec[model.StructInfo]], world: World, slots: Vec[Units]) -> usize "
        "needs Alloc {\n"
        "    let idx: [usize; 1] = [0usize]\n"
        "    let s = \"a\"\n"
        "    let _eq = Str.eq(s, \"a\")\n"
        "    let _n = ck.out[0usize].fn_count\n"
        "    let _a = arr[idx[0usize]].name\n"
        "    let _b = sl[0usize].is_pub\n"
        "    let _c = pair.0[0usize].name\n"
        "    let _m = matrix[0usize][0usize].name\n"
        "    let _h = Table.len(world.entities) + Table.len(slots[0usize])\n"
        "    let _local_sr = SemaResult.{ wrong_field: 0 }\n"
        "    let _p = Cursor.{ col: Pos.{ line: 1u32, offset: 2u32 } }\n"
        "    _n + usize.from(_local_sr.wrong_field) + usize.from(_p.col.line) + _h\n"
        "}\n";

    const std::string noTraitsSrc =
        "module no_traits\n"
        "\n"
        "fn check_str() {\n"
        "    let s = \"a\"\n"
        "    let _n = Slice.len(s)\n"
        "}\n";

    ASSERT_TRUE(StriaTest::writeTextFile(modelPath, modelSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(appPath, cleanAppSrc));
    ASSERT_TRUE(StriaTest::writeTextFile(noTraitsPath, noTraitsSrc));

    auto findLine = [](std::string_view src, std::string_view needle) -> uint32_t {
        const size_t pos = src.find(needle);
        if (pos == std::string_view::npos) {
            return UINT32_MAX;
        }
        uint32_t line = 0;
        for (size_t i = 0; i < pos; ++i) {
            if (src[i] == '\n') {
                ++line;
            }
        }
        return line;
    };

    const std::string marker = "    _n + usize.from(_local_sr.wrong_field) + usize.from(_p.col.line) + _h\n";
    const uint32_t probeLine = findLine(cleanAppSrc, marker);
    ASSERT_NE(probeLine, UINT32_MAX);

    auto makeEdited = [&](std::string_view insertedBlock) {
        std::string out = cleanAppSrc;
        const size_t at = out.find(marker);
        EXPECT_NE(at, std::string::npos);
        if (at != std::string::npos) {
            out.replace(at, marker.size(), std::string(insertedBlock) + "\n" + marker);
        }
        return out;
    };

    struct Probe
    {
        int64_t id;
        std::string block;
    };
    const std::vector<Probe> probes = {
        {10, "    ck.out[0usize]."},
        {11, "    ck.out[0usize].types.structs[0usize]."},
        {12, "    arr[idx[0usize]]."},
        {13, "    sl[0usize]."},
        {14, "    pair.0[0usize]."},
        {15, "    unknown[0usize]."},
        {16, "    Str."},
        {17, "    s."},
        {18, "    matrix[0usize][0usize]."},
        {19, "    world.entities.col."},
        {21, "    slots[0usize].col."},
        {22, "    let cur: Cursor = Cursor.{ col: Pos.{ line: 1u32, offset: 2u32 } }\n    cur.col."},
        {23, "    let c: model.Checker = ck\n    c.out[0usize]."},
        {24, "    let vbuf: view(arr) [model.StructInfo] = Slice.as_view(arr)\n    vbuf[0usize]."},
        {25, "    arr[\n        // comment ]\n        0usize\n    ]."},
        {26, "    get_item()?."},
        {27, "    get_item()[0usize]."},
        {28, "    Pos.{ line: 1u32, offset: 2u32 }."},
        {29, "    \"abc\"."},
        {30, "    'a'."},
        {31, "    for i in 0.."},
    };

    auto makeJsonStr = [](std::string_view s) {
        std::string out;
        Stria::appendJsonString(out, s);
        return out;
    };

    std::string wire;
    wire += frameLsp(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"initialized","params":{}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(appUri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(cleanAppSrc)
                     + R"(}}})");

    int64_t ver = 2;
    for (const auto& p : probes) {
        const std::string edited = makeEdited(p.block);
        uint32_t extraLines = 0U;
        size_t lastNl = std::string::npos;
        for (size_t i = 0U; i < p.block.size(); ++i) {
            if (p.block[i] == '\n') {
                ++extraLines;
                lastNl = i;
            }
        }
        const uint32_t colChar =
            static_cast<uint32_t>((lastNl == std::string::npos) ? p.block.size() : (p.block.size() - lastNl - 1U));
        wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                         + makeJsonStr(appUri) + R"(,"version":)" + std::to_string(ver++)
                         + R"(},"contentChanges":[{"text":)" + makeJsonStr(edited) + R"(}]}})");
        wire += frameLsp(R"({"jsonrpc":"2.0","id":)" + std::to_string(p.id)
                         + R"(,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                         + makeJsonStr(appUri) + R"(},"position":{"line":)" + std::to_string(probeLine + extraLines)
                         + R"(,"character":)" + std::to_string(colChar) + R"(}}})");
    }

    // Verify `Str.` returns 0 items when `std/traits` is not imported.
    std::string noTraitsEdited = noTraitsSrc;
    const std::string ntMarker = "    let _n = Slice.len(s)\n";
    const size_t ntPos = noTraitsEdited.find(ntMarker);
    ASSERT_NE(ntPos, std::string::npos);
    noTraitsEdited.insert(ntPos + ntMarker.size(), "    Str.\n");
    const uint32_t ntLine = findLine(noTraitsEdited, "    Str.\n");
    ASSERT_NE(ntLine, UINT32_MAX);
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(noTraitsUri) + R"(,"languageId":"stria","version":1,"text":)"
                     + makeJsonStr(noTraitsSrc) + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + makeJsonStr(noTraitsUri) + R"(,"version":2},"contentChanges":[{"text":)"
                     + makeJsonStr(noTraitsEdited) + R"(}]}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":32,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(noTraitsUri) + R"(},"position":{"line":)" + std::to_string(ntLine)
                     + R"(,"character":8}}})");

    // Verify pure AST fallback on a never-clean file with a struct field named `col`.
    const std::string neverCleanSrc =
        "module never_clean\n"
        "\n"
        "struct Pos {\n"
        "    line: u32,\n"
        "    offset: u32,\n"
        "}\n"
        "\n"
        "struct Cursor {\n"
        "    col: Pos,\n"
        "}\n"
        "\n"
        "fn broken(cur: Cursor) {\n"
        "    cur.col.\n"
        "}\n";
    ASSERT_TRUE(StriaTest::writeTextFile(neverCleanPath, neverCleanSrc));
    const uint32_t ncLine = findLine(neverCleanSrc, "    cur.col.\n");
    ASSERT_NE(ncLine, UINT32_MAX);
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(neverCleanUri) + R"(,"languageId":"stria","version":1,"text":)"
                     + makeJsonStr(neverCleanSrc) + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":33,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(neverCleanUri) + R"(},"position":{"line":)" + std::to_string(ncLine)
                     + R"(,"character":12}}})");

    // Also test the real compiler/src/sema/sema.stria `ck.out[0usize].` scenario via stria-bootstrap lsp.
    const auto semaPath = std::filesystem::path(STRIA_SOURCE_DIR) / "compiler" / "src" / "sema" / "sema.stria";
    const std::string semaUri = Stria::encodeFileUri(semaPath);
    std::string semaSrc;
    {
        std::ifstream ifs(semaPath, std::ios::binary);
        ASSERT_TRUE(ifs.good());
        semaSrc.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    }
    const std::string semaMarker = "    let pn = Vec.len(ck.out[0usize].fns[fi].params)\n";
    const size_t semaPos = semaSrc.find(semaMarker);
    ASSERT_NE(semaPos, std::string::npos);
    std::string semaEdited = semaSrc;
    const std::string semaProbe = "    ck.out[0usize].";
    semaEdited.insert(semaPos + semaMarker.size(), semaProbe + "\n");
    const uint32_t semaProbeLine = findLine(semaEdited, semaProbe + "\n");
    ASSERT_NE(semaProbeLine, UINT32_MAX);

    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(semaUri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(semaSrc)
                     + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + makeJsonStr(semaUri) + R"(,"version":2},"contentChanges":[{"text":)" + makeJsonStr(semaEdited)
                     + R"(}]}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":20,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + makeJsonStr(semaUri) + R"(},"position":{"line":)" + std::to_string(semaProbeLine)
                     + R"(,"character":)" + std::to_string(semaProbe.size()) + R"(}}})");
    wire += frameLsp(R"({"jsonrpc":"2.0","id":99,"method":"shutdown"})");
    wire += frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");

    const auto proc = runWithStdin({STRIA_BIN_PATH, "lsp"}, wire);
    ASSERT_EQ(proc.exitCode, 0) << "stderr:\n" << proc.stderrText;

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeLspFrames(proc.stdoutText, msgs, decodeErr)) << decodeErr;

    auto getItems = [&](int64_t reqId) -> const JsonValue* {
        return findPath(findResponseById(msgs, reqId), {"result", "items"});
    };
    auto hasLabel = [&](int64_t reqId, std::string_view label) -> bool {
        const JsonValue* arr = getItems(reqId);
        if (arr == nullptr || arr->kind != JsonValue::Kind::Array) {
            return false;
        }
        for (const auto& item : arr->arrVal) {
            if (const JsonValue* l = findPath(&item, {"label"});
                l != nullptr && l->kind == JsonValue::Kind::String && l->strVal == label) {
                return true;
            }
        }
        return false;
    };
    auto itemCount = [&](int64_t reqId) -> size_t {
        const JsonValue* arr = getItems(reqId);
        if (arr == nullptr || arr->kind != JsonValue::Kind::Array) {
            return SIZE_MAX;
        }
        return arr->arrVal.size();
    };

    EXPECT_EQ(itemCount(10), 2U);
    EXPECT_TRUE(hasLabel(10, "types"));
    EXPECT_TRUE(hasLabel(10, "fn_count"));
    EXPECT_FALSE(hasLabel(10, "ck"));
    EXPECT_FALSE(hasLabel(10, "fn"));

    EXPECT_EQ(itemCount(11), 2U);
    EXPECT_TRUE(hasLabel(11, "name"));
    EXPECT_TRUE(hasLabel(11, "is_pub"));

    for (int64_t rid : {12, 13, 14, 18, 24, 25}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "name")) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "is_pub")) << "reqId=" << rid;
    }

    for (int64_t rid : {15, 26, 27, 28, 29, 30}) {
        EXPECT_EQ(itemCount(rid), 0U) << "reqId=" << rid;
    }

    EXPECT_TRUE(hasLabel(31, "ck"));

    for (int64_t rid : {19, 21}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "hp")) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "speed")) << "reqId=" << rid;
    }

    for (int64_t rid : {22, 33}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "line")) << "reqId=" << rid;
        EXPECT_TRUE(hasLabel(rid, "offset")) << "reqId=" << rid;
    }

    EXPECT_EQ(itemCount(23), 2U);
    EXPECT_TRUE(hasLabel(23, "types"));
    EXPECT_TRUE(hasLabel(23, "fn_count"));
    EXPECT_FALSE(hasLabel(23, "wrong_field"));

    EXPECT_TRUE(hasLabel(16, "eq"));
    EXPECT_TRUE(hasLabel(16, "cmp"));
    EXPECT_TRUE(hasLabel(16, "hash"));
    EXPECT_EQ(itemCount(17), 0U);
    EXPECT_EQ(itemCount(32), 0U);

    EXPECT_TRUE(hasLabel(20, "types"));
    EXPECT_TRUE(hasLabel(20, "fns"));
    EXPECT_TRUE(hasLabel(20, "locals"));
    EXPECT_FALSE(hasLabel(20, "ck"));
    EXPECT_FALSE(hasLabel(20, "fn_idx"));
    EXPECT_FALSE(hasLabel(20, "fn"));
#endif
}

TEST(CliToolingTest, LspBootstrapCodeActionsEndToEndOverPipes)
{
#if !(defined(__unix__) || defined(__APPLE__))
    GTEST_SKIP() << "POSIX pipes are required for end-to-end LSP subprocess test";
#else
    using namespace CliToolingDetail;
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto root = StriaTest::makeUniqueTempDir("stria_boot_lsp_ca");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"bootca\"\nversion = \"0.1.0\"\n"));
    const auto mainPath = guard.path() / "src/main.stria";
    const std::string uri = Stria::encodeFileUri(mainPath);

    auto makeJsonStr = [](std::string_view s) -> std::string {
        std::string out;
        Stria::appendJsonString(out, s);
        return out;
    };

    auto findLine0 = [](std::string_view src, std::string_view needle) -> uint32_t {
        const size_t pos = src.find(needle);
        if (pos == std::string_view::npos) {
            return UINT32_MAX;
        }
        uint32_t ln = 0;
        for (size_t i = 0; i < pos; ++i) {
            if (src[i] == '\n') {
                ++ln;
            }
        }
        return ln;
    };

    auto applyEdits = [&](const JsonValue& action, std::string& text) -> bool {
        const JsonValue* changes = findPath(&action, {"edit", "changes"});
        if (changes == nullptr || changes->kind != JsonValue::Kind::Object) {
            return false;
        }
        const JsonValue* edits = changes->find(uri);
        if (edits == nullptr || edits->kind != JsonValue::Kind::Array || edits->arrVal.empty()) {
            return false;
        }
        for (auto it = edits->arrVal.rbegin(); it != edits->arrVal.rend(); ++it) {
            const JsonValue* sl = findPath(&(*it), {"range", "start", "line"});
            const JsonValue* sc = findPath(&(*it), {"range", "start", "character"});
            const JsonValue* el = findPath(&(*it), {"range", "end", "line"});
            const JsonValue* ec = findPath(&(*it), {"range", "end", "character"});
            const JsonValue* nt = findPath(&(*it), {"newText"});
            if (sl == nullptr || sc == nullptr || el == nullptr || ec == nullptr || nt == nullptr
                || sl->kind != JsonValue::Kind::Int || sc->kind != JsonValue::Kind::Int
                || el->kind != JsonValue::Kind::Int || ec->kind != JsonValue::Kind::Int || sl->intVal < 0
                || sc->intVal < 0 || el->intVal < 0 || ec->intVal < 0 || nt->kind != JsonValue::Kind::String) {
                return false;
            }
            auto posToOff = [&](uint32_t l0, uint32_t c0) -> size_t {
                uint32_t ln = 0;
                size_t i = 0;
                while (i < text.size() && ln < l0) {
                    if (text[i] == '\n') {
                        ++ln;
                    }
                    ++i;
                }
                return std::min(i + static_cast<size_t>(c0), text.size());
            };
            const size_t sOff = posToOff(static_cast<uint32_t>(sl->intVal), static_cast<uint32_t>(sc->intVal));
            const size_t eOff = posToOff(static_cast<uint32_t>(el->intVal), static_cast<uint32_t>(ec->intVal));
            if (sOff > eOff || eOff > text.size()) {
                return false;
            }
            text.replace(sOff, eOff - sOff, nt->strVal);
        }
        return true;
    };

    auto runCase = [&](const std::string& src, std::string_view needle, std::string_view expectedTitle) {
        ASSERT_TRUE(StriaTest::writeTextFile(mainPath, src));
        const uint32_t line = findLine0(src, needle);
        ASSERT_NE(line, UINT32_MAX);

        std::string wire1;
        wire1 += frameLsp(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
        wire1 +=
            frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(src) + R"(}}})");
        wire1 +=
            frameLsp(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":)"
                     + makeJsonStr(uri) + R"(},"range":{"start":{"line":)" + std::to_string(line)
                     + R"(,"character":0},"end":{"line":)" + std::to_string(line)
                     + R"(,"character":80}},"context":{"diagnostics":[]}}})");
        wire1 += frameLsp(R"({"jsonrpc":"2.0","id":3,"method":"shutdown"})");
        wire1 += frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");

        const auto proc1 = runWithStdin({STRIA_BIN_PATH, "lsp"}, wire1);
        ASSERT_EQ(proc1.exitCode, 0) << proc1.stderrText;
        std::vector<JsonValue> msgs1;
        std::string decodeErr;
        ASSERT_TRUE(decodeLspFrames(proc1.stdoutText, msgs1, decodeErr)) << decodeErr;

        const JsonValue* acts = findPath(findResponseById(msgs1, 2), {"result"});
        ASSERT_NE(acts, nullptr);
        ASSERT_EQ(acts->kind, JsonValue::Kind::Array);
        ASSERT_FALSE(acts->arrVal.empty()) << "expected code action for: " << expectedTitle;
        const JsonValue* title = findPath(&acts->arrVal[0], {"title"});
        ASSERT_NE(title, nullptr);
        EXPECT_EQ(title->strVal, expectedTitle);

        std::string fixed = src;
        ASSERT_TRUE(applyEdits(acts->arrVal[0], fixed));

        std::string wire2;
        wire2 += frameLsp(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
        wire2 +=
            frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + makeJsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + makeJsonStr(src) + R"(}}})");
        wire2 += frameLsp(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                          + makeJsonStr(uri) + R"(,"version":2},"contentChanges":[{"text":)" + makeJsonStr(fixed)
                          + R"(}]}})");
        wire2 += frameLsp(R"({"jsonrpc":"2.0","id":2,"method":"shutdown"})");
        wire2 += frameLsp(R"({"jsonrpc":"2.0","method":"exit"})");

        const auto proc2 = runWithStdin({STRIA_BIN_PATH, "lsp"}, wire2);
        ASSERT_EQ(proc2.exitCode, 0) << proc2.stderrText;
        std::vector<JsonValue> msgs2;
        ASSERT_TRUE(decodeLspFrames(proc2.stdoutText, msgs2, decodeErr)) << decodeErr;
        const JsonValue* lastDiags = nullptr;
        for (const auto& m : msgs2) {
            const JsonValue* meth = findPath(&m, {"method"});
            if (meth != nullptr && meth->kind == JsonValue::Kind::String
                && meth->strVal == "textDocument/publishDiagnostics") {
                lastDiags = findPath(&m, {"params", "diagnostics"});
            }
        }
        ASSERT_NE(lastDiags, nullptr);
        EXPECT_TRUE(lastDiags->arrVal.empty()) << "fixed source had diagnostics:\n" << fixed;
    };

    runCase("module main\nfn f() -> u64 {\n    Clock.now_ns()\n}\nfn main() {}\n", "Clock.now_ns()",
            "Add `needs Clock` to function signature");
    runCase(
        "module main\nfn f() -> u64 needs Alloc {\n    let _ = String.from_str(\"a\")\n    Clock.now_ns()\n}\nfn "
        "main() {}\n",
        "Clock.now_ns()", "Add `needs Clock` to function signature");
    runCase(
        "module main\nenum IoErr { Bad }\nfn g() -> i32 fails IoErr { fail IoErr.Bad }\nfn f() -> i32 {\n    "
        "g()?\n}\nfn main() {}\n",
        "g()?", "Add `fails IoErr` to function signature");
    runCase(
        "module main\nenum IoErr { Bad }\nfn g(x: i32) -> i32 fails IoErr { if x == 0 { fail IoErr.Bad } x }\nfn f(x: "
        "i32) -> i32 requires(x > 0) ensures(true) {\n    g(x)?\n}\nfn main() {}\n",
        "g(x)?", "Add `fails IoErr` to function signature");
#endif
}
