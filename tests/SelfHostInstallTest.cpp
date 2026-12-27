// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "LspServer.h"
#include "McpServer.h"
#include "Query.h"
#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace SelfHostInstallDetail {

using Stria::JsonValue;
using Stria::parseJson;
using StriaSelfHost::readFileBytes;
using StriaTest::ProcResult;
using StriaTest::runCommand;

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

ProcResult runCommandWithStdin(const std::vector<std::string>& args, std::string_view stdinPayload)
{
    ProcResult res;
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

    while (openReaders > 0 || fds[2].fd >= 0) {
        const int pr = poll(fds, 3, -1);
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

std::string frameRpc(std::string_view json)
{
    return "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + std::string(json);
}

bool decodeFramedMessages(std::string_view wire, std::vector<JsonValue>& outMsgs, std::string& errOut)
{
    outMsgs.clear();
    size_t pos = 0;
    while (pos < wire.size()) {
        const size_t hdrEnd = wire.find("\r\n\r\n", pos);
        if (hdrEnd == std::string_view::npos) {
            errOut = "missing CRLF header terminator in framed output";
            return false;
        }
        const std::string_view hdr = wire.substr(pos, hdrEnd - pos);
        if (!hdr.starts_with("Content-Length: ")) {
            errOut = "unexpected header prefix: " + std::string(hdr);
            return false;
        }
        const std::string_view lenSv = hdr.substr(16U);
        size_t len = 0;
        const auto [ptr, ec] = std::from_chars(lenSv.data(), lenSv.data() + lenSv.size(), len);
        if (ec != std::errc{} || ptr != lenSv.data() + lenSv.size()) {
            errOut = "invalid Content-Length value";
            return false;
        }
        const size_t bodyStart = hdrEnd + 4U;
        if (len > wire.size() - bodyStart) {
            errOut = "truncated framed body";
            return false;
        }
        JsonValue val;
        if (!parseJson(wire.substr(bodyStart, len), val, errOut, Stria::kLspMaxMessageBytes)) {
            return false;
        }
        outMsgs.push_back(std::move(val));
        pos = bodyStart + len;
    }
    return true;
}

bool decodeNdjsonMessages(std::string_view wire, std::vector<JsonValue>& outMsgs, std::string& errOut)
{
    outMsgs.clear();
    size_t pos = 0;
    while (pos < wire.size()) {
        size_t nl = wire.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = wire.size();
        }
        std::string_view line = wire.substr(pos, nl - pos);
        pos = (nl < wire.size()) ? (nl + 1U) : wire.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
            line.remove_suffix(1U);
        }
        if (line.empty()) {
            continue;
        }
        JsonValue val;
        if (!parseJson(line, val, errOut, Stria::kMcpMaxMessageBytes)) {
            return false;
        }
        outMsgs.push_back(std::move(val));
    }
    return true;
}

const JsonValue* findPath(const JsonValue* root, std::initializer_list<std::string_view> keys)
{
    const JsonValue* cur = root;
    for (const std::string_view k : keys) {
        if (cur == nullptr || cur->kind != JsonValue::Kind::Object) {
            return nullptr;
        }
        cur = cur->find(k);
    }
    return cur;
}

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

#if defined(__linux__) && defined(__x86_64__)
uint16_t readLe16(const std::string& bytes, size_t off)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(bytes[off])
                                 | (static_cast<uint16_t>(static_cast<uint8_t>(bytes[off + 1U])) << 8U));
}

uint32_t readLe32(const std::string& bytes, size_t off)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(bytes[off]))
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 1U])) << 8U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 2U])) << 16U)
        | (static_cast<uint32_t>(static_cast<uint8_t>(bytes[off + 3U])) << 24U);
}

uint64_t readLe64(const std::string& bytes, size_t off)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v |= static_cast<uint64_t>(static_cast<uint8_t>(bytes[off + i])) << (i * 8U);
    }
    return v;
}

void verifyStaticElf64X8664(const std::filesystem::path& binPath)
{
    std::string bytes;
    ASSERT_TRUE(readFileBytes(binPath, bytes)) << "failed to read " << binPath;
    ASSERT_GE(bytes.size(), 64U);

    EXPECT_EQ(static_cast<uint8_t>(bytes[0]), 0x7FU);
    EXPECT_EQ(bytes[1], 'E');
    EXPECT_EQ(bytes[2], 'L');
    EXPECT_EQ(bytes[3], 'F');
    EXPECT_EQ(static_cast<uint8_t>(bytes[4]), 2U); // ELFCLASS64
    EXPECT_EQ(static_cast<uint8_t>(bytes[5]), 1U); // ELFDATA2LSB

    const uint16_t eType = readLe16(bytes, 16U);
    const uint16_t eMachine = readLe16(bytes, 18U);
    const uint64_t ePhoff = readLe64(bytes, 32U);
    const uint16_t ePhentsize = readLe16(bytes, 54U);
    const uint16_t ePhnum = readLe16(bytes, 56U);

    EXPECT_EQ(eType, 2U); // ET_EXEC
    EXPECT_EQ(eMachine, 62U); // EM_X86_64
    ASSERT_GT(ePhoff, 0U);
    ASSERT_GE(ePhentsize, 56U);
    ASSERT_GT(ePhnum, 0U);
    const uint64_t phEnd = ePhoff + (static_cast<uint64_t>(ePhentsize) * static_cast<uint64_t>(ePhnum));
    ASSERT_GE(phEnd, ePhoff);
    ASSERT_LE(phEnd, static_cast<uint64_t>(bytes.size()));

    uint32_t loadCount = 0;
    uint32_t interpCount = 0;
    for (uint16_t i = 0; i < ePhnum; ++i) {
        const size_t off = static_cast<size_t>(ePhoff + (static_cast<uint64_t>(i) * static_cast<uint64_t>(ePhentsize)));
        const uint32_t pType = readLe32(bytes, off);
        if (pType == 1U) { // PT_LOAD
            ++loadCount;
        } else if (pType == 3U) { // PT_INTERP
            ++interpCount;
        }
    }
    EXPECT_GT(loadCount, 0U);
    EXPECT_EQ(interpCount, 0U);
}
#endif

TEST(SelfHostInstallTest, InstalledUnifiedBinaryRunsFullWorkflowWithoutPathOrStdEnv)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const StriaTest::ScopedUnsetEnv unsetDestdir("DESTDIR");

    const auto root = StriaTest::makeUniqueTempDir("stria_install_test");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto prefixDir = guard.path() / "prefix";
    const auto workDir = guard.path() / "work";
    const auto tmpSubdir = guard.path() / "tmp";
    std::error_code ec;
    ASSERT_TRUE(std::filesystem::create_directories(workDir, ec)) << ec.message();
    ASSERT_TRUE(std::filesystem::create_directories(tmpSubdir, ec)) << ec.message();
    const StriaTest::ScopedSetEnv pinTmpDir("TMPDIR", tmpSubdir.string());

    const ProcResult installRes =
        runCommand({STRIA_CMAKE_COMMAND, "--install", STRIA_BUILD_DIR, "--prefix", prefixDir.string()});
    ASSERT_EQ(installRes.exitCode, 0) << "stdout:\n" << installRes.stdoutText << "\nstderr:\n" << installRes.stderrText;

    const auto installedBin = prefixDir / "bin" / "stria";
    const auto legacyNativeBin = prefixDir / "bin" / "stria_native";
    const auto installedStdCore = prefixDir / "share" / "stria" / "std" / "core.stria";

    ASSERT_TRUE(std::filesystem::is_regular_file(installedBin, ec)) << installedBin;
    ASSERT_EQ(::access(installedBin.c_str(), X_OK), 0) << installedBin;
    EXPECT_FALSE(std::filesystem::exists(legacyNativeBin, ec)) << legacyNativeBin;
    ASSERT_TRUE(std::filesystem::is_regular_file(installedStdCore, ec)) << installedStdCore;

#if defined(__linux__) && defined(__x86_64__)
    ASSERT_NO_FATAL_FAILURE(verifyStaticElf64X8664(installedBin));
#endif

    // Exercise the installed unified binary with PATH="" and unset STRIA_STD_DIR.
    const StriaTest::ScopedSetEnv emptyPath("PATH", "");

    // 1. --help
    {
        const ProcResult helpRes = runCommand({installedBin.string(), "--help"});
        ASSERT_EQ(helpRes.exitCode, 0) << helpRes.stderrText;
        const std::string helpOut = helpRes.stdoutText + helpRes.stderrText;
        EXPECT_NE(helpOut.find("  stria "), std::string::npos) << helpOut;
        EXPECT_EQ(helpOut.find("stria_selfhost"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("check"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("build"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("run"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("test"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("fmt"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("lint"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("new"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("query"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("lsp"), std::string::npos) << helpOut;
        EXPECT_NE(helpOut.find("mcp"), std::string::npos) << helpOut;
    }

    // 2. new -> fmt --check -> lint -> check -> build (native) -> run built binary -> test
    const auto projDir = workDir / "hello_pkg";
    const auto mainSrc = projDir / "src" / "main.stria";
    {
        const ProcResult newRes = runCommand({installedBin.string(), "new", projDir.string()});
        ASSERT_EQ(newRes.exitCode, 0) << "stdout:\n" << newRes.stdoutText << "\nstderr:\n" << newRes.stderrText;
        ASSERT_TRUE(std::filesystem::is_regular_file(projDir / "stria.toml", ec));
        ASSERT_TRUE(std::filesystem::is_regular_file(mainSrc, ec));
    }

    {
        const ProcResult fmtRes = runCommand({installedBin.string(), "fmt", "--check", mainSrc.string()});
        EXPECT_EQ(fmtRes.exitCode, 0) << "stdout:\n" << fmtRes.stdoutText << "\nstderr:\n" << fmtRes.stderrText;
    }

    {
        const ProcResult lintRes = runCommand({installedBin.string(), "lint", mainSrc.string()});
        EXPECT_EQ(lintRes.exitCode, 0) << "stdout:\n" << lintRes.stdoutText << "\nstderr:\n" << lintRes.stderrText;
    }

    {
        const ProcResult checkRes = runCommand({installedBin.string(), "check", projDir.string()});
        EXPECT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
    }

    const auto builtExe = workDir / "hello_pkg_bin";
    {
        const ProcResult buildRes =
            runCommand({installedBin.string(), "build", projDir.string(), "-o", builtExe.string()});
        ASSERT_EQ(buildRes.exitCode, 0) << "stdout:\n" << buildRes.stdoutText << "\nstderr:\n" << buildRes.stderrText;
        ASSERT_EQ(::access(builtExe.c_str(), X_OK), 0) << builtExe;

#if defined(__linux__) && defined(__x86_64__)
        const ProcResult runBuiltRes = runCommand({builtExe.string()});
        ASSERT_EQ(runBuiltRes.exitCode, 0) << runBuiltRes.stderrText;
        EXPECT_NE(runBuiltRes.stdoutText.find("hello from hello_pkg"), std::string::npos) << runBuiltRes.stdoutText;
#endif
    }

#if defined(__linux__) && defined(__x86_64__)
    {
        const ProcResult testRes = runCommand({installedBin.string(), "test", projDir.string()});
        ASSERT_EQ(testRes.exitCode, 0) << "stdout:\n" << testRes.stdoutText << "\nstderr:\n" << testRes.stderrText;
        EXPECT_NE(testRes.stdoutText.find("PASS"), std::string::npos) << testRes.stdoutText;
        EXPECT_NE(testRes.stdoutText.find("0 failed"), std::string::npos) << testRes.stdoutText;
    }
#endif

    // 3. Verify stdlib auto-discovery from <prefix>/share/stria/std with no STRIA_STD_DIR and empty PATH.
    {
        const auto stdUserSrc = workDir / "std_user.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(stdUserSrc,
                                             "module std_user\n"
                                             "\n"
                                             "import std/hash/fnv as fnv\n"
                                             "\n"
                                             "fn main() -> i32 {\n"
                                             "    let h = fnv.hash_bytes(\"foobar\")\n"
                                             "    if h == 0x85944171F73967E8u64 {\n"
                                             "        io.println(\"std autodiscovery ok\")\n"
                                             "        return 0\n"
                                             "    }\n"
                                             "    1\n"
                                             "}\n"));

        const ProcResult stdCheck = runCommand({installedBin.string(), "check", stdUserSrc.string()});
        ASSERT_EQ(stdCheck.exitCode, 0) << "stdout:\n" << stdCheck.stdoutText << "\nstderr:\n" << stdCheck.stderrText;

        const auto stdUserExe = workDir / "std_user_bin";
        const ProcResult stdBuild =
            runCommand({installedBin.string(), "build", stdUserSrc.string(), "-o", stdUserExe.string()});
        ASSERT_EQ(stdBuild.exitCode, 0) << "stdout:\n" << stdBuild.stdoutText << "\nstderr:\n" << stdBuild.stderrText;

#if defined(__linux__) && defined(__x86_64__)
        const ProcResult stdRun = runCommand({stdUserExe.string()});
        ASSERT_EQ(stdRun.exitCode, 0) << stdRun.stderrText;
        EXPECT_NE(stdRun.stdoutText.find("std autodiscovery ok"), std::string::npos) << stdRun.stdoutText;
#endif
    }

    // 4. query symbols
    {
        const ProcResult qRes = runCommand({installedBin.string(), "query", "symbols", "--json", mainSrc.string()});
        ASSERT_EQ(qRes.exitCode, 0) << "stdout:\n" << qRes.stdoutText << "\nstderr:\n" << qRes.stderrText;
        JsonValue parsed;
        std::string parseErr;
        ASSERT_TRUE(parseJson(qRes.stdoutText, parsed, parseErr, Stria::kMcpMaxMessageBytes)) << parseErr << "\n"
                                                                                              << qRes.stdoutText;
        const JsonValue* okVal = findPath(&parsed, {"ok"});
        ASSERT_NE(okVal, nullptr);
        ASSERT_EQ(okVal->kind, JsonValue::Kind::Bool);
        EXPECT_TRUE(okVal->boolVal) << qRes.stdoutText;

        const JsonValue* modules = findPath(&parsed, {"modules"});
        ASSERT_NE(modules, nullptr);
        ASSERT_EQ(modules->kind, JsonValue::Kind::Array);
        bool sawAdd = false;
        bool sawMain = false;
        for (const auto& mod : modules->arrVal) {
            const JsonValue* functions = findPath(&mod, {"functions"});
            if (functions == nullptr || functions->kind != JsonValue::Kind::Array) {
                continue;
            }
            for (const auto& fn : functions->arrVal) {
                const JsonValue* name = findPath(&fn, {"name"});
                if (name != nullptr && name->kind == JsonValue::Kind::String) {
                    if (name->strVal == "add") {
                        sawAdd = true;
                    } else if (name->strVal == "main") {
                        sawMain = true;
                    }
                }
            }
        }
        EXPECT_TRUE(sawAdd) << qRes.stdoutText;
        EXPECT_TRUE(sawMain) << qRes.stdoutText;
    }

    // 5. lsp (initialize + shutdown + exit)
    {
        const std::string wire = frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})")
            + frameRpc(R"({"jsonrpc":"2.0","id":2,"method":"shutdown","params":null})")
            + frameRpc(R"({"jsonrpc":"2.0","method":"exit","params":null})");
        const ProcResult lspRes = runCommandWithStdin({installedBin.string(), "lsp"}, wire);
        ASSERT_EQ(lspRes.exitCode, 0) << "stderr:\n" << lspRes.stderrText;

        std::vector<JsonValue> msgs;
        std::string decErr;
        ASSERT_TRUE(decodeFramedMessages(lspRes.stdoutText, msgs, decErr)) << decErr << "\n" << lspRes.stdoutText;

        const JsonValue* initResp = findResponseById(msgs, 1);
        ASSERT_NE(initResp, nullptr);
        EXPECT_NE(findPath(initResp, {"result", "capabilities"}), nullptr);

        const JsonValue* shutdownResp = findResponseById(msgs, 2);
        ASSERT_NE(shutdownResp, nullptr);
        EXPECT_EQ(shutdownResp->find("error"), nullptr);
    }

    // 6. mcp (initialize + tools/list)
    {
        std::string wire;
        wire += R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})"
                "\n";
        wire += R"({"jsonrpc":"2.0","method":"notifications/initialized"})"
                "\n";
        wire += R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})"
                "\n";
        const ProcResult mcpRes = runCommandWithStdin({installedBin.string(), "mcp"}, wire);
        ASSERT_EQ(mcpRes.exitCode, 0) << "stderr:\n" << mcpRes.stderrText;

        std::vector<JsonValue> msgs;
        std::string decErr;
        ASSERT_TRUE(decodeNdjsonMessages(mcpRes.stdoutText, msgs, decErr)) << decErr << "\n" << mcpRes.stdoutText;

        const JsonValue* initResp = findResponseById(msgs, 1);
        ASSERT_NE(initResp, nullptr);
        EXPECT_NE(findPath(initResp, {"result", "serverInfo"}), nullptr);

        const JsonValue* listResp = findResponseById(msgs, 2);
        ASSERT_NE(listResp, nullptr);
        const JsonValue* tools = findPath(listResp, {"result", "tools"});
        ASSERT_NE(tools, nullptr);
        ASSERT_EQ(tools->kind, JsonValue::Kind::Array);
        EXPECT_FALSE(tools->arrVal.empty());
        bool sawCheckTool = false;
        for (const auto& t : tools->arrVal) {
            const JsonValue* name = findPath(&t, {"name"});
            if (name != nullptr && name->kind == JsonValue::Kind::String && name->strVal == "stria_check") {
                sawCheckTool = true;
            }
        }
        EXPECT_TRUE(sawCheckTool) << mcpRes.stdoutText;
    }
}

} // namespace SelfHostInstallDetail
