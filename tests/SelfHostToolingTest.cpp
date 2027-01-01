// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "LspServer.h"
#include "McpServer.h"
#include "Query.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>
#endif

namespace SelfHostToolingTestDetail {

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

using Stria::JsonValue;
using Stria::parseJson;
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
    argv.reserve(args.size() + 1);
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

    // Multiplex stdin writes and stdout/stderr reads in one poll loop to avoid pipe deadlocks.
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

std::string jsonStr(std::string_view s)
{
    std::string out;
    Stria::appendJsonString(out, s);
    return out;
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
        const std::string_view lenSv = hdr.substr(16);
        size_t len = 0;
        const auto [ptr, ec] = std::from_chars(lenSv.data(), lenSv.data() + lenSv.size(), len);
        if (ec != std::errc{} || ptr != lenSv.data() + lenSv.size()) {
            errOut = "invalid Content-Length value";
            return false;
        }
        const size_t bodyStart = hdrEnd + 4U;
        if (bodyStart + len > wire.size()) {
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
        pos = (nl < wire.size()) ? (nl + 1) : wire.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
            line.remove_suffix(1);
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

const JsonValue* findCompletionItem(const std::vector<JsonValue>& msgs, int64_t id, std::string_view label)
{
    const JsonValue* items = findPath(findResponseById(msgs, id), {"result", "items"});
    if (items == nullptr || items->kind != JsonValue::Kind::Array) {
        return nullptr;
    }
    for (const auto& item : items->arrVal) {
        const JsonValue* lbl = findPath(&item, {"label"});
        if (lbl != nullptr && lbl->kind == JsonValue::Kind::String && lbl->strVal == label) {
            return &item;
        }
    }
    return nullptr;
}

uint32_t findZeroBasedLine(std::string_view src, std::string_view needle)
{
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
}

std::string makeFileUri(const std::filesystem::path& p)
{
    return "file://" + p.generic_string();
}

// Compares parsed JSON values structurally.
bool jsonStructurallyEqual(const JsonValue& a, const JsonValue& b, std::string& diffOut, std::string_view path = "$")
{
    if (a.kind != b.kind) {
        diffOut = std::string(path) + ": kind mismatch";
        return false;
    }
    switch (a.kind) {
    case JsonValue::Kind::Null:
        return true;
    case JsonValue::Kind::Bool:
        if (a.boolVal != b.boolVal) {
            diffOut = std::string(path) + ": bool mismatch";
            return false;
        }
        return true;
    case JsonValue::Kind::Int:
        if (a.intVal != b.intVal) {
            diffOut = std::string(path) + ": int mismatch (" + std::to_string(a.intVal) + " vs "
                + std::to_string(b.intVal) + ")";
            return false;
        }
        return true;
    case JsonValue::Kind::Uint:
        if (a.uintVal != b.uintVal) {
            diffOut = std::string(path) + ": uint mismatch (" + std::to_string(a.uintVal) + " vs "
                + std::to_string(b.uintVal) + ")";
            return false;
        }
        return true;
    case JsonValue::Kind::Double:
        if (a.doubleVal != b.doubleVal) {
            diffOut = std::string(path) + ": double mismatch";
            return false;
        }
        return true;
    case JsonValue::Kind::String:
        if (a.strVal != b.strVal) {
            diffOut = std::string(path) + ": string mismatch ('" + a.strVal + "' vs '" + b.strVal + "')";
            return false;
        }
        return true;
    case JsonValue::Kind::Array:
        if (a.arrVal.size() != b.arrVal.size()) {
            diffOut = std::string(path) + ": array size mismatch (" + std::to_string(a.arrVal.size()) + " vs "
                + std::to_string(b.arrVal.size()) + ")";
            return false;
        }
        for (size_t i = 0; i < a.arrVal.size(); ++i) {
            if (!jsonStructurallyEqual(a.arrVal[i], b.arrVal[i], diffOut,
                                       std::string(path) + "[" + std::to_string(i) + "]")) {
                return false;
            }
        }
        return true;
    case JsonValue::Kind::Object:
        if (a.objKeys.size() != b.objKeys.size()) {
            diffOut = std::string(path) + ": object size mismatch (" + std::to_string(a.objKeys.size()) + " vs "
                + std::to_string(b.objKeys.size()) + ")";
            return false;
        }
        for (size_t i = 0; i < a.objKeys.size(); ++i) {
            const std::string& k = a.objKeys[i];
            const JsonValue* bv = b.find(k);
            if (bv == nullptr) {
                diffOut = std::string(path) + ": missing key '" + k + "'";
                return false;
            }
            if (!jsonStructurallyEqual(a.objVals[i], *bv, diffOut, std::string(path) + "." + k)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

TEST(SelfHostToolingTest, QueryParityAndErrorHandling)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    EXPECT_TRUE(selfHost.has_value()) << (selfHost.has_value() ? "" : selfHost.error());
    if (!selfHost.has_value()) {
        return;
    }

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_query");
    EXPECT_FALSE(root.empty());
    if (root.empty()) {
        return;
    }
    const StriaTest::TempDirGuard guard(root);

    const auto progPath = guard.path() / "sample.stria";
    const std::string src =
        "module sample\n"
        "\n"
        "pub const ANSWER: i32 = 42\n"
        "\n"
        "cap Log {\n"
        "    fn emit(code: i32)\n"
        "}\n"
        "\n"
        "@repr(C)\n"
        "pub struct Header {\n"
        "    tag: u8,\n"
        "    count: u32,\n"
        "    flags: u16,\n"
        "}\n"
        "\n"
        "pub struct Reordered {\n"
        "    tag: u8,\n"
        "    big: u64,\n"
        "    mid: u16,\n"
        "}\n"
        "\n"
        "pub table Points {\n"
        "    x: f32,\n"
        "    y: f32,\n"
        "}\n"
        "\n"
        "fn leaf_log(x: i32) -> i32 needs Log {\n"
        "    Log.emit(x)\n"
        "    x + ANSWER\n"
        "}\n"
        "\n"
        "pub fn run_entry(v: i32) -> i32 needs Log {\n"
        "    leaf_log(v)\n"
        "}\n";
    EXPECT_TRUE(StriaTest::writeTextFile(progPath, src));

    const auto headerPath = guard.path() / "sample_api.h";
    const std::string headerSrc =
        "struct Widget { int id; double scale; };\n"
        "enum Color { RED = 0, GREEN = 1 };\n"
        "int widget_compute(int x, int y);\n";
    EXPECT_TRUE(StriaTest::writeTextFile(headerPath, headerSrc));

    auto stripBuiltinTypes = [](JsonValue& rootVal) {
        if (rootVal.kind != JsonValue::Kind::Object) {
            return;
        }
        for (size_t i = 0; i < rootVal.objKeys.size(); ++i) {
            if (rootVal.objKeys[i] != "modules" || rootVal.objVals[i].kind != JsonValue::Kind::Array) {
                continue;
            }
            for (auto& modObj : rootVal.objVals[i].arrVal) {
                if (modObj.kind != JsonValue::Kind::Object) {
                    continue;
                }
                for (size_t j = 0; j < modObj.objKeys.size(); ++j) {
                    if (modObj.objKeys[j] != "types" || modObj.objVals[j].kind != JsonValue::Kind::Array) {
                        continue;
                    }
                    auto& typesArr = modObj.objVals[j].arrVal;
                    std::erase_if(typesArr, [](const JsonValue& entry) {
                        const JsonValue* fileVal = findPath(&entry, {"span", "file"});
                        return fileVal != nullptr && fileVal->kind == JsonValue::Kind::String
                            && fileVal->strVal == "<builtin>";
                    });
                }
            }
        }
    };

    auto compareQueryParity = [&](const std::vector<std::string>& subArgs, std::string_view label,
                                  bool filterBuiltinTypes = false) {
        std::vector<std::string> bootArgs = {STRIA_BIN_PATH, "query"};
        bootArgs.insert(bootArgs.end(), subArgs.begin(), subArgs.end());
        const ProcResult bootRes = runCommand(bootArgs);

        ProcResult natRes;
        {
            const StriaTest::ScopedSetEnv emptyPath("PATH", "");
            std::vector<std::string> natArgs = {selfHost->native.string(), "query"};
            natArgs.insert(natArgs.end(), subArgs.begin(), subArgs.end());
            natRes = runCommand(natArgs);
        }

        EXPECT_EQ(natRes.exitCode, bootRes.exitCode)
            << label << "\nboot stderr: " << bootRes.stderrText << "\nnative stderr: " << natRes.stderrText;
        EXPECT_EQ(bootRes.exitCode, 0) << label << "\nboot stderr: " << bootRes.stderrText;
        if (bootRes.exitCode != 0 || natRes.exitCode != 0) {
            return;
        }

        JsonValue bootJson;
        JsonValue natJson;
        std::string errBoot;
        std::string errNat;
        EXPECT_TRUE(parseJson(bootRes.stdoutText, bootJson, errBoot)) << label << " boot JSON error: " << errBoot;
        EXPECT_TRUE(parseJson(natRes.stdoutText, natJson, errNat))
            << label << " native JSON error: " << errNat << "\nraw:\n"
            << natRes.stdoutText;
        if (!errBoot.empty() || !errNat.empty()) {
            return;
        }
        if (filterBuiltinTypes) {
            stripBuiltinTypes(bootJson);
            stripBuiltinTypes(natJson);
        }
        std::string diff;
        EXPECT_TRUE(jsonStructurallyEqual(bootJson, natJson, diff)) << label << " parity diff: " << diff << "\nboot:\n"
                                                                    << bootRes.stdoutText << "\nnative:\n"
                                                                    << natRes.stdoutText;
    };

    compareQueryParity({"symbols", progPath.string(), "--json"}, "query symbols", true);
    compareQueryParity({"symbols", progPath.string(), "--module", "sample", "--filter", "run", "--json"},
                       "query symbols filtered");
    compareQueryParity({"type", progPath.string(), "run_entry", "--json"}, "query type fn");
    compareQueryParity({"type", progPath.string(), "sample.Header", "--json"}, "query type qualified struct");
    compareQueryParity({"type", progPath.string(), "ANSWER", "--json"}, "query type const");
    compareQueryParity({"layout", progPath.string(), "Header", "--json"}, "query layout repr(C)");
    compareQueryParity({"layout", progPath.string(), "Reordered", "--json"}, "query layout reordered");
    compareQueryParity({"layout", progPath.string(), "Points", "--json"}, "query layout table");
    compareQueryParity({"cap-trace", progPath.string(), "run_entry", "--json"}, "query cap-trace");
    compareQueryParity({"cap-trace", progPath.string(), "run_entry", "--cap", "Log", "--json"},
                       "query cap-trace filtered");

    // Verify query ir, query c, and negative error paths under PATH="".
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");

        const ProcResult irRes =
            runCommand({selfHost->native.string(), "query", "ir", progPath.string(), "run_entry", "--json"});
        EXPECT_EQ(irRes.exitCode, 0) << irRes.stderrText;
        JsonValue irJson;
        std::string irErr;
        EXPECT_TRUE(parseJson(irRes.stdoutText, irJson, irErr)) << irErr << "\n" << irRes.stdoutText;
        const JsonValue* irOk = findPath(&irJson, {"ok"});
        EXPECT_TRUE(irOk != nullptr && irOk->kind == JsonValue::Kind::Bool && irOk->boolVal);

        const ProcResult cRes =
            runCommand({selfHost->native.string(), "query", "c", headerPath.string(), "--filter", "widget", "--json"});
        EXPECT_EQ(cRes.exitCode, 0) << cRes.stderrText;
        JsonValue cJson;
        std::string cErr;
        EXPECT_TRUE(parseJson(cRes.stdoutText, cJson, cErr)) << cErr << "\n" << cRes.stdoutText;
        const JsonValue* cHeaders = findPath(&cJson, {"headers"});
        EXPECT_TRUE(cHeaders != nullptr && cHeaders->kind == JsonValue::Kind::Array && !cHeaders->arrVal.empty());
        if (cHeaders != nullptr && cHeaders->kind == JsonValue::Kind::Array && !cHeaders->arrVal.empty()) {
            const JsonValue* cFns = findPath(&cHeaders->arrVal[0], {"functions"});
            EXPECT_TRUE(cFns != nullptr && cFns->kind == JsonValue::Kind::Array);
            if (cFns != nullptr && cFns->kind == JsonValue::Kind::Array) {
                EXPECT_EQ(cFns->arrVal.size(), 1U);
                if (!cFns->arrVal.empty()) {
                    const JsonValue* fnName = findPath(&cFns->arrVal[0], {"name"});
                    EXPECT_TRUE(fnName != nullptr && fnName->kind == JsonValue::Kind::String
                                && fnName->strVal == "widget_compute");
                }
            }
        }

        // Negative cases with explicit diagnostic text checks.
        const ProcResult badSub = runCommand({selfHost->native.string(), "query", "bogus", progPath.string()});
        EXPECT_NE(badSub.exitCode, 0);
        EXPECT_NE(badSub.stderrText.find("unknown query subcommand"), std::string::npos) << badSub.stderrText;

        const ProcResult invalidFlag =
            runCommand({selfHost->native.string(), "query", "symbols", progPath.string(), "--cap", "Log", "--json"});
        EXPECT_NE(invalidFlag.exitCode, 0);
        EXPECT_NE(invalidFlag.stdoutText.find("not valid for"), std::string::npos) << invalidFlag.stdoutText;

        const ProcResult missingSym =
            runCommand({selfHost->native.string(), "query", "type", progPath.string(), "NoSuchThing", "--json"});
        EXPECT_NE(missingSym.exitCode, 0);
        EXPECT_NE(missingSym.stdoutText.find("not found"), std::string::npos) << missingSym.stdoutText;

        const ProcResult badCap = runCommand({selfHost->native.string(), "query", "cap-trace", progPath.string(),
                                              "run_entry", "--cap", "GhostCap", "--json"});
        EXPECT_NE(badCap.exitCode, 0);
        EXPECT_NE(badCap.stdoutText.find("unknown capability"), std::string::npos) << badCap.stdoutText;

        const ProcResult unsafeInc = runCommand(
            {selfHost->native.string(), "query", "c", headerPath.string(), "--include-dir", "../escape", "--json"});
        EXPECT_NE(unsafeInc.exitCode, 0);
        EXPECT_NE(unsafeInc.stdoutText.find("unsafe"), std::string::npos) << unsafeInc.stdoutText;

        const ProcResult backslashInc = runCommand(
            {selfHost->native.string(), "query", "c", headerPath.string(), "--include-dir", "foo\\bar", "--json"});
        EXPECT_NE(backslashInc.exitCode, 0);
        EXPECT_NE(backslashInc.stdoutText.find("unsafe"), std::string::npos) << backslashInc.stdoutText;
    }
}

TEST(SelfHostToolingTest, LspEndToEndSession)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    EXPECT_TRUE(selfHost.has_value()) << (selfHost.has_value() ? "" : selfHost.error());
    if (!selfHost.has_value()) {
        return;
    }

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_lsp");
    EXPECT_FALSE(root.empty());
    if (root.empty()) {
        return;
    }
    const StriaTest::TempDirGuard guard(root);

    const auto filePath = guard.path() / "demo.stria";
    const std::string uri = makeFileUri(filePath);
    const std::string initialSrc =
        "module demo\n"
        "\n"
        "pub struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "\n"
        "impl Point {\n"
        "    pub fn origin() -> Point {\n"
        "        Point.{ x: 0, y: 0 }\n"
        "    }\n"
        "}\n"
        "\n"
        "table Particles {\n"
        "    px: f32,\n"
        "    py: f32,\n"
        "}\n"
        "\n"
        "fn helper(p: Point) -> i32 {\n"
        "    p.x + p.y\n"
        "}\n"
        "\n"
        "fn use_all(p: Point, tbl: Particles, v: f32x4) -> i32 {\n"
        "    // comment line for suppression check\n"
        "    let _ = tbl.col.px\n"
        "    let row = Particles.{ px: 1.0, py: 2.0 }\n"
        "    let _ = row.px\n"
        "    let _ = v.x\n"
        "    let res = helper(p)\n"
        "    res\n"
        "}\n";
    EXPECT_TRUE(StriaTest::writeTextFile(filePath, initialSrc));

    const uint32_t commentLine = findZeroBasedLine(initialSrc, "// comment line");
    const uint32_t callLine = findZeroBasedLine(initialSrc, "let res = helper(p)");
    EXPECT_NE(commentLine, UINT32_MAX);
    EXPECT_NE(callLine, UINT32_MAX);

    // Edit the buffer to add an unreachable sibling block local and unfinished dot expressions.
    const std::string editedSrc =
        "module demo\n"
        "\n"
        "pub struct Point {\n"
        "    x: i32,\n"
        "    y: i32,\n"
        "}\n"
        "\n"
        "impl Point {\n"
        "    pub fn origin() -> Point {\n"
        "        Point.{ x: 0, y: 0 }\n"
        "    }\n"
        "}\n"
        "\n"
        "table Particles {\n"
        "    px: f32,\n"
        "    py: f32,\n"
        "}\n"
        "\n"
        "fn helper(p: Point) -> i32 {\n"
        "    p.x + p.y\n"
        "}\n"
        "\n"
        "fn use_all(p: Point, tbl: Particles, v: f32x4) -> i32 {\n"
        "    if true {\n"
        "        let sibling_secret: i32 = 9\n"
        "        let _ = sibling_secret\n"
        "    }\n"
        "    let row = Particles.{ px: 1.0, py: 2.0 }\n"
        "    let _ = p.\n"
        "    let _ = tbl.\n"
        "    let _ = row.\n"
        "    let _ = v.\n"
        "    let _ = Point.\n"
        "    let _ = Vec.\n"
        "    \n"
        "}\n";

    const uint32_t dotStructLine = findZeroBasedLine(editedSrc, "let _ = p.");
    const uint32_t dotTableLine = findZeroBasedLine(editedSrc, "let _ = tbl.");
    const uint32_t dotRowLine = findZeroBasedLine(editedSrc, "let _ = row.");
    const uint32_t dotSimdLine = findZeroBasedLine(editedSrc, "let _ = v.");
    const uint32_t dotImplLine = findZeroBasedLine(editedSrc, "let _ = Point.");
    const uint32_t dotBuiltinLine = findZeroBasedLine(editedSrc, "let _ = Vec.");
    EXPECT_NE(dotStructLine, UINT32_MAX);
    EXPECT_NE(dotTableLine, UINT32_MAX);
    EXPECT_NE(dotRowLine, UINT32_MAX);
    EXPECT_NE(dotSimdLine, UINT32_MAX);
    EXPECT_NE(dotImplLine, UINT32_MAX);
    EXPECT_NE(dotBuiltinLine, UINT32_MAX);
    const uint32_t blankBodyLine = dotBuiltinLine + 1U;

    const std::string messySaved = "module demo\nfn tidy() -> i32 {\nlet a = 1\na\n}\n";

    std::string wire;
    wire += frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"initialized","params":{}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(initialSrc) + R"(}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(callLine) + R"(,"character":16}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":4,"method":"textDocument/definition","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(callLine) + R"(,"character":16}}})");
    // Completion inside comment must return empty items.
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":5,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(commentLine) + R"(,"character":10}}})");
    // Incomplete edit via didChange to exercise last-good cache + lexical scope scan.
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(,"version":2},"contentChanges":[{"text":)" + jsonStr(editedSrc) + R"(}]}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":6,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotStructLine) + R"(,"character":14}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":7,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotTableLine) + R"(,"character":16}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":8,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotRowLine) + R"(,"character":16}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":9,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotSimdLine) + R"(,"character":14}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":10,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotImplLine) + R"(,"character":18}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":11,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(dotBuiltinLine)
                     + R"(,"character":16}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":12,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(uri) + R"(},"position":{"line":)" + std::to_string(blankBodyLine) + R"(,"character":4}}})");
    // didSave with messy text, then formatting request, then didClose, shutdown, exit.
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"text":)" + jsonStr(messySaved) + R"(}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":13,"method":"textDocument/formatting","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"options":{"tabSize":4,"insertSpaces":true}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":14,"method":"shutdown"})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");

    ProcResult res;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        res = runCommandWithStdin({selfHost->native.string(), "lsp"}, wire);
    }

    EXPECT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText;
    std::vector<JsonValue> msgs;
    std::string decodeErr;
    EXPECT_TRUE(decodeFramedMessages(res.stdoutText, msgs, decodeErr)) << decodeErr;
    if (!decodeErr.empty()) {
        return;
    }

    // Verify initialize capabilities including textDocumentSync.save.includeText.
    const JsonValue* initResp = findResponseById(msgs, 1);
    EXPECT_NE(initResp, nullptr);
    const JsonValue* caps = findPath(initResp, {"result", "capabilities"});
    EXPECT_NE(caps, nullptr);
    if (caps != nullptr) {
        const JsonValue* syncOpen = findPath(caps, {"textDocumentSync", "openClose"});
        const JsonValue* syncChange = findPath(caps, {"textDocumentSync", "change"});
        const JsonValue* syncSaveInc = findPath(caps, {"textDocumentSync", "save", "includeText"});
        const JsonValue* hoverProv = findPath(caps, {"hoverProvider"});
        const JsonValue* defProv = findPath(caps, {"definitionProvider"});
        const JsonValue* symProv = findPath(caps, {"documentSymbolProvider"});
        const JsonValue* fmtProv = findPath(caps, {"documentFormattingProvider"});
        const JsonValue* trig = findPath(caps, {"completionProvider", "triggerCharacters"});
        EXPECT_TRUE(syncOpen != nullptr && syncOpen->kind == JsonValue::Kind::Bool && syncOpen->boolVal);
        EXPECT_TRUE(syncChange != nullptr && syncChange->kind == JsonValue::Kind::Int && syncChange->intVal == 1);
        EXPECT_TRUE(syncSaveInc != nullptr && syncSaveInc->kind == JsonValue::Kind::Bool && syncSaveInc->boolVal);
        EXPECT_TRUE(hoverProv != nullptr && hoverProv->kind == JsonValue::Kind::Bool && hoverProv->boolVal);
        EXPECT_TRUE(defProv != nullptr && defProv->kind == JsonValue::Kind::Bool && defProv->boolVal);
        EXPECT_TRUE(symProv != nullptr && symProv->kind == JsonValue::Kind::Bool && symProv->boolVal);
        EXPECT_TRUE(fmtProv != nullptr && fmtProv->kind == JsonValue::Kind::Bool && fmtProv->boolVal);
        EXPECT_TRUE(trig != nullptr && trig->kind == JsonValue::Kind::Array && trig->arrVal.size() == 3U
                    && trig->arrVal[0].kind == JsonValue::Kind::String && trig->arrVal[0].strVal == "."
                    && trig->arrVal[1].kind == JsonValue::Kind::String && trig->arrVal[1].strVal == "/"
                    && trig->arrVal[2].kind == JsonValue::Kind::String && trig->arrVal[2].strVal == "@");
    }

    // Verify that the server emits publishDiagnostics notifications and clears diagnostics on didClose.
    size_t diagCount = 0;
    size_t fmtRespIdx = msgs.size();
    size_t shutdownRespIdx = msgs.size();
    bool sawEmptyCloseAfterFmt = false;
    bool lastDiagEmpty = false;
    for (size_t idx = 0; idx < msgs.size(); ++idx) {
        const auto& m = msgs[idx];
        const JsonValue* idVal = m.find("id");
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::Int) {
            if (idVal->intVal == 13) {
                fmtRespIdx = idx;
            } else if (idVal->intVal == 14) {
                shutdownRespIdx = idx;
            }
        }
        const JsonValue* meth = m.find("method");
        if (meth != nullptr && meth->kind == JsonValue::Kind::String
            && meth->strVal == "textDocument/publishDiagnostics") {
            ++diagCount;
            const JsonValue* diags = findPath(&m, {"params", "diagnostics"});
            const bool isEmpty = (diags != nullptr && diags->kind == JsonValue::Kind::Array && diags->arrVal.empty());
            lastDiagEmpty = isEmpty;
            if (isEmpty && idx > fmtRespIdx && idx < shutdownRespIdx) {
                sawEmptyCloseAfterFmt = true;
            }
        }
    }
    EXPECT_GE(diagCount, 3U);
    EXPECT_LT(fmtRespIdx, shutdownRespIdx);
    EXPECT_TRUE(lastDiagEmpty);
    EXPECT_TRUE(sawEmptyCloseAfterFmt);

    // Verify documentSymbol includes Point, Particles, helper, and use_all.
    const JsonValue* docSyms = findPath(findResponseById(msgs, 2), {"result"});
    EXPECT_TRUE(docSyms != nullptr && docSyms->kind == JsonValue::Kind::Array && docSyms->arrVal.size() >= 4U);

    // Verify hover on helper(p) mentions helper signature.
    const JsonValue* hoverVal = findPath(findResponseById(msgs, 3), {"result", "contents", "value"});
    EXPECT_TRUE(hoverVal != nullptr && hoverVal->kind == JsonValue::Kind::String
                && hoverVal->strVal.find("helper") != std::string::npos);

    // Verify definition on helper(p) jumps to fn helper line.
    const uint32_t helperDefLine = findZeroBasedLine(initialSrc, "fn helper(p: Point)");
    const JsonValue* defLine = findPath(findResponseById(msgs, 4), {"result", "range", "start", "line"});
    EXPECT_TRUE(defLine != nullptr && defLine->kind == JsonValue::Kind::Int
                && static_cast<uint32_t>(defLine->intVal) == helperDefLine);

    // Verify comment suppression returns zero completion items.
    const JsonValue* commentItems = findPath(findResponseById(msgs, 5), {"result", "items"});
    EXPECT_TRUE(commentItems != nullptr && commentItems->kind == JsonValue::Kind::Array
                && commentItems->arrVal.empty());

    // Verify strict Stria value projections + static/builtin completions on unfinished lines.
    EXPECT_NE(findCompletionItem(msgs, 6, "x"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 6, "y"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 6, "origin"), nullptr);

    EXPECT_NE(findCompletionItem(msgs, 7, "col"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 8, "px"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 8, "py"), nullptr);

    EXPECT_NE(findCompletionItem(msgs, 9, "x"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 9, "w"), nullptr);

    EXPECT_NE(findCompletionItem(msgs, 10, "origin"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 11, "new"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 11, "push"), nullptr);

    // Verify non-dot completion includes canonical keywords and in-scope locals, excluding sibling block local.
    EXPECT_NE(findCompletionItem(msgs, 12, "fn"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 12, "match"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 12, "row"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 12, "sibling_secret"), nullptr);

    // Verify formatting produces indented text edit.
    const JsonValue* fmtEdits = findPath(findResponseById(msgs, 13), {"result"});
    EXPECT_TRUE(fmtEdits != nullptr && fmtEdits->kind == JsonValue::Kind::Array && !fmtEdits->arrVal.empty());
    if (fmtEdits != nullptr && fmtEdits->kind == JsonValue::Kind::Array && !fmtEdits->arrVal.empty()) {
        const JsonValue* newText = findPath(&fmtEdits->arrVal[0], {"newText"});
        EXPECT_TRUE(newText != nullptr && newText->kind == JsonValue::Kind::String
                    && newText->strVal.find("    let a = 1\n") != std::string::npos);
    }

    // Verify LSP error handling for lifecycle, URI, and framing failures.
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult earlyExit =
            runCommandWithStdin({selfHost->native.string(), "lsp"}, frameRpc(R"({"jsonrpc":"2.0","method":"exit"})"));
        EXPECT_EQ(earlyExit.exitCode, 1);

        std::string negWire;
        negWire +=
            frameRpc(R"({"jsonrpc":"2.0","id":101,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":0,"character":0}}})");
        negWire += frameRpc(R"({"jsonrpc":"2.0","id":102,"method":"initialize","params":{}})");
        negWire += frameRpc(
            R"({"jsonrpc":"2.0","id":103,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///tmp/bad%ZZ.stria"},"position":{"line":0,"character":0}}})");
        negWire +=
            frameRpc(R"({"jsonrpc":"2.0","id":106,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":-1,"character":0}}})");
        negWire +=
            frameRpc(R"({"jsonrpc":"2.0","id":107,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":0,"character":1.5}}})");
        negWire +=
            frameRpc(R"({"jsonrpc":"2.0","id":108,"method":"textDocument/hover","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"position":{"line":4294967296,"character":0}}})");
        negWire += frameRpc(R"({"jsonrpc":"2.0","id":104,"method":"shutdown"})");
        negWire += frameRpc(
            R"({"jsonrpc":"2.0","id":105,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":)"
            + jsonStr(uri) + R"(}}})");
        negWire += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");

        const ProcResult negRes = runCommandWithStdin({selfHost->native.string(), "lsp"}, negWire);
        EXPECT_EQ(negRes.exitCode, 0) << negRes.stderrText;
        std::vector<JsonValue> negMsgs;
        std::string negErr;
        EXPECT_TRUE(decodeFramedMessages(negRes.stdoutText, negMsgs, negErr)) << negErr;
        if (negErr.empty()) {
            const JsonValue* preInitCode = findPath(findResponseById(negMsgs, 101), {"error", "code"});
            const JsonValue* preInitMsg = findPath(findResponseById(negMsgs, 101), {"error", "message"});
            EXPECT_TRUE(preInitCode != nullptr && preInitCode->kind == JsonValue::Kind::Int
                        && preInitCode->intVal == -32002);
            EXPECT_TRUE(preInitMsg != nullptr && preInitMsg->kind == JsonValue::Kind::String
                        && preInitMsg->strVal.find("not initialized") != std::string::npos);

            const JsonValue* badUriCode = findPath(findResponseById(negMsgs, 103), {"error", "code"});
            const JsonValue* badUriMsg = findPath(findResponseById(negMsgs, 103), {"error", "message"});
            EXPECT_TRUE(badUriCode != nullptr && badUriCode->kind == JsonValue::Kind::Int
                        && badUriCode->intVal == -32602);
            EXPECT_TRUE(badUriMsg != nullptr && badUriMsg->kind == JsonValue::Kind::String
                        && badUriMsg->strVal.find("invalid file URI") != std::string::npos);

            for (const int64_t badPosId : {int64_t{106}, int64_t{107}, int64_t{108}}) {
                const JsonValue* badPosCode = findPath(findResponseById(negMsgs, badPosId), {"error", "code"});
                const JsonValue* badPosMsg = findPath(findResponseById(negMsgs, badPosId), {"error", "message"});
                EXPECT_TRUE(badPosCode != nullptr && badPosCode->kind == JsonValue::Kind::Int
                            && badPosCode->intVal == -32602)
                    << "badPosId=" << badPosId;
                EXPECT_TRUE(badPosMsg != nullptr && badPosMsg->kind == JsonValue::Kind::String
                            && badPosMsg->strVal.find("position") != std::string::npos)
                    << "badPosId=" << badPosId;
            }

            const JsonValue* postShutCode = findPath(findResponseById(negMsgs, 105), {"error", "code"});
            const JsonValue* postShutMsg = findPath(findResponseById(negMsgs, 105), {"error", "message"});
            EXPECT_TRUE(postShutCode != nullptr && postShutCode->kind == JsonValue::Kind::Int
                        && postShutCode->intVal == -32600);
            EXPECT_TRUE(postShutMsg != nullptr && postShutMsg->kind == JsonValue::Kind::String
                        && postShutMsg->strVal.find("shutting down") != std::string::npos);
        }

        const ProcResult hugeFrame =
            runCommandWithStdin({selfHost->native.string(), "lsp"}, "Content-Length: 999999999999\r\n\r\n");
        EXPECT_EQ(hugeFrame.exitCode, 0);
        std::vector<JsonValue> hugeMsgs;
        std::string hugeErr;
        EXPECT_TRUE(decodeFramedMessages(hugeFrame.stdoutText, hugeMsgs, hugeErr)) << hugeErr;
        EXPECT_FALSE(hugeMsgs.empty());
        if (!hugeMsgs.empty()) {
            const JsonValue* code = findPath(&hugeMsgs[0], {"error", "code"});
            const JsonValue* msg = findPath(&hugeMsgs[0], {"error", "message"});
            EXPECT_TRUE(code != nullptr && code->kind == JsonValue::Kind::Int && code->intVal == -32700);
            EXPECT_TRUE(msg != nullptr && msg->kind == JsonValue::Kind::String
                        && msg->strVal.find("oversized") != std::string::npos);
        }
    }
}

TEST(SelfHostToolingTest, McpEndToEndNdjsonAndFramedSessions)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto selfHost = StriaTest::ensureSelfHostNative();
    EXPECT_TRUE(selfHost.has_value()) << (selfHost.has_value() ? "" : selfHost.error());
    if (!selfHost.has_value()) {
        return;
    }

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_mcp");
    EXPECT_FALSE(root.empty());
    if (root.empty()) {
        return;
    }
    const StriaTest::TempDirGuard guard(root);

    const auto okPath = guard.path() / "ok.stria";
    const auto badPath = guard.path() / "bad.stria";
    const auto hdrPath = guard.path() / "api.h";
    const auto hppPath = guard.path() / "api.hpp";

    EXPECT_TRUE(StriaTest::writeTextFile(okPath,
                                         "module ok\n"
                                         "cap Io { fn flush() }\n"
                                         "@repr(C)\n"
                                         "pub struct Pair { a: i32, b: i64 }\n"
                                         "pub fn work(p: Pair) -> i32 needs Io {\n"
                                         "    Io.flush()\n"
                                         "    p.a\n"
                                         "}\n"));
    EXPECT_TRUE(StriaTest::writeTextFile(badPath, "module bad\nfn broken() -> i32 { true }\n"));
    EXPECT_TRUE(StriaTest::writeTextFile(hdrPath, "struct CBox { int v; };\nint cbox_get(int x);\n"));
    EXPECT_TRUE(StriaTest::writeTextFile(hppPath, "namespace demo { struct CppBox { int v; }; }\n"));

    std::string ndjsonWire;
    ndjsonWire += R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","method":"notifications/initialized"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":2,"method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":3,"method":"tools/list"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stria_check","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(}}})"
          "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"stria_check","arguments":{"path":)"
        + jsonStr(badPath.string())
        + R"(}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"stria_query_symbols","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"stria_query_type","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(,"name":"work"}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"stria_query_layout","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(,"type_name":"Pair"}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"stria_query_cap_trace","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(,"fn_name":"work","cap":"Io"}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"stria_query_ir","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(,"fn_name":"work"}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"stria_query_c","arguments":{"path":)"
        + jsonStr(hdrPath.string())
        + R"(}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"stria_query_cpp","arguments":{"path":)"
        + jsonStr(hppPath.string())
        + R"(,"std":"c++20"}}})"
          "\n";
    // Send invalid tool calls and malformed JSON-RPC messages.
    ndjsonWire += R"({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}})"
                  "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"stria_query_type","arguments":{"path":)"
        + jsonStr(okPath.string())
        + R"(}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"stria_query_cpp","arguments":{"path":)"
        + jsonStr(hppPath.string())
        + R"(,"std":"bad;flag"}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"stria_query_c","arguments":{"path":)"
        + jsonStr(hdrPath.string())
        + R"(,"include_dirs":["foo\\bar"]}}})"
          "\n";
    ndjsonWire +=
        R"({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"stria_check","arguments":{"path":"bad\u0000path.stria"}}})"
        "\n";
    ndjsonWire += "{malformed json\n";
    ndjsonWire += R"({"jsonrpc":"1.0","id":18,"method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":19,"method":"bogus/method"})"
                  "\n";
    // Exercise exact 64-bit integer, string, null, and invalid fractional JSON-RPC IDs via std/json.
    ndjsonWire += R"({"jsonrpc":"2.0","id":-9223372036854775808,"method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":18446744073709551615,"method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":"req-str-1","method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":null,"method":"ping"})"
                  "\n";
    ndjsonWire += R"({"jsonrpc":"2.0","id":1.5,"method":"ping"})"
                  "\n";

    ProcResult res;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        res = runCommandWithStdin({selfHost->native.string(), "mcp"}, ndjsonWire);
    }

    EXPECT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText;
    std::vector<JsonValue> msgs;
    std::string decodeErr;
    EXPECT_TRUE(decodeNdjsonMessages(res.stdoutText, msgs, decodeErr)) << decodeErr << "\nraw:\n" << res.stdoutText;
    if (!decodeErr.empty()) {
        return;
    }

    // Verify initialize + ping.
    const JsonValue* serverName = findPath(findResponseById(msgs, 1), {"result", "serverInfo", "name"});
    EXPECT_TRUE(serverName != nullptr && serverName->kind == JsonValue::Kind::String && serverName->strVal == "stria");
    EXPECT_NE(findPath(findResponseById(msgs, 2), {"result"}), nullptr);

    // Verify tools/list returns the exact 9 tools matching the bootstrap MCP server.
    const JsonValue* toolsArr = findPath(findResponseById(msgs, 3), {"result", "tools"});
    EXPECT_TRUE(toolsArr != nullptr && toolsArr->kind == JsonValue::Kind::Array);
    if (toolsArr != nullptr && toolsArr->kind == JsonValue::Kind::Array) {
        std::vector<std::string> names;
        for (const auto& t : toolsArr->arrVal) {
            const JsonValue* n = findPath(&t, {"name"});
            const JsonValue* schema = findPath(&t, {"inputSchema", "type"});
            EXPECT_TRUE(schema != nullptr && schema->kind == JsonValue::Kind::String && schema->strVal == "object");
            if (n != nullptr && n->kind == JsonValue::Kind::String) {
                names.push_back(n->strVal);
            }
        }
        const std::vector<std::string> expectedTools = {
            "stria_check",   "stria_query_symbols", "stria_query_type", "stria_query_layout", "stria_query_cap_trace",
            "stria_query_c", "stria_query_cpp",     "stria_query_ir",   "stria_query_shader",
        };
        EXPECT_EQ(names, expectedTools);
    }

    // Verify positive tool call payloads.
    auto checkToolText = [&](int64_t id, bool expectIsError, std::string_view expectedSubstr) {
        const JsonValue* resp = findResponseById(msgs, id);
        EXPECT_NE(resp, nullptr) << "missing response id=" << id;
        if (resp == nullptr) {
            return;
        }
        const JsonValue* isErr = findPath(resp, {"result", "isError"});
        EXPECT_TRUE(isErr != nullptr && isErr->kind == JsonValue::Kind::Bool && isErr->boolVal == expectIsError)
            << "id=" << id;
        const JsonValue* content = findPath(resp, {"result", "content"});
        EXPECT_TRUE(content != nullptr && content->kind == JsonValue::Kind::Array && !content->arrVal.empty())
            << "id=" << id;
        if (content != nullptr && content->kind == JsonValue::Kind::Array && !content->arrVal.empty()) {
            const JsonValue* text = findPath(&content->arrVal[0], {"text"});
            EXPECT_TRUE(text != nullptr && text->kind == JsonValue::Kind::String
                        && text->strVal.find(expectedSubstr) != std::string::npos)
                << "id=" << id << " text=" << (text != nullptr ? text->strVal : "<null>");
        }
    };

    checkToolText(4, false, "\"ok\":true");
    checkToolText(5, false, "\"ok\":false");
    checkToolText(6, false, "\"work\"");
    checkToolText(7, false, "fn work");
    checkToolText(8, false, "\"size\":16");
    checkToolText(9, false, "\"Io\"");
    checkToolText(10, false, "\"ok\":true");
    checkToolText(11, false, "cbox_get");
    checkToolText(12, false, "CppBox");

    // Verify error responses carry explicit diagnostic messages.
    const JsonValue* err13 = findPath(findResponseById(msgs, 13), {"error", "message"});
    EXPECT_TRUE(err13 != nullptr && err13->kind == JsonValue::Kind::String
                && err13->strVal.find("unknown tool") != std::string::npos);

    const JsonValue* err14 = findPath(findResponseById(msgs, 14), {"error", "message"});
    EXPECT_TRUE(err14 != nullptr && err14->kind == JsonValue::Kind::String
                && err14->strVal.find("missing") != std::string::npos);

    checkToolText(15, true, "unsafe");
    checkToolText(16, true, "unsafe");
    checkToolText(17, true, "embedded NUL");

    // Verify JSON-RPC protocol error codes (-32700, -32600, -32601).
    bool sawParseError = false;
    for (const auto& m : msgs) {
        const JsonValue* code = findPath(&m, {"error", "code"});
        const JsonValue* msg = findPath(&m, {"error", "message"});
        if (code != nullptr && code->kind == JsonValue::Kind::Int && code->intVal == -32700 && msg != nullptr
            && msg->kind == JsonValue::Kind::String && msg->strVal.find("Parse error") != std::string::npos) {
            sawParseError = true;
        }
    }
    EXPECT_TRUE(sawParseError);

    const JsonValue* err18Code = findPath(findResponseById(msgs, 18), {"error", "code"});
    const JsonValue* err18Msg = findPath(findResponseById(msgs, 18), {"error", "message"});
    EXPECT_TRUE(err18Code != nullptr && err18Code->kind == JsonValue::Kind::Int && err18Code->intVal == -32600);
    EXPECT_TRUE(err18Msg != nullptr && err18Msg->kind == JsonValue::Kind::String
                && err18Msg->strVal.find("Invalid Request") != std::string::npos);

    const JsonValue* err19Code = findPath(findResponseById(msgs, 19), {"error", "code"});
    const JsonValue* err19Msg = findPath(findResponseById(msgs, 19), {"error", "message"});
    EXPECT_TRUE(err19Code != nullptr && err19Code->kind == JsonValue::Kind::Int && err19Code->intVal == -32601);
    EXPECT_TRUE(err19Msg != nullptr && err19Msg->kind == JsonValue::Kind::String
                && err19Msg->strVal.find("Method not found") != std::string::npos);

    // Verify exact 64-bit integer, string, null, and invalid fractional JSON-RPC IDs.
    EXPECT_NE(findPath(findResponseById(msgs, INT64_MIN), {"result"}), nullptr);
    bool sawU64MaxId = false;
    bool sawStrId = false;
    bool sawNullIdResult = false;
    bool sawInvalidIdErr = false;
    for (const auto& m : msgs) {
        const JsonValue* idVal = m.find("id");
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::Uint && idVal->uintVal == UINT64_MAX
            && m.find("result") != nullptr) {
            sawU64MaxId = true;
        }
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::String && idVal->strVal == "req-str-1"
            && m.find("result") != nullptr) {
            sawStrId = true;
        }
        if (idVal != nullptr && idVal->kind == JsonValue::Kind::Null && m.find("result") != nullptr) {
            sawNullIdResult = true;
        }
        const JsonValue* code = findPath(&m, {"error", "code"});
        const JsonValue* msg = findPath(&m, {"error", "message"});
        if (code != nullptr && code->kind == JsonValue::Kind::Int && code->intVal == -32600 && msg != nullptr
            && msg->kind == JsonValue::Kind::String && msg->strVal.find("invalid 'id'") != std::string::npos) {
            sawInvalidIdErr = true;
        }
    }
    EXPECT_TRUE(sawU64MaxId);
    EXPECT_TRUE(sawStrId);
    EXPECT_TRUE(sawNullIdResult);
    EXPECT_TRUE(sawInvalidIdErr);

    // Verify Content-Length framing and header error handling on MCP stdio.
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const std::string framedWire = frameRpc(R"({"jsonrpc":"2.0","id":99,"method":"ping"})");
        const ProcResult framedRes = runCommandWithStdin({selfHost->native.string(), "mcp"}, framedWire);
        EXPECT_EQ(framedRes.exitCode, 0) << framedRes.stderrText;
        std::vector<JsonValue> framedMsgs;
        std::string fErr;
        EXPECT_TRUE(decodeFramedMessages(framedRes.stdoutText, framedMsgs, fErr)) << fErr;
        EXPECT_NE(findPath(findResponseById(framedMsgs, 99), {"result"}), nullptr);

        const ProcResult hugeMcp =
            runCommandWithStdin({selfHost->native.string(), "mcp"}, "Content-Length: 999999999999\r\n\r\n");
        EXPECT_EQ(hugeMcp.exitCode, 0);
        std::vector<JsonValue> hugeMsgs;
        std::string hErr;
        EXPECT_TRUE(decodeFramedMessages(hugeMcp.stdoutText, hugeMsgs, hErr)) << hErr;
        EXPECT_FALSE(hugeMsgs.empty());
        if (!hugeMsgs.empty()) {
            const JsonValue* code = findPath(&hugeMsgs[0], {"error", "code"});
            EXPECT_TRUE(code != nullptr && code->kind == JsonValue::Kind::Int && code->intVal == -32700);
        }

        const ProcResult dupMcp = runCommandWithStdin({selfHost->native.string(), "mcp"},
                                                      "Content-Length: 10\r\nContent-Length: 10\r\n\r\n0123456789");
        EXPECT_EQ(dupMcp.exitCode, 0);
        std::vector<JsonValue> dupMsgs;
        std::string dErr;
        EXPECT_TRUE(decodeFramedMessages(dupMcp.stdoutText, dupMsgs, dErr)) << dErr;
        EXPECT_FALSE(dupMsgs.empty());
        if (!dupMsgs.empty()) {
            const JsonValue* code = findPath(&dupMsgs[0], {"error", "code"});
            EXPECT_TRUE(code != nullptr && code->kind == JsonValue::Kind::Int && code->intVal == -32700);
        }
    }
}

TEST(SelfHostToolingTest, LspIndexedReceiverAndStrTraitCompletions)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    EXPECT_TRUE(selfHost.has_value()) << (selfHost.has_value() ? "" : selfHost.error());
    if (!selfHost.has_value()) {
        return;
    }

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto root = StriaTest::makeUniqueTempDir("stria_sh_lsp_idx");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto modelPath = guard.path() / "model.stria";
    const auto appPath = guard.path() / "app.stria";
    const auto noTraitsPath = guard.path() / "no_traits.stria";
    const auto neverCleanPath = guard.path() / "never_clean.stria";
    const std::string appUri = makeFileUri(appPath);
    const std::string noTraitsUri = makeFileUri(noTraitsPath);
    const std::string neverCleanUri = makeFileUri(neverCleanPath);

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

    const std::string marker = "    _n + usize.from(_local_sr.wrong_field) + usize.from(_p.col.line) + _h\n";
    const uint32_t probeLine = findZeroBasedLine(cleanAppSrc, marker);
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

    std::string wire;
    wire += frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"initialized","params":{}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                 + jsonStr(appUri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(cleanAppSrc) + R"(}}})");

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
        wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                         + jsonStr(appUri) + R"(,"version":)" + std::to_string(ver++)
                         + R"(},"contentChanges":[{"text":)" + jsonStr(edited) + R"(}]}})");
        wire += frameRpc(R"({"jsonrpc":"2.0","id":)" + std::to_string(p.id)
                         + R"(,"method":"textDocument/completion","params":{"textDocument":{"uri":)" + jsonStr(appUri)
                         + R"(},"position":{"line":)" + std::to_string(probeLine + extraLines) + R"(,"character":)"
                         + std::to_string(colChar) + R"(}}})");
    }

    // Verify `Str.` returns 0 items when `std/traits` is not imported.
    std::string noTraitsEdited = noTraitsSrc;
    const std::string ntMarker = "    let _n = Slice.len(s)\n";
    const size_t ntPos = noTraitsEdited.find(ntMarker);
    ASSERT_NE(ntPos, std::string::npos);
    noTraitsEdited.insert(ntPos + ntMarker.size(), "    Str.\n");
    const uint32_t ntLine = findZeroBasedLine(noTraitsEdited, "    Str.\n");
    ASSERT_NE(ntLine, UINT32_MAX);
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + jsonStr(noTraitsUri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(noTraitsSrc)
                     + R"(}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                     + jsonStr(noTraitsUri) + R"(,"version":2},"contentChanges":[{"text":)" + jsonStr(noTraitsEdited)
                     + R"(}]}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","id":32,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                 + jsonStr(noTraitsUri) + R"(},"position":{"line":)" + std::to_string(ntLine) + R"(,"character":8}}})");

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
    const uint32_t ncLine = findZeroBasedLine(neverCleanSrc, "    cur.col.\n");
    ASSERT_NE(ncLine, UINT32_MAX);
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + jsonStr(neverCleanUri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(neverCleanSrc)
                     + R"(}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":33,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + jsonStr(neverCleanUri) + R"(},"position":{"line":)" + std::to_string(ncLine)
                     + R"(,"character":12}}})");

    // Also test the exact compiler/src/sema/sema.stria `ck.out[0usize].` scenario in `make_fn_type_from_fn_info`.
    const auto semaPath = std::filesystem::path(STRIA_SOURCE_DIR) / "compiler" / "src" / "sema" / "sema.stria";
    const std::string semaUri = makeFileUri(semaPath);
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
    const uint32_t semaProbeLine = findZeroBasedLine(semaEdited, semaProbe + "\n");
    ASSERT_NE(semaProbeLine, UINT32_MAX);

    wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                     + jsonStr(semaUri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(semaSrc) + R"(}}})");
    wire +=
        frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                 + jsonStr(semaUri) + R"(,"version":2},"contentChanges":[{"text":)" + jsonStr(semaEdited) + R"(}]}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":20,"method":"textDocument/completion","params":{"textDocument":{"uri":)"
                     + jsonStr(semaUri) + R"(},"position":{"line":)" + std::to_string(semaProbeLine)
                     + R"(,"character":)" + std::to_string(semaProbe.size()) + R"(}}})");
    wire += frameRpc(R"({"jsonrpc":"2.0","id":99,"method":"shutdown"})");
    wire += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");

    ProcResult res;
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        res = runCommandWithStdin({selfHost->native.string(), "lsp"}, wire);
    }
    ASSERT_EQ(res.exitCode, 0) << "stderr:\n" << res.stderrText;

    std::vector<JsonValue> msgs;
    std::string decodeErr;
    ASSERT_TRUE(decodeFramedMessages(res.stdoutText, msgs, decodeErr)) << decodeErr;

    auto itemCount = [&](int64_t reqId) -> size_t {
        const JsonValue* arr = findPath(findResponseById(msgs, reqId), {"result", "items"});
        if (arr == nullptr || arr->kind != JsonValue::Kind::Array) {
            return SIZE_MAX;
        }
        return arr->arrVal.size();
    };

    // ck.out[0usize]. -> SemaResult fields only (no global names).
    EXPECT_EQ(itemCount(10), 2U);
    EXPECT_NE(findCompletionItem(msgs, 10, "types"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 10, "fn_count"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 10, "ck"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 10, "fn"), nullptr);

    // ck.out[0usize].types.structs[0usize]. -> StructInfo fields only.
    EXPECT_EQ(itemCount(11), 2U);
    EXPECT_NE(findCompletionItem(msgs, 11, "name"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 11, "is_pub"), nullptr);

    // arr[idx[0usize]]. / sl[0usize]. / pair.0[0usize]. / matrix[0usize][0usize]. / view(arr) / multiline index.
    for (int64_t rid : {12, 13, 14, 18, 24, 25}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "name"), nullptr) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "is_pub"), nullptr) << "reqId=" << rid;
    }

    // Unresolvable dot receivers return 0 items instead of global names.
    for (int64_t rid : {15, 26, 27, 28, 29, 30}) {
        EXPECT_EQ(itemCount(rid), 0U) << "reqId=" << rid;
    }

    // Range operator `0..` keeps general completion active.
    EXPECT_NE(findCompletionItem(msgs, 31, "ck"), nullptr);

    // Nested table `.col.` completions (`world.entities.col.` and `slots[0usize].col.`).
    for (int64_t rid : {19, 21}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "hp"), nullptr) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "speed"), nullptr) << "reqId=" << rid;
    }

    // Struct with a field named `col` resolves through its normal field on both Sema-assisted and pure AST fallback.
    for (int64_t rid : {22, 33}) {
        EXPECT_EQ(itemCount(rid), 2U) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "line"), nullptr) << "reqId=" << rid;
        EXPECT_NE(findCompletionItem(msgs, rid, "offset"), nullptr) << "reqId=" << rid;
    }

    // Newly declared local with imported type preserves owning module across fields.
    EXPECT_EQ(itemCount(23), 2U);
    EXPECT_NE(findCompletionItem(msgs, 23, "types"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 23, "fn_count"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 23, "wrong_field"), nullptr);

    // Str. with `import std/traits` returns trait methods. Value `s.` and Str. without std/traits return 0 items.
    EXPECT_NE(findCompletionItem(msgs, 16, "eq"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 16, "cmp"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 16, "hash"), nullptr);
    EXPECT_EQ(itemCount(17), 0U);
    EXPECT_EQ(itemCount(32), 0U);

    // Real compiler/src/sema/sema.stria `ck.out[0usize].` returns SemaResult fields and never globals.
    EXPECT_NE(findCompletionItem(msgs, 20, "types"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 20, "fns"), nullptr);
    EXPECT_NE(findCompletionItem(msgs, 20, "locals"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 20, "ck"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 20, "fn_idx"), nullptr);
    EXPECT_EQ(findCompletionItem(msgs, 20, "fn"), nullptr);
}

TEST(SelfHostToolingTest, LspCodeActionsEndToEnd)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());

    const auto root = StriaTest::makeUniqueTempDir("stria_sh_lsp_ca");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    ASSERT_TRUE(
        StriaTest::writeTextFile(guard.path() / "stria.toml", "[package]\nname = \"shca\"\nversion = \"0.1.0\"\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/hidden.stria",
                                         "module hidden\n"
                                         "pub enum HiddenErr { Boom }\n"
                                         "pub cap HiddenCap { fn ping() }\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/net.stria",
                                         "module net\n"
                                         "import hidden\n"
                                         "pub enum NetErr { Down }\n"
                                         "pub cap Socket { fn ping() }\n"
                                         "pub fn call_net() -> i32 needs Socket fails NetErr {\n"
                                         "    Socket.ping()\n"
                                         "    fail NetErr.Down\n"
                                         "}\n"
                                         "pub fn call_hidden() -> i32 needs hidden.HiddenCap fails hidden.HiddenErr {\n"
                                         "    hidden.HiddenCap.ping()\n"
                                         "    fail hidden.HiddenErr.Boom\n"
                                         "}\n"));
    const auto mainPath = guard.path() / "src/main.stria";
    const std::string uri = Stria::encodeFileUri(mainPath);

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

    auto runCase = [&](const std::string& src, std::string_view needle, std::string_view expectedTitle,
                       std::string_view expectedNewTextSubstr, std::string* outFixed = nullptr) {
        ASSERT_TRUE(StriaTest::writeTextFile(mainPath, src));
        const uint32_t line = findZeroBasedLine(src, needle);
        ASSERT_NE(line, UINT32_MAX);

        std::string wire1;
        wire1 += frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
        wire1 += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                          + jsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(src) + R"(}}})");
        wire1 +=
            frameRpc(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"range":{"start":{"line":)" + std::to_string(line)
                     + R"(,"character":0},"end":{"line":)" + std::to_string(line)
                     + R"(,"character":80}},"context":{"diagnostics":[]}}})");
        wire1 +=
            frameRpc(R"({"jsonrpc":"2.0","id":3,"method":"textDocument/codeAction","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"range":{"start":{"line":)" + std::to_string(line)
                     + R"(,"character":0},"end":{"line":)" + std::to_string(line)
                     + R"(,"character":80}},"context":{"diagnostics":[],"only":["refactor"]}}})");
        wire1 +=
            frameRpc(R"({"jsonrpc":"2.0","id":4,"method":"textDocument/codeAction","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"range":{"start":{"line":)" + std::to_string(line)
                     + R"(,"character":0},"end":{"line":)" + std::to_string(line)
                     + R"(,"character":80}},"context":{"diagnostics":[],"only":["quickfix.organizeImports"]}}})");
        wire1 += frameRpc(R"({"jsonrpc":"2.0","id":5,"method":"shutdown"})");
        wire1 += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");

        const ProcResult res1 = runCommandWithStdin({selfHost->native.string(), "lsp"}, wire1);
        ASSERT_EQ(res1.exitCode, 0) << res1.stderrText;
        std::vector<JsonValue> msgs1;
        std::string decodeErr;
        ASSERT_TRUE(decodeFramedMessages(res1.stdoutText, msgs1, decodeErr)) << decodeErr;

        // Verify initialize advertises codeActionProvider.
        const JsonValue* kinds =
            findPath(findResponseById(msgs1, 1), {"result", "capabilities", "codeActionProvider", "codeActionKinds"});
        ASSERT_NE(kinds, nullptr);
        ASSERT_EQ(kinds->kind, JsonValue::Kind::Array);
        ASSERT_FALSE(kinds->arrVal.empty());
        EXPECT_EQ(kinds->arrVal[0].strVal, "quickfix");

        // Verify `only: ["refactor"]` and narrower `only: ["quickfix.organizeImports"]` filter out quickfixes.
        for (int64_t fid : {3, 4}) {
            const JsonValue* filtered = findPath(findResponseById(msgs1, fid), {"result"});
            ASSERT_NE(filtered, nullptr);
            ASSERT_EQ(filtered->kind, JsonValue::Kind::Array);
            EXPECT_TRUE(filtered->arrVal.empty()) << "filter req=" << fid;
        }

        const JsonValue* acts = findPath(findResponseById(msgs1, 2), {"result"});
        ASSERT_NE(acts, nullptr);
        ASSERT_EQ(acts->kind, JsonValue::Kind::Array);
        ASSERT_FALSE(acts->arrVal.empty()) << "expected code action for: " << expectedTitle;
        const JsonValue* chosen = nullptr;
        for (const auto& act : acts->arrVal) {
            const JsonValue* t = findPath(&act, {"title"});
            if (t != nullptr && t->kind == JsonValue::Kind::String && t->strVal == expectedTitle) {
                chosen = &act;
                break;
            }
        }
        ASSERT_NE(chosen, nullptr) << "no code action matching: " << expectedTitle;
        const JsonValue* actKind = findPath(chosen, {"kind"});
        ASSERT_NE(actKind, nullptr);
        ASSERT_EQ(actKind->kind, JsonValue::Kind::String);
        EXPECT_EQ(actKind->strVal, "quickfix");
        const JsonValue* actPref = findPath(chosen, {"isPreferred"});
        ASSERT_NE(actPref, nullptr);
        ASSERT_EQ(actPref->kind, JsonValue::Kind::Bool);
        EXPECT_TRUE(actPref->boolVal);

        const JsonValue* changes = findPath(chosen, {"edit", "changes"});
        ASSERT_NE(changes, nullptr);
        const JsonValue* edits = changes->find(uri);
        ASSERT_NE(edits, nullptr);
        ASSERT_EQ(edits->kind, JsonValue::Kind::Array);
        ASSERT_FALSE(edits->arrVal.empty());
        const JsonValue* newTextVal = findPath(&edits->arrVal[0], {"newText"});
        ASSERT_NE(newTextVal, nullptr);
        ASSERT_EQ(newTextVal->kind, JsonValue::Kind::String);
        EXPECT_NE(newTextVal->strVal.find(expectedNewTextSubstr), std::string::npos);

        std::string fixed = src;
        ASSERT_TRUE(applyEdits(*chosen, fixed));
        if (outFixed != nullptr) {
            *outFixed = fixed;
        }

        std::string wire2;
        wire2 += frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
        wire2 += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                          + jsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(src) + R"(}}})");
        wire2 += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":)"
                          + jsonStr(uri) + R"(,"version":2},"contentChanges":[{"text":)" + jsonStr(fixed) + R"(}]}})");
        wire2 += frameRpc(R"({"jsonrpc":"2.0","id":2,"method":"shutdown"})");
        wire2 += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");

        const ProcResult res2 = runCommandWithStdin({selfHost->native.string(), "lsp"}, wire2);
        ASSERT_EQ(res2.exitCode, 0) << res2.stderrText;
        std::vector<JsonValue> msgs2;
        ASSERT_TRUE(decodeFramedMessages(res2.stdoutText, msgs2, decodeErr)) << decodeErr;
        const JsonValue* lastDiags = nullptr;
        for (const auto& m : msgs2) {
            const JsonValue* meth = findPath(&m, {"method"});
            if (meth != nullptr && meth->kind == JsonValue::Kind::String
                && meth->strVal == "textDocument/publishDiagnostics") {
                lastDiags = findPath(&m, {"params", "diagnostics"});
            }
        }
        ASSERT_NE(lastDiags, nullptr);
        EXPECT_TRUE(lastDiags->arrVal.empty()) << "fixed source still had diagnostics:\n" << fixed;
    };

    auto runNoActionCase = [&](const std::string& src, std::string_view needle) {
        ASSERT_TRUE(StriaTest::writeTextFile(mainPath, src));
        const uint32_t line = findZeroBasedLine(src, needle);
        ASSERT_NE(line, UINT32_MAX);
        std::string wire;
        wire += frameRpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
        wire += frameRpc(R"({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":)"
                         + jsonStr(uri) + R"(,"languageId":"stria","version":1,"text":)" + jsonStr(src) + R"(}}})");
        wire +=
            frameRpc(R"({"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":)"
                     + jsonStr(uri) + R"(},"range":{"start":{"line":)" + std::to_string(line)
                     + R"(,"character":0},"end":{"line":)" + std::to_string(line)
                     + R"(,"character":80}},"context":{"diagnostics":[]}}})");
        wire += frameRpc(R"({"jsonrpc":"2.0","id":3,"method":"shutdown"})");
        wire += frameRpc(R"({"jsonrpc":"2.0","method":"exit"})");
        const ProcResult res = runCommandWithStdin({selfHost->native.string(), "lsp"}, wire);
        ASSERT_EQ(res.exitCode, 0) << res.stderrText;
        std::vector<JsonValue> msgs;
        std::string decodeErr;
        ASSERT_TRUE(decodeFramedMessages(res.stdoutText, msgs, decodeErr)) << decodeErr;
        const JsonValue* acts = findPath(findResponseById(msgs, 2), {"result"});
        ASSERT_NE(acts, nullptr);
        ASSERT_EQ(acts->kind, JsonValue::Kind::Array);
        EXPECT_TRUE(acts->arrVal.empty()) << "expected no quick-fix for needle: " << needle;
    };

    // 1. Missing `needs` on function with no `needs` clause.
    runCase("module main\nfn f() -> u64 {\n    Clock.now_ns()\n}\nfn main() {}\n", "Clock.now_ns()",
            "Add `needs Clock` to function signature", " needs Clock");

    // 2. Missing `needs` on function that already has `needs Alloc`.
    runCase(
        "module main\nfn f() -> u64 needs Alloc {\n    let _ = String.from_str(\"a\")\n    Clock.now_ns()\n}\nfn "
        "main() {}\n",
        "Clock.now_ns()", "Add `needs Clock` to function signature", ", Clock");

    // 3. Missing `needs` on function with `fails IoErr` (inserts before `fails`).
    runCase("module main\nenum IoErr { Bad }\nfn f() -> u64 fails IoErr {\n    Clock.now_ns()\n}\nfn main() {}\n",
            "Clock.now_ns()", "Add `needs Clock` to function signature", " needs Clock");

    // 4. Unhandled `?` on function with no `fails` clause.
    runCase(
        "module main\nenum IoErr { Bad }\nfn g() -> i32 fails IoErr { fail IoErr.Bad }\nfn f() -> i32 {\n    "
        "g()?\n}\nfn main() {}\n",
        "g()?", "Add `fails IoErr` to function signature", " fails IoErr");

    // 5. Unhandled `?` on function with existing `fails IoErr` calling `fails AppErr` (error-set alias).
    runCase(
        "module main\nenum IoErr { Bad }\nenum ParseErr { Bad }\ntype AppErr = IoErr | ParseErr\nfn g() -> i32 fails "
        "AppErr { fail ParseErr.Bad }\nfn f() -> i32 fails IoErr {\n    g()?\n}\nfn main() {}\n",
        "g()?", "Add `fails ParseErr` to function signature", " | ParseErr");

    // 6. `fail` in infallible function (`E_SEMA_FAIL_IN_INFALLIBLE`).
    runCase("module main\nenum IoErr { Bad }\nfn f() {\n    fail IoErr.Bad\n}\nfn main() {}\n", "fail IoErr.Bad",
            "Add `fails IoErr` to function signature", " fails IoErr");

    // 7. Function with `requires` and `ensures` contracts (inserts before contracts).
    std::string fixedContracts;
    runCase(
        "module main\nenum IoErr { Bad }\nfn g(x: i32) -> i32 fails IoErr { if x == 0 { fail IoErr.Bad } x }\nfn f(x: "
        "i32) -> i32 needs Alloc requires(x > 0) ensures(true) {\n    let _ = String.from_str(\"ok\")\n    "
        "g(x)?\n}\nfn main() {}\n",
        "g(x)?", "Add `fails IoErr` to function signature", " fails IoErr", &fixedContracts);
    EXPECT_NE(fixedContracts.find("needs Alloc fails IoErr requires(x > 0)"), std::string::npos) << fixedContracts;

    // 8. Module-qualified missing capability and error (`net.Socket`, `net.NetErr`), even when shadowed locally.
    runCase(
        "module main\nimport net\ncap Socket { fn ping() }\nfn f() -> i32 fails net.NetErr {\n    net.call_net()?\n}\n"
        "fn main() {}\n",
        "net.call_net()?", "Add `needs net.Socket` to function signature", " needs net.Socket");
    runCase("module main\nimport net\nfn f() -> i32 needs net.Socket {\n    net.call_net()?\n}\nfn main() {}\n",
            "net.call_net()?", "Add `fails net.NetErr` to function signature", " fails net.NetErr");

    // 9. Suppress outer-function quick-fixes for nested lambda errors, Scratch on main, unimported items, and
    // non-Affine fail.
    runNoActionCase(
        "module main\nenum IoErr { Bad }\nfn run_cb(cb: fn() -> i32) -> i32 { cb() }\nfn outer() -> i32 {\n    "
        "run_cb(|| { fail IoErr.Bad })\n}\nfn main() {}\n",
        "fail IoErr.Bad");
    runNoActionCase("module main\nfn main() {\n    let _ = TempStr.from_str(\"hi\")\n}\n", "TempStr.from_str");
    runNoActionCase("module main\nimport net\nfn f() -> i32 {\n    net.call_hidden()?\n}\nfn main() {}\n",
                    "net.call_hidden()?");
    runNoActionCase("module main\nfn bad() {\n    fail \"msg\"\n}\nfn main() {}\n", "fail \"msg\"");
}

#endif

} // namespace SelfHostToolingTestDetail
