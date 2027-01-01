// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "LinearRegex.h"
#include "McpServer.h"
#include "Query.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

using Stria::JsonValue;
using Stria::parseJson;
using StriaTest::ProcResult;
using StriaTest::runCommand;

// Checked JSON accessors so test failures never dereference null or index out of bounds.
const JsonValue* getField(const JsonValue& obj, std::string_view key, JsonValue::Kind expectedKind)
{
    if (obj.kind != JsonValue::Kind::Object) {
        ADD_FAILURE() << "expected JSON object when looking up key '" << key << "'";
        return nullptr;
    }
    const JsonValue* v = obj.find(key);
    if (v == nullptr) {
        ADD_FAILURE() << "missing JSON field '" << key << "'";
        return nullptr;
    }
    if (v->kind != expectedKind) {
        ADD_FAILURE() << "JSON field '" << key << "' has unexpected kind " << static_cast<unsigned>(v->kind)
                      << " (expected " << static_cast<unsigned>(expectedKind) << ")";
        return nullptr;
    }
    return v;
}

bool expectBoolField(const JsonValue& obj, std::string_view key, bool expected)
{
    const JsonValue* v = getField(obj, key, JsonValue::Kind::Bool);
    if (v == nullptr) {
        return false;
    }
    EXPECT_EQ(v->boolVal, expected) << "key='" << key << "'";
    return v->boolVal == expected;
}

bool expectStrField(const JsonValue& obj, std::string_view key, std::string_view expected)
{
    const JsonValue* v = getField(obj, key, JsonValue::Kind::String);
    if (v == nullptr) {
        return false;
    }
    EXPECT_EQ(v->strVal, expected) << "key='" << key << "'";
    return v->strVal == expected;
}

bool expectIntField(const JsonValue& obj, std::string_view key, int64_t expected)
{
    const JsonValue* v = getField(obj, key, JsonValue::Kind::Int);
    if (v == nullptr) {
        return false;
    }
    EXPECT_EQ(v->intVal, expected) << "key='" << key << "'";
    return v->intVal == expected;
}

const JsonValue* getArrayElem(const JsonValue& obj, std::string_view key, size_t idx, JsonValue::Kind expectedKind)
{
    const JsonValue* arr = getField(obj, key, JsonValue::Kind::Array);
    if (arr == nullptr) {
        return nullptr;
    }
    if (idx >= arr->arrVal.size()) {
        ADD_FAILURE() << "JSON array '" << key << "' index " << idx << " out of bounds (size=" << arr->arrVal.size()
                      << ")";
        return nullptr;
    }
    const JsonValue& elem = arr->arrVal[idx];
    if (elem.kind != expectedKind) {
        ADD_FAILURE() << "JSON array '" << key << "'[" << idx << "] has unexpected kind";
        return nullptr;
    }
    return &elem;
}

void copyDirForQueryTest(const std::filesystem::path& src, const std::filesystem::path& dst)
{
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    ASSERT_FALSE(ec) << ec.message();
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src, ec)) {
        ASSERT_FALSE(ec) << ec.message();
        const auto rel = std::filesystem::relative(entry.path(), src, ec);
        ASSERT_FALSE(ec) << ec.message();
        if (rel.begin() != rel.end() && *rel.begin() == ".stria-cache") {
            continue;
        }
        const auto target = dst / rel;
        if (entry.is_directory()) {
            std::filesystem::create_directories(target, ec);
        } else if (entry.is_regular_file()) {
            std::filesystem::create_directories(target.parent_path(), ec);
            std::filesystem::copy_file(entry.path(), target, std::filesystem::copy_options::overwrite_existing, ec);
        }
        ASSERT_FALSE(ec) << ec.message();
    }
}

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

    // Multiplex stdin writes and stdout/stderr reads in one poll() loop to prevent pipe deadlocks.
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

std::string frameContentLength(std::string_view payload)
{
    return "Content-Length: " + std::to_string(payload.size()) + "\r\n\r\n" + std::string(payload);
}

std::vector<std::string> splitNonEmptyLines(std::string_view text)
{
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (!line.empty()) {
            lines.emplace_back(line);
        }
        pos = nl + 1;
    }
    return lines;
}

bool startsWithNoCase(std::string_view s, std::string_view pfx)
{
    if (s.size() < pfx.size()) {
        return false;
    }
    for (size_t i = 0; i < pfx.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[i])) != std::tolower(static_cast<unsigned char>(pfx[i]))) {
            return false;
        }
    }
    return true;
}

bool parseContentLengthFrames(std::string_view stream, std::vector<std::string>& outBodies, std::string& errOut)
{
    outBodies.clear();
    size_t pos = 0;
    while (pos < stream.size()) {
        const size_t sep = stream.find("\r\n\r\n", pos);
        if (sep == std::string_view::npos) {
            errOut = "missing CRLFCRLF header terminator";
            return false;
        }
        const std::string_view hdrBlock = stream.substr(pos, sep - pos);
        bool haveLen = false;
        uint64_t len = 0;

        size_t hpos = 0;
        while (hpos <= hdrBlock.size()) {
            size_t crlf = hdrBlock.find("\r\n", hpos);
            const std::string_view hline =
                (crlf == std::string_view::npos) ? hdrBlock.substr(hpos) : hdrBlock.substr(hpos, crlf - hpos);
            if (startsWithNoCase(hline, "content-length:")) {
                if (haveLen) {
                    errOut = "duplicate Content-Length header in response";
                    return false;
                }
                std::string_view val = hline.substr(15);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
                    val.remove_suffix(1);
                }
                const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), len);
                if (ec != std::errc{} || ptr != val.data() + val.size()) {
                    errOut = "invalid Content-Length value '" + std::string(val) + "'";
                    return false;
                }
                haveLen = true;
            }
            if (crlf == std::string_view::npos) {
                break;
            }
            hpos = crlf + 2;
        }

        if (!haveLen) {
            errOut = "missing Content-Length header in frame";
            return false;
        }
        const size_t bodyStart = sep + 4;
        if (len > static_cast<uint64_t>(stream.size() - bodyStart)) {
            errOut = "truncated Content-Length frame body";
            return false;
        }
        outBodies.emplace_back(stream.substr(bodyStart, static_cast<size_t>(len)));
        pos = bodyStart + static_cast<size_t>(len);
    }
    if (pos != stream.size()) {
        errOut = "unexpected trailing bytes after Content-Length frames";
        return false;
    }
    return true;
}

TEST(QueryMcpTest, QuerySymbolsTypeAndLayoutOnLayoutsSimdAndCImportOverlay)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto layoutsPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "layouts_simd.stria";
    const auto concPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "concurrency.stria";

    // 1. `stria query symbols --json` on layouts_simd.stria + determinism check
    std::string firstSymbolsJson;
    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "symbols", layoutsPath.string(), "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        firstSymbolsJson = r.stdoutText;

        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err << "\n" << r.stdoutText;
        expectBoolField(root, "ok", true);
        const JsonValue* m = getArrayElem(root, "modules", 0, JsonValue::Kind::Object);
        ASSERT_NE(m, nullptr);
        expectStrField(*m, "module", "layouts_simd");
        const JsonValue* types = getField(*m, "types", JsonValue::Kind::Array);
        const JsonValue* funcs = getField(*m, "functions", JsonValue::Kind::Array);
        const JsonValue* consts = getField(*m, "consts", JsonValue::Kind::Array);
        const JsonValue* tests = getField(*m, "tests", JsonValue::Kind::Array);
        ASSERT_NE(types, nullptr);
        ASSERT_NE(funcs, nullptr);
        ASSERT_NE(consts, nullptr);
        ASSERT_NE(tests, nullptr);
        EXPECT_GE(types->arrVal.size(), 6U);
        EXPECT_GE(funcs->arrVal.size(), 3U);
        EXPECT_GE(consts->arrVal.size(), 2U);
        EXPECT_EQ(tests->arrVal.size(), 2U);

        // Repeat run must be byte-for-byte deterministic.
        const ProcResult r2 = runCommand({STRIA_BIN_PATH, "query", "symbols", layoutsPath.string(), "--json"});
        ASSERT_EQ(r2.exitCode, 0);
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        EXPECT_EQ(r2.stdoutText, firstSymbolsJson);
    }

    // Human output on symbols with --filter
    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "symbols", layoutsPath.string(), "--filter", "Wire"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        EXPECT_NE(r.stdoutText.find("WireHeader"), std::string::npos);
        EXPECT_EQ(r.stdoutText.find("PaddedKey"), std::string::npos);
    }

    // 2. `stria query type --json` on PaddedKey (traits, layout, abi_hash)
    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "type", layoutsPath.string(), "PaddedKey", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "kind", "struct");
        const JsonValue* traits = getField(root, "traits", JsonValue::Kind::Object);
        ASSERT_NE(traits, nullptr);
        expectBoolField(*traits, "plain", true);
        expectBoolField(*traits, "bit_valid", true);
        expectBoolField(*traits, "zero_valid", true);
        expectBoolField(*traits, "flat", true);
        expectBoolField(*traits, "arena_safe", true);
        expectBoolField(*traits, "linear", false);
        expectBoolField(*traits, "view", false);
        expectBoolField(*traits, "needs_drop", false);
        expectBoolField(*traits, "interior_mut", false);
        expectBoolField(*traits, "send", true);
        expectBoolField(*traits, "share", true);
        const JsonValue* layout = getField(root, "layout", JsonValue::Kind::Object);
        ASSERT_NE(layout, nullptr);
        expectIntField(*layout, "size", 8);
        expectIntField(*layout, "align", 4);
        EXPECT_NE(layout->find("abi_hash"), nullptr);
        EXPECT_NE(getField(*layout, "abi_hash_hex", JsonValue::Kind::String), nullptr);
    }

    // 3. `stria query layout --json` on PaddedKey (reordered fields, trailing pad, and abi_hash)
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", layoutsPath.string(), "PaddedKey", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "layout_kind", "default");
        expectIntField(root, "size", 8);
        expectIntField(root, "align", 4);
        expectBoolField(root, "zero_pad", true);
        expectBoolField(root, "is_union", false);
        EXPECT_NE(root.find("abi_hash"), nullptr);

        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        ASSERT_EQ(fields->arrVal.size(), 4U); // id, kind, tag, pad(1)
        expectStrField(fields->arrVal[0], "name", "id");
        expectIntField(fields->arrVal[0], "byte_offset", 0);
        expectStrField(fields->arrVal[1], "name", "kind");
        expectIntField(fields->arrVal[1], "byte_offset", 4);
        expectStrField(fields->arrVal[2], "name", "tag");
        expectIntField(fields->arrVal[2], "byte_offset", 6);
        expectStrField(fields->arrVal[3], "name", "<padding>");
        expectBoolField(fields->arrVal[3], "is_padding", true);
        expectIntField(fields->arrVal[3], "byte_offset", 7);
        expectIntField(fields->arrVal[3], "size", 1);
    }

    // 4. Packed bitfields: WireHeader
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", layoutsPath.string(), "WireHeader", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectStrField(root, "layout_kind", "packed");
        expectIntField(root, "size", 5);
        expectIntField(root, "align", 1);
        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        ASSERT_EQ(fields->arrVal.size(), 5U);
        expectStrField(fields->arrVal[0], "name", "version");
        expectIntField(fields->arrVal[0], "bit_offset", 0);
        expectIntField(fields->arrVal[0], "bit_width", 4);
        expectStrField(fields->arrVal[1], "name", "length");
        expectIntField(fields->arrVal[1], "bit_offset", 4);
        expectIntField(fields->arrVal[1], "bit_width", 12);
        expectStrField(fields->arrVal[2], "name", "urgent");
        expectIntField(fields->arrVal[2], "bit_offset", 16);
        expectIntField(fields->arrVal[2], "bit_width", 1);
        expectStrField(fields->arrVal[3], "name", "channel");
        expectIntField(fields->arrVal[3], "bit_offset", 17);
        expectIntField(fields->arrVal[3], "bit_width", 7);
        expectStrField(fields->arrVal[4], "name", "seq");
        expectIntField(fields->arrVal[4], "byte_offset", 3);
        expectIntField(fields->arrVal[4], "bit_offset", 24);
        expectIntField(fields->arrVal[4], "bit_width", 16);
    }

    // 5. std140 strided array: UniformBlock
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", layoutsPath.string(), "UniformBlock", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectStrField(root, "layout_kind", "std140");
        expectIntField(root, "size", 80);
        expectIntField(root, "align", 16);
        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        bool sawStridedTaps = false;
        for (const auto& f : fields->arrVal) {
            const JsonValue* nm = getField(f, "name", JsonValue::Kind::String);
            if (nm != nullptr && nm->strVal == "taps") {
                expectIntField(f, "byte_offset", 32);
                expectBoolField(f, "is_strided_std140_array", true);
                sawStridedTaps = true;
            }
        }
        EXPECT_TRUE(sawStridedTaps);
    }

    // 6. Table layout regression: `Particles` in layouts_simd.stria and `Surface` in concurrency.stria
    {
        const int64_t expectedAlign = static_cast<int64_t>(std::max(alignof(size_t), alignof(void*)));
        const int64_t expectedParticlesSize = static_cast<int64_t>(2U * sizeof(size_t) + 2U * sizeof(void*));
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", layoutsPath.string(), "Particles", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "kind", "table");
        expectIntField(root, "size", expectedParticlesSize);
        expectIntField(root, "align", expectedAlign);
        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        ASSERT_EQ(fields->arrVal.size(), 2U);
        expectStrField(fields->arrVal[0], "name", "pos");
        expectIntField(fields->arrVal[0], "align", 64);
        expectBoolField(fields->arrVal[0], "is_cold", false);

        const int64_t expectedSurfaceSize = static_cast<int64_t>(2U * sizeof(size_t) + 4U * sizeof(void*));
        const ProcResult r2 = runCommand({STRIA_BIN_PATH, "query", "layout", concPath.string(), "Surface", "--json"});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        JsonValue root2;
        ASSERT_TRUE(parseJson(r2.stdoutText, root2, err)) << err;
        expectBoolField(root2, "ok", true);
        expectStrField(root2, "kind", "table");
        expectIntField(root2, "size", expectedSurfaceSize);
    }

    // 7. Unknown symbol returns exit code 1, valid JSON error, and empty stderr
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "type", layoutsPath.string(), "NoSuchSymbol", "--json"});
        EXPECT_EQ(r.exitCode, 1);
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err << "\n" << r.stdoutText;
        expectBoolField(root, "ok", false);
        const JsonValue* e = getField(root, "error", JsonValue::Kind::String);
        ASSERT_NE(e, nullptr);
        EXPECT_NE(e->strVal.find("NoSuchSymbol"), std::string::npos);
    }

    // 8. Empty struct, aligned empty struct, and aligned payload enum layout regressions
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_query_traits");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto edgeLayouts = guard.path() / "edge_layouts.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(edgeLayouts, R"(
module edge_layouts

pub struct Empty {}

@align(64)
pub struct EmptyAligned {}

pub enum AlignedPayload {
    Big(u64),
    Bytes(u8, [u8; 9]),
}

pub struct SharedCounter {
    value: Atomic[u64],
}

fn main() {
    let _e = Empty.{}
    let _ea = EmptyAligned.{}
    let _p = AlignedPayload.Big(1u64)
    let _c = SharedCounter.{ value: Atomic.new(0u64) }
}
)"));

    {
        // Empty struct has size 1, align 1, has_padding false, and ZERO <padding> entries.
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "layout", edgeLayouts.string(), "Empty", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectIntField(root, "size", 1);
        expectIntField(root, "align", 1);
        expectBoolField(root, "has_padding", false);
        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        EXPECT_TRUE(fields->arrVal.empty());
    }
    {
        // @align(64) empty struct has 63 trailing alignment padding bytes after the 1-byte sentinel.
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", edgeLayouts.string(), "EmptyAligned", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectIntField(root, "size", 64);
        expectIntField(root, "align", 64);
        const JsonValue* pad = getArrayElem(root, "fields", 0, JsonValue::Kind::Object);
        ASSERT_NE(pad, nullptr);
        expectBoolField(*pad, "is_padding", true);
        expectIntField(*pad, "byte_offset", 1);
        expectIntField(*pad, "size", 63);
    }
    {
        // Payload enum: Bytes(u8, [u8; 9]) = 10 bytes, Big(u64) = align 8 -> union size = alignUp(10, 8) = 16,
        // tag(4) + pad(4) + payload(16) = 24 bytes total!
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "layout", edgeLayouts.string(), "AlignedPayload", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectStrField(root, "kind", "enum");
        expectIntField(root, "size", 24);
        expectIntField(root, "align", 8);
        const JsonValue* fields = getField(root, "fields", JsonValue::Kind::Array);
        ASSERT_NE(fields, nullptr);
        ASSERT_EQ(fields->arrVal.size(), 3U); // <tag>, <padding>(4), <payload>(16)
        expectStrField(fields->arrVal[0], "name", "<tag>");
        expectIntField(fields->arrVal[0], "byte_offset", 0);
        expectIntField(fields->arrVal[0], "size", 4);
        expectStrField(fields->arrVal[1], "name", "<padding>");
        expectIntField(fields->arrVal[1], "byte_offset", 4);
        expectIntField(fields->arrVal[1], "size", 4);
        expectStrField(fields->arrVal[2], "name", "<payload>");
        expectIntField(fields->arrVal[2], "byte_offset", 8);
        expectIntField(fields->arrVal[2], "size", 16);
        expectIntField(fields->arrVal[2], "align", 8);
    }
    {
        // interior_mut on Atomic[u64] struct
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "type", edgeLayouts.string(), "SharedCounter", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        const JsonValue* traits = getField(root, "traits", JsonValue::Kind::Object);
        ASSERT_NE(traits, nullptr);
        expectBoolField(*traits, "interior_mut", true);
        expectBoolField(*traits, "send", true);
        expectBoolField(*traits, "share", true);
        expectBoolField(*traits, "plain", false);
    }

    // 9. cimport_overlay: module-qualified query + `--module` filtering + CLI flag validation
    const auto projDir = guard.path() / "cimport_overlay";
    ASSERT_NO_FATAL_FAILURE(
        copyDirForQueryTest(std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "cimport_overlay", projDir));

    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "type", projDir.string(), "mylib.Buf", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "module", "sys/mylib");
        const JsonValue* traits = getField(root, "traits", JsonValue::Kind::Object);
        ASSERT_NE(traits, nullptr);
        expectBoolField(*traits, "linear", true);
        expectBoolField(*traits, "plain", false);
    }
    {
        // `--module sys/mylib` filters symbols to only that module
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "symbols", projDir.string(), "--module", "sys/mylib", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        const JsonValue* mods = getField(root, "modules", JsonValue::Kind::Array);
        ASSERT_NE(mods, nullptr);
        ASSERT_EQ(mods->arrVal.size(), 1U);
        expectStrField(mods->arrVal[0], "module", "sys/mylib");
    }
    {
        // Subcommand-invalid flags & `stria query --json` return exit 1, JSON error on stdout, empty stderr
        const std::vector<std::vector<std::string>> badCmds = {
            {STRIA_BIN_PATH, "query", "--json"},
            {STRIA_BIN_PATH, "query", "symbols", layoutsPath.string(), "--std", "c++23", "--json"},
            {STRIA_BIN_PATH, "query", "layout", layoutsPath.string(), "PaddedKey", "--cap", "Clock", "--json"},
            {STRIA_BIN_PATH, "query", "type", layoutsPath.string(), "PaddedKey", "--include-dir", "inc", "--json"},
        };
        for (const auto& cmd : badCmds) {
            const ProcResult r = runCommand(cmd);
            EXPECT_EQ(r.exitCode, 1);
            EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
            JsonValue root;
            std::string err;
            ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err << "\n" << r.stdoutText;
            expectBoolField(root, "ok", false);
            EXPECT_NE(getField(root, "error", JsonValue::Kind::String), nullptr);
        }
    }
}

TEST(QueryMcpTest, QueryCapTraceChainsDischargeConcurrencyLambdaNeedsAndMissingCapErrors)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_query_captrace");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    // 1. Valid program with multi-hop chain, `with` discharge, `trust` discharge, `scope`, `Table.par_each`,
    //    and pure function constructing/discharging a `fn() -> u64 needs Clock` closure.
    const auto projDir = guard.path() / "cap_proj";
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "stria.toml", R"(
[package]
name = "cap_proj"
version = "0.1.0"
edition = "2026"
entry = "src/main.stria"
ffi_modules = ["main"]
)"));
    ASSERT_TRUE(StriaTest::writeTextFile(projDir / "src" / "main.stria", R"(
module main

@extern("C")
fn abs(x: i32) -> i32 needs Ffi

pub table Items {
    v: i32,
}

fn leaf_clock() -> u64 needs Clock {
    Clock.now_ns()
}

fn mid_clock() -> u64 needs Clock {
    leaf_clock()
}

fn top_clock() -> u64 needs Clock {
    mid_clock()
}

fn fixed_clock() -> u64 {
    7u64
}

fn discharged_clock() -> u64 {
    with Clock = Clock.{ now_ns: fixed_clock } {
        mid_clock()
    }
}

fn pure_builds_and_discharges_clock_lambda() -> u64 {
    let reader: fn() -> u64 needs Clock = || needs Clock {
        Clock.now_ns()
    }
    with Clock = Clock.{ now_ns: fixed_clock } {
        reader()
    }
}

fn calls_clock_lambda_directly() -> u64 needs Clock {
    let reader: fn() -> u64 needs Clock = || needs Clock {
        Clock.now_ns()
    }
    reader()
}

fn raw_ffi(x: i32) -> i32 needs Ffi {
    abs(x)
}

fn trusted_ffi(x: i32) -> i32 {
    trust("abs is pure for bounded i32") {
        abs(x)
    }
}

fn uses_scope() -> i32 needs Tasks {
    scope |s| {
        let t = Scope.spawn(inout s, par || 42)
        Task.join(move t)
    }
}

fn uses_par_each(inout items: Items) needs Tasks {
    Table.par_each(inout items.col.v, par |_, inout x| {
        x = x + 1
    })
}

fn main() needs Clock, Tasks {
    let _ = top_clock()
    let _ = discharged_clock()
    let _ = pure_builds_and_discharges_clock_lambda()
    let _ = calls_clock_lambda_directly()
    let _ = trusted_ffi(-3)
    let _ = uses_scope()
    var items = Items.new(2usize)
    uses_par_each(inout items)
}
)"));

    // Multi-hop transitive chain: top_clock -> mid_clock -> leaf_clock -> Clock.now_ns + determinism check
    {
        const ProcResult r = runCommand(
            {STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "top_clock", "--cap", "Clock", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectBoolField(root, "has_errors", false);
        const JsonValue* chain0 = getArrayElem(root, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(chain0, nullptr);
        expectStrField(*chain0, "cap", "Clock");
        expectStrField(*chain0, "summary", "top_clock -> mid_clock -> leaf_clock -> Clock.now_ns");
        const JsonValue* steps = getField(*chain0, "steps", JsonValue::Kind::Array);
        ASSERT_NE(steps, nullptr);
        EXPECT_EQ(steps->arrVal.size(), 4U);

        const ProcResult r2 = runCommand(
            {STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "top_clock", "--cap", "Clock", "--json"});
        ASSERT_EQ(r2.exitCode, 0);
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        EXPECT_EQ(r2.stdoutText, r.stdoutText);
    }

    // `with Clock = ...` discharge stops Clock propagation
    {
        const ProcResult r = runCommand(
            {STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "discharged_clock", "--cap", "Clock", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        const JsonValue* chains = getField(root, "chains", JsonValue::Kind::Array);
        const JsonValue* direct = getField(root, "direct_uses", JsonValue::Kind::Array);
        ASSERT_NE(chains, nullptr);
        ASSERT_NE(direct, nullptr);
        EXPECT_TRUE(chains->arrVal.empty());
        EXPECT_TRUE(direct->arrVal.empty());
    }

    // Calling a `fn() -> u64 needs Clock` lambda inside `with Clock` reports no false blame.
    // Calling it outside `with Clock` traces `Clock` via `closure call`.
    {
        const ProcResult r1 = runCommand({STRIA_BIN_PATH, "query", "cap-trace", projDir.string(),
                                          "pure_builds_and_discharges_clock_lambda", "--json"});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText << r1.stdoutText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
        JsonValue j1;
        std::string err;
        ASSERT_TRUE(parseJson(r1.stdoutText, j1, err)) << err;
        expectBoolField(j1, "has_errors", false);
        const JsonValue* chains1 = getField(j1, "chains", JsonValue::Kind::Array);
        ASSERT_NE(chains1, nullptr);
        EXPECT_TRUE(chains1->arrVal.empty());

        const ProcResult r2 = runCommand(
            {STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "calls_clock_lambda_directly", "--json"});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText << r2.stdoutText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        JsonValue j2;
        ASSERT_TRUE(parseJson(r2.stdoutText, j2, err)) << err;
        const JsonValue* ch = getArrayElem(j2, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(ch, nullptr);
        expectStrField(*ch, "cap", "Clock");
    }

    // `raw_ffi` traces Ffi, while `trusted_ffi` discharges Ffi via `trust(...)`
    {
        const ProcResult r1 = runCommand({STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "raw_ffi", "--json"});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
        JsonValue j1;
        std::string err;
        ASSERT_TRUE(parseJson(r1.stdoutText, j1, err)) << err;
        const JsonValue* ch = getArrayElem(j1, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(ch, nullptr);
        expectStrField(*ch, "cap", "Ffi");

        const ProcResult r2 =
            runCommand({STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "trusted_ffi", "--json"});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        JsonValue j2;
        ASSERT_TRUE(parseJson(r2.stdoutText, j2, err)) << err;
        const JsonValue* chains2 = getField(j2, "chains", JsonValue::Kind::Array);
        ASSERT_NE(chains2, nullptr);
        EXPECT_TRUE(chains2->arrVal.empty());
    }

    // `scope` and `Table.par_each` both trace `Tasks`
    {
        const ProcResult r1 =
            runCommand({STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "uses_scope", "--json"});
        ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
        EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
        JsonValue j1;
        std::string err;
        ASSERT_TRUE(parseJson(r1.stdoutText, j1, err)) << err;
        const JsonValue* ch1 = getArrayElem(j1, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(ch1, nullptr);
        expectStrField(*ch1, "cap", "Tasks");
        expectStrField(*ch1, "summary", "uses_scope -> scope");

        const ProcResult r2 =
            runCommand({STRIA_BIN_PATH, "query", "cap-trace", projDir.string(), "uses_par_each", "--json"});
        ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
        EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
        JsonValue j2;
        ASSERT_TRUE(parseJson(r2.stdoutText, j2, err)) << err;
        const JsonValue* ch2 = getArrayElem(j2, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(ch2, nullptr);
        expectStrField(*ch2, "cap", "Tasks");
        expectStrField(*ch2, "summary", "uses_par_each -> Table.par_each");
    }

    // 2. Program with E_SEMA_MISSING_CAP error still traces exact call chain!
    const auto brokenFile = guard.path() / "missing_cap.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(brokenFile, R"(
module missing_cap

fn c() -> u64 needs Clock {
    Clock.now_ns()
}

fn b() -> u64 {
    c()
}

fn a() -> u64 {
    b()
}

fn main() {
    let _ = a()
}
)"));
    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "cap-trace", brokenFile.string(), "a", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectBoolField(root, "has_errors", true);
        const JsonValue* miss0 = getArrayElem(root, "missing_caps", 0, JsonValue::Kind::String);
        ASSERT_NE(miss0, nullptr);
        EXPECT_EQ(miss0->strVal, "Clock");
        const JsonValue* ch0 = getArrayElem(root, "chains", 0, JsonValue::Kind::Object);
        ASSERT_NE(ch0, nullptr);
        expectStrField(*ch0, "summary", "a -> b -> c -> Clock.now_ns");
    }
}

TEST(QueryMcpTest, QueryCAndCppForProjectAndDirectHeaders)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_query_headers");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto projDir = guard.path() / "cimport_overlay";
    ASSERT_NO_FATAL_FAILURE(
        copyDirForQueryTest(std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "cimport_overlay", projDir));

    // 1. Project-level `stria query c`
    {
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "c", projDir.string(), "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "lang", "c");
        const JsonValue* hdr = getArrayElem(root, "headers", 0, JsonValue::Kind::Object);
        ASSERT_NE(hdr, nullptr);
        expectStrField(*hdr, "header", "mylib.h");
        const JsonValue* recs = getField(*hdr, "records", JsonValue::Kind::Array);
        const JsonValue* enums = getField(*hdr, "enums", JsonValue::Kind::Array);
        const JsonValue* funcs = getField(*hdr, "functions", JsonValue::Kind::Array);
        const JsonValue* macros = getField(*hdr, "macros", JsonValue::Kind::Array);
        ASSERT_NE(recs, nullptr);
        ASSERT_NE(enums, nullptr);
        ASSERT_NE(funcs, nullptr);
        ASSERT_NE(macros, nullptr);
        EXPECT_GE(recs->arrVal.size(), 2U);
        EXPECT_GE(enums->arrVal.size(), 1U);
        EXPECT_GE(funcs->arrVal.size(), 5U);
        EXPECT_GE(macros->arrVal.size(), 3U);
    }

    // 2. Project-level `stria query cpp --filter Accumulator`
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "cpp", projDir.string(), "--filter", "Accumulator", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        expectBoolField(root, "ok", true);
        expectStrField(root, "lang", "cpp");
        const JsonValue* hdr = getArrayElem(root, "headers", 0, JsonValue::Kind::Object);
        ASSERT_NE(hdr, nullptr);
        const JsonValue* rec = getArrayElem(*hdr, "records", 0, JsonValue::Kind::Object);
        ASSERT_NE(rec, nullptr);
        expectStrField(*rec, "name", "Accumulator");
        expectBoolField(*rec, "trivially_copyable", false);
        expectBoolField(*rec, "standard_layout", false);
        const JsonValue* ctors = getField(*rec, "ctors", JsonValue::Kind::Array);
        const JsonValue* methods = getField(*rec, "methods", JsonValue::Kind::Array);
        ASSERT_NE(ctors, nullptr);
        ASSERT_NE(methods, nullptr);
        EXPECT_GE(ctors->arrVal.size(), 1U);
        bool sawConstTotal = false;
        for (const auto& m : methods->arrVal) {
            const JsonValue* nm = getField(m, "name", JsonValue::Kind::String);
            if (nm != nullptr && nm->strVal == "total") {
                expectBoolField(m, "is_const", true);
                sawConstTotal = true;
            }
        }
        EXPECT_TRUE(sawConstTotal);
    }

    // 3. Direct `.h` header file with `--define` and `--filter`
    {
        const auto hdrPath = projDir / "third_party" / "mylib.h";
        const ProcResult r = runCommand({STRIA_BIN_PATH, "query", "c", hdrPath.string(), "--define", "MYLIB_BONUS=99",
                                         "--filter", "MYLIB_BONUS", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        const JsonValue* hdr = getArrayElem(root, "headers", 0, JsonValue::Kind::Object);
        ASSERT_NE(hdr, nullptr);
        const JsonValue* macro = getArrayElem(*hdr, "macros", 0, JsonValue::Kind::Object);
        ASSERT_NE(macro, nullptr);
        expectStrField(*macro, "name", "MYLIB_BONUS");
        expectIntField(*macro, "value", 99);
    }

    // 4. Direct `.hpp` header exercising `is_ref`, `is_ctor`, `is_dtor`, `is_const`, `is_deleted`
    const auto customHpp = guard.path() / "widget.hpp";
    ASSERT_TRUE(StriaTest::writeTextFile(customHpp, R"(
#pragma once
#include <cstdint>

struct PodPoint {
    int32_t x;
    int32_t y;
};

class Widget {
public:
    Widget() = delete;
    explicit Widget(int32_t id);
    ~Widget();
    int32_t get_id() const;
    void take_ref(const PodPoint& pt);
    void forbidden() = delete;
private:
    int32_t m_id;
};
)"));
    {
        const ProcResult r =
            runCommand({STRIA_BIN_PATH, "query", "cpp", customHpp.string(), "--std", "c++20", "--json"});
        ASSERT_EQ(r.exitCode, 0) << r.stderrText << r.stdoutText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        JsonValue root;
        std::string err;
        ASSERT_TRUE(parseJson(r.stdoutText, root, err)) << err;
        const JsonValue* hdr = getArrayElem(root, "headers", 0, JsonValue::Kind::Object);
        ASSERT_NE(hdr, nullptr);
        const JsonValue* recs = getField(*hdr, "records", JsonValue::Kind::Array);
        ASSERT_NE(recs, nullptr);
        bool sawPod = false;
        bool sawDeletedCtor = false;
        bool sawDtor = false;
        bool sawConstMethod = false;
        bool sawRefParam = false;
        bool sawDeletedMethod = false;
        for (const auto& rec : recs->arrVal) {
            const JsonValue* rname = getField(rec, "name", JsonValue::Kind::String);
            ASSERT_NE(rname, nullptr);
            if (rname->strVal == "PodPoint") {
                expectBoolField(rec, "trivially_copyable", true);
                expectBoolField(rec, "standard_layout", true);
                sawPod = true;
            } else if (rname->strVal == "Widget") {
                const JsonValue* ctors = getField(rec, "ctors", JsonValue::Kind::Array);
                const JsonValue* methods = getField(rec, "methods", JsonValue::Kind::Array);
                ASSERT_NE(ctors, nullptr);
                ASSERT_NE(methods, nullptr);
                for (const auto& c : ctors->arrVal) {
                    expectBoolField(c, "is_ctor", true);
                    const JsonValue* del = getField(c, "is_deleted", JsonValue::Kind::Bool);
                    if (del != nullptr && del->boolVal) {
                        sawDeletedCtor = true;
                    }
                }
                for (const auto& m : methods->arrVal) {
                    const JsonValue* dtor = getField(m, "is_dtor", JsonValue::Kind::Bool);
                    const JsonValue* mname = getField(m, "name", JsonValue::Kind::String);
                    const JsonValue* mconst = getField(m, "is_const", JsonValue::Kind::Bool);
                    const JsonValue* mdel = getField(m, "is_deleted", JsonValue::Kind::Bool);
                    if (dtor != nullptr && dtor->boolVal) {
                        sawDtor = true;
                    }
                    if (mname != nullptr && mname->strVal == "get_id" && mconst != nullptr && mconst->boolVal) {
                        sawConstMethod = true;
                    }
                    if (mname != nullptr && mname->strVal == "take_ref") {
                        const JsonValue* p0 = getArrayElem(m, "params", 0, JsonValue::Kind::Object);
                        ASSERT_NE(p0, nullptr);
                        const JsonValue* pref = getField(*p0, "is_ref", JsonValue::Kind::Bool);
                        if (pref != nullptr && pref->boolVal) {
                            sawRefParam = true;
                        }
                    }
                    if (mname != nullptr && mname->strVal == "forbidden" && mdel != nullptr && mdel->boolVal) {
                        sawDeletedMethod = true;
                    }
                }
            }
        }
        EXPECT_TRUE(sawPod);
        EXPECT_TRUE(sawDeletedCtor);
        EXPECT_TRUE(sawDtor);
        EXPECT_TRUE(sawConstMethod);
        EXPECT_TRUE(sawRefParam);
        EXPECT_TRUE(sawDeletedMethod);
    }
}

TEST(QueryMcpTest, JsonParserRfc8259EdgeCases)
{
    JsonValue v;
    std::string err;

    // \uXXXX BMP + valid UTF-16 surrogate pair (U+1F600 = F0 9F 98 80)
    ASSERT_TRUE(parseJson(R"("hi\u0021\u00E9\uD83D\uDE00")", v, err)) << err;
    ASSERT_EQ(v.kind, JsonValue::Kind::String);
    EXPECT_EQ(v.strVal, "hi!\xC3\xA9\xF0\x9F\x98\x80");

    // Unpaired high surrogate, stray low surrogate, invalid hex
    EXPECT_FALSE(parseJson(R"("\uD800")", v, err));
    EXPECT_FALSE(parseJson(R"("\uD800\u0041")", v, err));
    EXPECT_FALSE(parseJson(R"("\uDC00")", v, err));
    EXPECT_FALSE(parseJson(R"("\u123Z")", v, err));

    // Unescaped control char < 0x20
    std::string ctrlStr = "\"a";
    ctrlStr.push_back('\x07');
    ctrlStr += "b\"";
    EXPECT_FALSE(parseJson(ctrlStr, v, err));

    // Leading zeros, trailing garbage
    EXPECT_FALSE(parseJson("01", v, err));
    EXPECT_FALSE(parseJson("-01", v, err));
    EXPECT_FALSE(parseJson("123 trailing", v, err));

    // Negative int, float with exponent, uint64_t > INT64_MAX
    ASSERT_TRUE(parseJson("-42", v, err)) << err;
    ASSERT_EQ(v.kind, JsonValue::Kind::Int);
    EXPECT_EQ(v.intVal, -42);

    ASSERT_TRUE(parseJson("-3.5e+2", v, err)) << err;
    ASSERT_EQ(v.kind, JsonValue::Kind::Double);
    EXPECT_DOUBLE_EQ(v.doubleVal, -350.0);

    ASSERT_TRUE(parseJson("18446744073709551615", v, err)) << err;
    ASSERT_EQ(v.kind, JsonValue::Kind::Uint);
    EXPECT_EQ(v.uintVal, 18446744073709551615ULL);
}

TEST(QueryMcpTest, McpInProcessProtocolErrorsSecurityFramingAndAllTools)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_query_mcp");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto projDir = guard.path() / "cimport_overlay";
    ASSERT_NO_FATAL_FAILURE(
        copyDirForQueryTest(std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "cimport_overlay", projDir));
    const auto layoutsPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "layouts_simd.stria";

    // 1. initialize (including serverInfo.version == STRIA_VERSION), notifications/initialized, ping, tools/list
    {
        const auto initResp = Stria::handleMcpRequest(
            R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})");
        ASSERT_TRUE(initResp.has_value());
        JsonValue j;
        std::string err;
        ASSERT_TRUE(parseJson(*initResp, j, err)) << err;
        expectIntField(j, "id", 1);
        const JsonValue* res = getField(j, "result", JsonValue::Kind::Object);
        ASSERT_NE(res, nullptr);
        const JsonValue* sinfo = getField(*res, "serverInfo", JsonValue::Kind::Object);
        ASSERT_NE(sinfo, nullptr);
        expectStrField(*sinfo, "name", "stria");
        expectStrField(*sinfo, "version", STRIA_VERSION);
        const JsonValue* caps = getField(*res, "capabilities", JsonValue::Kind::Object);
        ASSERT_NE(caps, nullptr);
        EXPECT_NE(getField(*caps, "tools", JsonValue::Kind::Object), nullptr);

        // Notification without `id` must emit NO response.
        const auto notifResp = Stria::handleMcpRequest(R"({"jsonrpc":"2.0","method":"notifications/initialized"})");
        EXPECT_FALSE(notifResp.has_value());

        // `notifications/initialized` WITH an `id` is a request, not a notification, so it gets a JSON-RPC reply.
        const auto notifWithId =
            Stria::handleMcpRequest(R"({"jsonrpc":"2.0","id":77,"method":"notifications/initialized"})");
        ASSERT_TRUE(notifWithId.has_value());
        ASSERT_TRUE(parseJson(*notifWithId, j, err)) << err;
        expectIntField(j, "id", 77);
        const JsonValue* errObj = getField(j, "error", JsonValue::Kind::Object);
        ASSERT_NE(errObj, nullptr);
        expectIntField(*errObj, "code", -32601);

        const auto pingResp = Stria::handleMcpRequest(R"({"jsonrpc":"2.0","id":"p1","method":"ping"})");
        ASSERT_TRUE(pingResp.has_value());
        ASSERT_TRUE(parseJson(*pingResp, j, err)) << err;
        expectStrField(j, "id", "p1");
        EXPECT_NE(getField(j, "result", JsonValue::Kind::Object), nullptr);

        const auto listResp = Stria::handleMcpRequest(R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})");
        ASSERT_TRUE(listResp.has_value());
        ASSERT_TRUE(parseJson(*listResp, j, err)) << err;
        const JsonValue* lres = getField(j, "result", JsonValue::Kind::Object);
        ASSERT_NE(lres, nullptr);
        const JsonValue* tools = getField(*lres, "tools", JsonValue::Kind::Array);
        ASSERT_NE(tools, nullptr);
        EXPECT_EQ(tools->arrVal.size(), 9U);
    }

    // 2. Protocol errors: -32700, -32600 (non-object, bad id, wrong jsonrpc, missing method), -32601, -32602
    {
        auto expectRpcErrorCode = [](std::string_view req, int64_t expectedCode) {
            const auto resp = Stria::handleMcpRequest(req);
            ASSERT_TRUE(resp.has_value()) << req;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(*resp, j, err)) << err << "\n" << *resp;
            const JsonValue* e = getField(j, "error", JsonValue::Kind::Object);
            ASSERT_NE(e, nullptr);
            expectIntField(*e, "code", expectedCode);
        };

        expectRpcErrorCode("{not valid json", -32700);
        expectRpcErrorCode("[]", -32600);
        expectRpcErrorCode(R"({"jsonrpc":"2.0","id":true,"method":"ping"})", -32600);
        expectRpcErrorCode(R"({"jsonrpc":"1.0","id":1,"method":"ping"})", -32600);
        expectRpcErrorCode(R"({"jsonrpc":"2.0","id":1})", -32600);
        expectRpcErrorCode(R"({"jsonrpc":"2.0","id":3,"method":"does/not/exist"})", -32601);
        expectRpcErrorCode(
            R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stria_query_type","arguments":{"path":"x"}}})",
            -32602);
        expectRpcErrorCode(
            R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}})",
            -32602);
    }

    // 3. Security hardening: deeply nested JSON (> 64), oversized payload (> 4 MiB), embedded \u0000 in path
    {
        std::string deep(80, '[');
        deep.append(80, ']');
        const auto deepResp = Stria::handleMcpRequest(deep);
        ASSERT_TRUE(deepResp.has_value());
        JsonValue j;
        std::string err;
        ASSERT_TRUE(parseJson(*deepResp, j, err)) << err;
        const JsonValue* e1 = getField(j, "error", JsonValue::Kind::Object);
        ASSERT_NE(e1, nullptr);
        expectIntField(*e1, "code", -32700);

        std::string huge(Stria::kMcpMaxMessageBytes + 16U, ' ');
        const auto hugeResp = Stria::handleMcpRequest(huge);
        ASSERT_TRUE(hugeResp.has_value());
        ASSERT_TRUE(parseJson(*hugeResp, j, err)) << err;
        const JsonValue* e2 = getField(j, "error", JsonValue::Kind::Object);
        ASSERT_NE(e2, nullptr);
        expectIntField(*e2, "code", -32700);

        // Embedded NUL byte (\u0000) in `path` must be rejected cleanly as tool error.
        const auto nulCheck = Stria::handleMcpRequest(
            R"({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"stria_check","arguments":{"path":"a\u0000b.stria"}}})");
        ASSERT_TRUE(nulCheck.has_value());
        ASSERT_TRUE(parseJson(*nulCheck, j, err)) << err;
        const JsonValue* r1 = getField(j, "result", JsonValue::Kind::Object);
        ASSERT_NE(r1, nullptr);
        expectBoolField(*r1, "isError", true);

        const auto nulQuery = Stria::handleMcpRequest(
            R"({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"stria_query_symbols","arguments":{"path":"a\u0000b.stria"}}})");
        ASSERT_TRUE(nulQuery.has_value());
        ASSERT_TRUE(parseJson(*nulQuery, j, err)) << err;
        const JsonValue* r2 = getField(j, "result", JsonValue::Kind::Object);
        ASSERT_NE(r2, nullptr);
        expectBoolField(*r2, "isError", true);
    }

    // 4. Security validation on unsafe `defines`, `std`, and `include_dirs`
    {
        auto callToolExpectErr = [&](std::string_view name, std::string_view argsJson) {
            std::string req = R"({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":")";
            req += name;
            req += R"(","arguments":)";
            req += argsJson;
            req += "}}";
            const auto resp = Stria::handleMcpRequest(req);
            ASSERT_TRUE(resp.has_value());
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(*resp, j, err)) << err;
            const JsonValue* res = getField(j, "result", JsonValue::Kind::Object);
            ASSERT_NE(res, nullptr);
            expectBoolField(*res, "isError", true);
        };

        std::string projJson;
        Stria::appendJsonString(projJson, projDir.string());
        callToolExpectErr("stria_query_c", "{\"path\":" + projJson + ",\"defines\":[\"BAD;rm -rf /\"]}");
        callToolExpectErr("stria_query_cpp", "{\"path\":" + projJson + ",\"std\":\"c++23;evil\"}");
        callToolExpectErr("stria_query_c", "{\"path\":" + projJson + ",\"include_dirs\":[\"../escape\"]}");
    }

    // 5. All 7 MCP tools succeed cleanly via `tools/call` + `stria_check` on broken file
    {
        auto callAndUnwrap = [&](std::string_view toolName, std::string_view argsJson) -> std::optional<JsonValue> {
            std::string req = R"({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":")";
            req += toolName;
            req += R"(","arguments":)";
            req += argsJson;
            req += "}}";
            const auto resp = Stria::handleMcpRequest(req);
            if (!resp.has_value()) {
                ADD_FAILURE() << "missing response for tool '" << toolName << "'";
                return std::nullopt;
            }
            JsonValue env;
            std::string err;
            if (!parseJson(*resp, env, err)) {
                ADD_FAILURE() << "failed to parse envelope for '" << toolName << "': " << err;
                return std::nullopt;
            }
            const JsonValue* res = getField(env, "result", JsonValue::Kind::Object);
            if (res == nullptr) {
                return std::nullopt;
            }
            if (!expectBoolField(*res, "isError", false)) {
                ADD_FAILURE() << "tool '" << toolName << "' returned isError=true: " << *resp;
                return std::nullopt;
            }
            const JsonValue* content0 = getArrayElem(*res, "content", 0, JsonValue::Kind::Object);
            if (content0 == nullptr) {
                return std::nullopt;
            }
            const JsonValue* textVal = getField(*content0, "text", JsonValue::Kind::String);
            if (textVal == nullptr) {
                return std::nullopt;
            }
            JsonValue inner;
            if (!parseJson(textVal->strVal, inner, err)) {
                ADD_FAILURE() << "failed to parse inner JSON for '" << toolName << "': " << err << "\n"
                              << textVal->strVal;
                return std::nullopt;
            }
            return inner;
        };

        std::string layoutsJson;
        Stria::appendJsonString(layoutsJson, layoutsPath.string());
        std::string projJson;
        Stria::appendJsonString(projJson, projDir.string());

        const auto chk = callAndUnwrap("stria_check", "{\"path\":" + layoutsJson + "}");
        ASSERT_TRUE(chk.has_value());
        expectBoolField(*chk, "ok", true);

        const auto brokenStria = guard.path() / "broken_check.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(brokenStria, "module broken\nfn main() { let x: i32 = true }\n"));
        std::string brokenJson;
        Stria::appendJsonString(brokenJson, brokenStria.string());
        const auto chkBroken = callAndUnwrap("stria_check", "{\"path\":" + brokenJson + "}");
        ASSERT_TRUE(chkBroken.has_value());
        expectBoolField(*chkBroken, "ok", false);
        const JsonValue* diags = getField(*chkBroken, "diagnostics", JsonValue::Kind::Array);
        ASSERT_NE(diags, nullptr);
        EXPECT_FALSE(diags->arrVal.empty());

        const auto syms = callAndUnwrap("stria_query_symbols", "{\"path\":" + layoutsJson + "}");
        ASSERT_TRUE(syms.has_value());
        expectBoolField(*syms, "ok", true);

        const auto ty = callAndUnwrap("stria_query_type", "{\"path\":" + layoutsJson + ",\"name\":\"PaddedKey\"}");
        ASSERT_TRUE(ty.has_value());
        expectBoolField(*ty, "ok", true);

        const auto lay =
            callAndUnwrap("stria_query_layout", "{\"path\":" + layoutsJson + ",\"type_name\":\"WireHeader\"}");
        ASSERT_TRUE(lay.has_value());
        expectBoolField(*lay, "ok", true);
        expectIntField(*lay, "size", 5);

        const auto cap = callAndUnwrap("stria_query_cap_trace", "{\"path\":" + layoutsJson + ",\"fn_name\":\"main\"}");
        ASSERT_TRUE(cap.has_value());
        expectBoolField(*cap, "ok", true);

        const auto qc = callAndUnwrap("stria_query_c", "{\"path\":" + projJson + "}");
        ASSERT_TRUE(qc.has_value());
        expectBoolField(*qc, "ok", true);

        const auto qcpp = callAndUnwrap("stria_query_cpp", "{\"path\":" + projJson + "}");
        ASSERT_TRUE(qcpp.has_value());
        expectBoolField(*qcpp, "ok", true);
    }

    // 6. Framing edge cases via runMcpServer:
    //    (a) Content-Type BEFORE Content-Length + notification skipped
    {
        const std::string req1 = R"({"jsonrpc":"2.0","id":101,"method":"initialize"})";
        const std::string notif = R"({"jsonrpc":"2.0","method":"notifications/initialized"})";
        const std::string req2 = R"({"jsonrpc":"2.0","id":102,"method":"ping"})";
        const std::string ctFirst =
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
            "Content-Length: "
            + std::to_string(req1.size()) + "\r\n\r\n" + req1;
        std::istringstream in(ctFirst + frameContentLength(notif) + frameContentLength(req2));
        std::ostringstream out;
        EXPECT_EQ(Stria::runMcpServer(in, out), 0);
        std::vector<std::string> frames;
        std::string ferr;
        ASSERT_TRUE(parseContentLengthFrames(out.str(), frames, ferr)) << ferr;
        ASSERT_EQ(frames.size(), 2U);
        JsonValue j1;
        JsonValue j2;
        std::string err;
        ASSERT_TRUE(parseJson(frames[0], j1, err)) << err;
        ASSERT_TRUE(parseJson(frames[1], j2, err)) << err;
        expectIntField(j1, "id", 101);
        expectIntField(j2, "id", 102);
    }

    //    (b) Duplicate Content-Length header -> -32700 Content-Length framed error
    {
        std::istringstream in("Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}");
        std::ostringstream out;
        EXPECT_EQ(Stria::runMcpServer(in, out), 0);
        std::vector<std::string> frames;
        std::string ferr;
        ASSERT_TRUE(parseContentLengthFrames(out.str(), frames, ferr)) << ferr;
        ASSERT_EQ(frames.size(), 1U);
        JsonValue j;
        std::string err;
        ASSERT_TRUE(parseJson(frames[0], j, err)) << err;
        const JsonValue* e = getField(j, "error", JsonValue::Kind::Object);
        ASSERT_NE(e, nullptr);
        expectIntField(*e, "code", -32700);
    }

    //    (c) Truncated EOF before \r\n\r\n emits 0 frames cleanly
    {
        std::istringstream in("Content-Length: 42\r\n");
        std::ostringstream out;
        EXPECT_EQ(Stria::runMcpServer(in, out), 0);
        EXPECT_TRUE(out.str().empty());
    }

    //    (d) Oversized line after Content-Length mode emits a Content-Length framed -32700 error
    {
        const std::string req1 = R"({"jsonrpc":"2.0","id":1,"method":"ping"})";
        std::string stream = frameContentLength(req1);
        stream.append(Stria::kMcpMaxMessageBytes + 16U, 'x');
        stream.push_back('\n');
        std::istringstream in(stream);
        std::ostringstream out;
        EXPECT_EQ(Stria::runMcpServer(in, out), 0);
        std::vector<std::string> frames;
        std::string ferr;
        ASSERT_TRUE(parseContentLengthFrames(out.str(), frames, ferr)) << ferr;
        ASSERT_EQ(frames.size(), 2U);
        JsonValue j2;
        std::string err;
        ASSERT_TRUE(parseJson(frames[1], j2, err)) << err;
        const JsonValue* e = getField(j2, "error", JsonValue::Kind::Object);
        ASSERT_NE(e, nullptr);
        expectIntField(*e, "code", -32700);
    }

    //    (e) Blank NDJSON lines are skipped cleanly
    {
        std::istringstream in("\n   \r\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n\n");
        std::ostringstream out;
        EXPECT_EQ(Stria::runMcpServer(in, out), 0);
        const auto lines = splitNonEmptyLines(out.str());
        ASSERT_EQ(lines.size(), 1U);
        JsonValue j;
        std::string err;
        ASSERT_TRUE(parseJson(lines[0], j, err)) << err;
        expectIntField(j, "id", 9);
    }
}

TEST(QueryMcpTest, McpStdioSubprocessBothFramingModes)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto layoutsPath = std::filesystem::path(STRIA_SOURCE_DIR) / "examples" / "layouts_simd.stria";
    std::string layoutsJson;
    Stria::appendJsonString(layoutsJson, layoutsPath.string());

    // 1. End-to-end piped NDJSON session against the real `stria mcp` binary
    {
        std::string ndjson;
        ndjson += R"({"jsonrpc":"2.0","id":1,"method":"initialize"})"
                  "\n";
        ndjson += R"({"jsonrpc":"2.0","method":"notifications/initialized"})"
                  "\n";
        ndjson += R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})"
                  "\n";
        ndjson +=
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"stria_query_layout\","
            "\"arguments\":{\"path\":"
            + layoutsJson + ",\"type_name\":\"PaddedKey\"}}}\n";

        const ProcResult r = runCommandWithStdin({STRIA_BIN_PATH, "mcp"}, ndjson);
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        const auto lines = splitNonEmptyLines(r.stdoutText);
        ASSERT_EQ(lines.size(), 3U); // initialize, tools/list, tools/call (no notification reply)

        JsonValue j1;
        JsonValue j2;
        JsonValue j3;
        std::string err;
        ASSERT_TRUE(parseJson(lines[0], j1, err)) << err;
        expectIntField(j1, "id", 1);
        const JsonValue* initRes = getField(j1, "result", JsonValue::Kind::Object);
        ASSERT_NE(initRes, nullptr);
        const JsonValue* sinfo = getField(*initRes, "serverInfo", JsonValue::Kind::Object);
        ASSERT_NE(sinfo, nullptr);
        expectStrField(*sinfo, "version", STRIA_VERSION);

        ASSERT_TRUE(parseJson(lines[1], j2, err)) << err;
        expectIntField(j2, "id", 2);
        const JsonValue* listRes = getField(j2, "result", JsonValue::Kind::Object);
        ASSERT_NE(listRes, nullptr);
        const JsonValue* tools = getField(*listRes, "tools", JsonValue::Kind::Array);
        ASSERT_NE(tools, nullptr);
        EXPECT_EQ(tools->arrVal.size(), 9U);

        ASSERT_TRUE(parseJson(lines[2], j3, err)) << err;
        expectIntField(j3, "id", 3);
        const JsonValue* callRes = getField(j3, "result", JsonValue::Kind::Object);
        ASSERT_NE(callRes, nullptr);
        const JsonValue* content0 = getArrayElem(*callRes, "content", 0, JsonValue::Kind::Object);
        ASSERT_NE(content0, nullptr);
        const JsonValue* textVal = getField(*content0, "text", JsonValue::Kind::String);
        ASSERT_NE(textVal, nullptr);
        JsonValue inner;
        ASSERT_TRUE(parseJson(textVal->strVal, inner, err)) << err;
        expectIntField(inner, "size", 8);
    }

    // 2. End-to-end piped Content-Length framed session against `stria mcp`
    {
        const std::string r1 = R"({"jsonrpc":"2.0","id":"a","method":"initialize"})";
        const std::string n1 = R"({"jsonrpc":"2.0","method":"notifications/initialized"})";
        const std::string r2 =
            "{\"jsonrpc\":\"2.0\",\"id\":\"b\",\"method\":\"tools/call\",\"params\":{\"name\":\"stria_check\","
            "\"arguments\":{\"path\":"
            + layoutsJson + "}}}";
        const std::string payload = frameContentLength(r1) + frameContentLength(n1) + frameContentLength(r2);

        const ProcResult r = runCommandWithStdin({STRIA_BIN_PATH, "mcp"}, payload);
        ASSERT_EQ(r.exitCode, 0) << r.stderrText;
        EXPECT_TRUE(r.stderrText.empty()) << r.stderrText;
        std::vector<std::string> frames;
        std::string ferr;
        ASSERT_TRUE(parseContentLengthFrames(r.stdoutText, frames, ferr)) << ferr;
        ASSERT_EQ(frames.size(), 2U);

        JsonValue j1;
        JsonValue j2;
        std::string err;
        ASSERT_TRUE(parseJson(frames[0], j1, err)) << err;
        expectStrField(j1, "id", "a");
        const JsonValue* initRes = getField(j1, "result", JsonValue::Kind::Object);
        ASSERT_NE(initRes, nullptr);
        EXPECT_NE(getField(*initRes, "serverInfo", JsonValue::Kind::Object), nullptr);

        ASSERT_TRUE(parseJson(frames[1], j2, err)) << err;
        expectStrField(j2, "id", "b");
        const JsonValue* callRes = getField(j2, "result", JsonValue::Kind::Object);
        ASSERT_NE(callRes, nullptr);
        const JsonValue* content0 = getArrayElem(*callRes, "content", 0, JsonValue::Kind::Object);
        ASSERT_NE(content0, nullptr);
        const JsonValue* textVal = getField(*content0, "text", JsonValue::Kind::String);
        ASSERT_NE(textVal, nullptr);
        JsonValue inner;
        ASSERT_TRUE(parseJson(textVal->strVal, inner, err)) << err;
        expectBoolField(inner, "ok", true);
    }
}

TEST(QueryMcpTest, QuerySymbolsHeaderAndMcpRegexParityAndReDoSSafety)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto root = StriaTest::makeUniqueTempDir("stria_query_regex");
    ASSERT_FALSE(root.empty());
    const StriaTest::TempDirGuard guard(root);

    const auto progPath = guard.path() / "demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(progPath, R"(module demo

pub const MAX_WIRE_LEN: u32 = 64u32

pub struct WireHeader {
    magic: u32,
}

pub struct WireFooter {
    crc: u32,
}

pub struct OtherBox {
    v: i32,
}

pub fn math_add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn math_mul(a: i32, b: i32) -> i32 {
    a * b
}

pub fn math_sub(a: i32, b: i32) -> i32 {
    a - b
}

pub fn helper_x() -> i32 {
    0
}

pub fn aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa() -> i32 {
    1
}

test "math_add_case" {
    assert(math_add(1, 2) == 3)
}

test "other_case" {
    assert(helper_x() == 0)
}
)"));

    const auto hdrPath = guard.path() / "math_api.h";
    ASSERT_TRUE(StriaTest::writeTextFile(hdrPath, R"(#define WIRE_MAGIC 1
int math_add(int a, int b);
int math_mul(int a, int b);
int other_fn(void);
)"));

    auto verifyCompiler = [&](const std::string& binPath, std::string_view label) {
        SCOPED_TRACE(std::string(label));

        // 1. Anchored alternation via `--filter-regex`, `--filter /.../`, and `--filter ... --regex`.
        const std::vector<std::vector<std::string>> mathCmds = {
            {binPath, "query", "symbols", progPath.string(), "--filter-regex", "^math_(add|mul)$", "--json"},
            {binPath, "query", "symbols", progPath.string(), "--filter-regex=^math_(add|mul)$", "--json"},
            {binPath, "query", "symbols", progPath.string(), "--filter", "/^math_(add|mul)$/", "--json"},
            {binPath, "query", "symbols", progPath.string(), "--filter", "^math_(add|mul)$", "--regex", "--json"},
        };
        for (const auto& cmd : mathCmds) {
            const ProcResult r = runCommand(cmd);
            ASSERT_EQ(r.exitCode, 0) << r.stdoutText << "\n" << r.stderrText;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(r.stdoutText, j, err)) << err << "\n" << r.stdoutText;
            expectBoolField(j, "ok", true);
            const JsonValue* mods = getField(j, "modules", JsonValue::Kind::Array);
            ASSERT_NE(mods, nullptr);
            ASSERT_EQ(mods->arrVal.size(), 1U);
            const JsonValue* fns = getField(mods->arrVal[0], "functions", JsonValue::Kind::Array);
            const JsonValue* types = getField(mods->arrVal[0], "types", JsonValue::Kind::Array);
            const JsonValue* tests = getField(mods->arrVal[0], "tests", JsonValue::Kind::Array);
            ASSERT_NE(fns, nullptr);
            ASSERT_NE(types, nullptr);
            ASSERT_NE(tests, nullptr);
            EXPECT_EQ(fns->arrVal.size(), 2U) << r.stdoutText;
            EXPECT_TRUE(types->arrVal.empty()) << r.stdoutText;
            EXPECT_TRUE(tests->arrVal.empty()) << r.stdoutText;
            EXPECT_NE(r.stdoutText.find("\"name\":\"math_add\""), std::string::npos);
            EXPECT_NE(r.stdoutText.find("\"name\":\"math_mul\""), std::string::npos);
            EXPECT_EQ(r.stdoutText.find("\"name\":\"math_sub\""), std::string::npos);
            EXPECT_EQ(r.stdoutText.find("\"name\":\"helper_x\""), std::string::npos);
        }

        // 2. `/pattern/` matching struct types via alternation.
        {
            const ProcResult r = runCommand(
                {binPath, "query", "symbols", progPath.string(), "--filter", "/^Wire(Header|Footer)$/", "--json"});
            ASSERT_EQ(r.exitCode, 0) << r.stdoutText << "\n" << r.stderrText;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(r.stdoutText, j, err)) << err;
            expectBoolField(j, "ok", true);
            const JsonValue* mods = getField(j, "modules", JsonValue::Kind::Array);
            ASSERT_NE(mods, nullptr);
            ASSERT_EQ(mods->arrVal.size(), 1U);
            const JsonValue* types = getField(mods->arrVal[0], "types", JsonValue::Kind::Array);
            ASSERT_NE(types, nullptr);
            EXPECT_EQ(types->arrVal.size(), 2U) << r.stdoutText;
            EXPECT_NE(r.stdoutText.find("\"name\":\"WireHeader\""), std::string::npos);
            EXPECT_NE(r.stdoutText.find("\"name\":\"WireFooter\""), std::string::npos);
            EXPECT_EQ(r.stdoutText.find("\"name\":\"OtherBox\""), std::string::npos);
        }

        // 3. Anchored module-qualified test symbol match.
        {
            const ProcResult r = runCommand(
                {binPath, "query", "symbols", progPath.string(), "--filter-regex", "^demo::math_add_case$", "--json"});
            ASSERT_EQ(r.exitCode, 0) << r.stdoutText << "\n" << r.stderrText;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(r.stdoutText, j, err)) << err;
            const JsonValue* mods = getField(j, "modules", JsonValue::Kind::Array);
            ASSERT_NE(mods, nullptr);
            ASSERT_EQ(mods->arrVal.size(), 1U);
            const JsonValue* tests = getField(mods->arrVal[0], "tests", JsonValue::Kind::Array);
            ASSERT_NE(tests, nullptr);
            ASSERT_EQ(tests->arrVal.size(), 1U);
            expectStrField(tests->arrVal[0], "name", "math_add_case");
        }

        // 4. Literal substring `--filter` remains backwards-compatible.
        {
            const ProcResult r =
                runCommand({binPath, "query", "symbols", progPath.string(), "--filter", "Wire", "--json"});
            ASSERT_EQ(r.exitCode, 0) << r.stderrText;
            EXPECT_NE(r.stdoutText.find("\"name\":\"WireHeader\""), std::string::npos);
            EXPECT_NE(r.stdoutText.find("\"name\":\"WireFooter\""), std::string::npos);
            EXPECT_EQ(r.stdoutText.find("\"name\":\"OtherBox\""), std::string::npos);
        }

        // 5. Invalid regex patterns fail with exit 1 and structured error (JSON and human).
        {
            const ProcResult badJson =
                runCommand({binPath, "query", "symbols", progPath.string(), "--filter-regex", "[unclosed", "--json"});
            EXPECT_EQ(badJson.exitCode, 1);
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(badJson.stdoutText, j, err)) << err << "\n" << badJson.stdoutText;
            expectBoolField(j, "ok", false);
            const JsonValue* e = getField(j, "error", JsonValue::Kind::String);
            ASSERT_NE(e, nullptr);
            EXPECT_NE(e->strVal.find("invalid regex filter"), std::string::npos) << e->strVal;

            const ProcResult badSlash =
                runCommand({binPath, "query", "symbols", progPath.string(), "--filter", "/(unclosed/"});
            EXPECT_EQ(badSlash.exitCode, 1);
            EXPECT_NE(badSlash.stderrText.find("invalid regex filter"), std::string::npos) << badSlash.stderrText;
        }

        // 6. Rejects invalid flag combinations cleanly.
        {
            EXPECT_EQ(runCommand({binPath, "query", "symbols", progPath.string(), "--regex", "--json"}).exitCode, 1);
            EXPECT_EQ(runCommand({binPath, "query", "symbols", progPath.string(), "--filter", "Wire", "--filter-regex",
                                  "Wire", "--json"})
                          .exitCode,
                      1);
            EXPECT_EQ(runCommand({binPath, "query", "type", progPath.string(), "WireHeader", "--filter-regex", "Wire"})
                          .exitCode,
                      1);
        }

        // 7. ReDoS-safe pathological pattern finishes in linear time against 31-'a' symbol name.
        {
            const ProcResult redos =
                runCommand({binPath, "query", "symbols", progPath.string(), "--filter-regex", "^(a+)+b$", "--json"});
            ASSERT_EQ(redos.exitCode, 0) << redos.stderrText;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(redos.stdoutText, j, err)) << err;
            expectBoolField(j, "ok", true);
            const JsonValue* mods = getField(j, "modules", JsonValue::Kind::Array);
            ASSERT_NE(mods, nullptr);
            EXPECT_TRUE(mods->arrVal.empty()) << redos.stdoutText;
        }

        // 8. `stria query c` regex filtering parity.
        {
            const ProcResult r =
                runCommand({binPath, "query", "c", hdrPath.string(), "--filter-regex", "^math_(add|mul)$", "--json"});
            ASSERT_EQ(r.exitCode, 0) << r.stdoutText << "\n" << r.stderrText;
            JsonValue j;
            std::string err;
            ASSERT_TRUE(parseJson(r.stdoutText, j, err)) << err;
            expectBoolField(j, "ok", true);
            EXPECT_NE(r.stdoutText.find("\"name\":\"math_add\""), std::string::npos);
            EXPECT_NE(r.stdoutText.find("\"name\":\"math_mul\""), std::string::npos);
            EXPECT_EQ(r.stdoutText.find("\"name\":\"other_fn\""), std::string::npos);
        }

        // 9. `stria mcp` `stria_query_symbols` with `"regex": true`, invalid regex, and non-bool `"regex"`.
        {
            std::string progJson;
            Stria::appendJsonString(progJson, progPath.string());
            std::string ndjson;
            ndjson +=
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":"
                "\"stria_query_symbols\",\"arguments\":{\"path\":"
                + progJson + ",\"filter\":\"^math_(add|mul)$\",\"regex\":true}}}\n";
            ndjson +=
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":"
                "\"stria_query_symbols\",\"arguments\":{\"path\":"
                + progJson + ",\"filter\":\"[bad\",\"regex\":true}}}\n";
            ndjson +=
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":"
                "\"stria_query_symbols\",\"arguments\":{\"path\":"
                + progJson + ",\"filter\":\"math\",\"regex\":\"yes\"}}}\n";

            const ProcResult mcpRes = runCommandWithStdin({binPath, "mcp"}, ndjson);
            ASSERT_EQ(mcpRes.exitCode, 0) << mcpRes.stderrText;
            const auto lines = splitNonEmptyLines(mcpRes.stdoutText);
            ASSERT_EQ(lines.size(), 3U) << mcpRes.stdoutText;

            JsonValue j1;
            JsonValue j2;
            JsonValue j3;
            std::string err;
            ASSERT_TRUE(parseJson(lines[0], j1, err)) << err;
            const JsonValue* res1 = getField(j1, "result", JsonValue::Kind::Object);
            ASSERT_NE(res1, nullptr);
            expectBoolField(*res1, "isError", false);
            const JsonValue* c1 = getArrayElem(*res1, "content", 0, JsonValue::Kind::Object);
            ASSERT_NE(c1, nullptr);
            const JsonValue* t1 = getField(*c1, "text", JsonValue::Kind::String);
            ASSERT_NE(t1, nullptr);
            EXPECT_NE(t1->strVal.find("\"name\":\"math_add\""), std::string::npos);
            EXPECT_NE(t1->strVal.find("\"name\":\"math_mul\""), std::string::npos);
            EXPECT_EQ(t1->strVal.find("\"name\":\"math_sub\""), std::string::npos);

            ASSERT_TRUE(parseJson(lines[1], j2, err)) << err;
            const JsonValue* res2 = getField(j2, "result", JsonValue::Kind::Object);
            ASSERT_NE(res2, nullptr);
            expectBoolField(*res2, "isError", true);
            const JsonValue* c2 = getArrayElem(*res2, "content", 0, JsonValue::Kind::Object);
            ASSERT_NE(c2, nullptr);
            const JsonValue* t2 = getField(*c2, "text", JsonValue::Kind::String);
            ASSERT_NE(t2, nullptr);
            EXPECT_NE(t2->strVal.find("invalid regex filter"), std::string::npos);

            ASSERT_TRUE(parseJson(lines[2], j3, err)) << err;
            const JsonValue* e3 = getField(j3, "error", JsonValue::Kind::Object);
            ASSERT_NE(e3, nullptr);
            expectIntField(*e3, "code", -32602);
        }
    };

    verifyCompiler(STRIA_BOOTSTRAP_BIN_PATH, "stria-bootstrap");

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCompiler(selfHost->native.string(), "self-hosted stria");
#endif
}

TEST(QueryMcpTest, LinearRegexEngineLimitsUtf8FindAndFilterParsing)
{
    // 1. Default-constructed and moved-from LinearRegex never read out of bounds.
    {
        Stria::LinearRegex emptyRe;
        EXPECT_FALSE(emptyRe.isMatch(""));
        EXPECT_FALSE(emptyRe.isMatch("abc"));
        EXPECT_FALSE(emptyRe.find("abc").has_value());

        auto compiled = Stria::LinearRegex::compile("abc");
        ASSERT_TRUE(compiled.has_value()) << compiled.error();
        Stria::LinearRegex movedRe = std::move(*compiled);
        EXPECT_TRUE(movedRe.isMatch("xxabcyy"));
        EXPECT_FALSE(compiled->isMatch("abc"));
        EXPECT_FALSE(compiled->find("abc").has_value());
    }

    // 2. Leftmost-first find(), greedy vs lazy, anchors, and word boundaries.
    {
        auto greedy = Stria::LinearRegex::compile("a.*b");
        ASSERT_TRUE(greedy.has_value()) << greedy.error();
        const auto gm = greedy->find("axbxb");
        ASSERT_TRUE(gm.has_value());
        EXPECT_EQ(gm->start, 0U);
        EXPECT_EQ(gm->end, 5U);

        auto lazy = Stria::LinearRegex::compile("a.*?b");
        ASSERT_TRUE(lazy.has_value()) << lazy.error();
        const auto lm = lazy->find("axbxb");
        ASSERT_TRUE(lm.has_value());
        EXPECT_EQ(lm->start, 0U);
        EXPECT_EQ(lm->end, 3U);

        auto wb = Stria::LinearRegex::compile("\\bcat\\b");
        ASSERT_TRUE(wb.has_value()) << wb.error();
        EXPECT_TRUE(wb->isMatch("a cat!"));
        EXPECT_FALSE(wb->isMatch("scatter"));
        const auto wm = wb->find("a cat!");
        ASSERT_TRUE(wm.has_value());
        EXPECT_EQ(wm->start, 2U);
        EXPECT_EQ(wm->end, 5U);
    }

    // 3. Nested zero-instruction compile-step limits fail cleanly without hanging.
    {
        const auto zeroGroup = Stria::LinearRegex::compile("((((((?:){1000}){1000}){1000}){1000}){1000}){1000}");
        ASSERT_FALSE(zeroGroup.has_value());
        EXPECT_EQ(zeroGroup.error(), "compiled regular expression exceeds program size limit");

        const auto zeroAtom = Stria::LinearRegex::compile("(((((a{0}){1000}){1000}){1000}){1000}){1000}");
        ASSERT_FALSE(zeroAtom.has_value());
        EXPECT_EQ(zeroAtom.error(), "compiled regular expression exceeds program size limit");
    }

    // 4. Invalid UTF-8 in patterns fails cleanly. Invalid UTF-8 in haystacks steps safely.
    {
        const std::string badPat{'a', static_cast<char>(0xFF), 'b'};
        const auto badCompile = Stria::LinearRegex::compile(badPat);
        ASSERT_FALSE(badCompile.has_value());
        EXPECT_EQ(badCompile.error(), "pattern contains invalid UTF-8 bytes");

        const std::string rawHaystack{'a', static_cast<char>(0xFF), 'b', static_cast<char>(0xC3), 'c'};
        auto reB = Stria::LinearRegex::compile("b");
        ASSERT_TRUE(reB.has_value()) << reB.error();
        const auto mb = reB->find(rawHaystack);
        ASSERT_TRUE(mb.has_value());
        EXPECT_EQ(mb->start, 2U);
        EXPECT_EQ(mb->end, 3U);
    }

    // 5. parseFilterPattern edge cases preserve literal `/`, `//`, and `std/mem::`.
    {
        const auto pSlash = Stria::parseFilterPattern("/", false);
        EXPECT_EQ(pSlash.pattern, "/");
        EXPECT_FALSE(pSlash.isRegex);

        const auto pDoubleSlash = Stria::parseFilterPattern("//", false);
        EXPECT_EQ(pDoubleSlash.pattern, "//");
        EXPECT_FALSE(pDoubleSlash.isRegex);

        const auto pStdMem = Stria::parseFilterPattern("std/mem::", false);
        EXPECT_EQ(pStdMem.pattern, "std/mem::");
        EXPECT_FALSE(pStdMem.isRegex);

        const auto pRegex = Stria::parseFilterPattern("/foo/", false);
        EXPECT_EQ(pRegex.pattern, "foo");
        EXPECT_TRUE(pRegex.isRegex);

        const auto pSingleChar = Stria::parseFilterPattern("/a/", false);
        EXPECT_EQ(pSingleChar.pattern, "a");
        EXPECT_TRUE(pSingleChar.isRegex);

        const auto pForced = Stria::parseFilterPattern("/keep/", true);
        EXPECT_EQ(pForced.pattern, "/keep/");
        EXPECT_TRUE(pForced.isRegex);

        const auto pForcedEmpty = Stria::parseFilterPattern("", true);
        EXPECT_EQ(pForcedEmpty.pattern, "");
        EXPECT_TRUE(pForcedEmpty.isRegex);
    }
}

} // namespace
