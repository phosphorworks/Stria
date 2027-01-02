// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "BuildCache.h"
#include "CacheDir.h"
#include "Diag.h"
#include "EmitC.h"
#include "EmitNative.h"
#include "Formatter.h"
#include "Lexer.h"
#include "LinearRegex.h"
#include "Linter.h"
#include "Lockfile.h"
#include "LspServer.h"
#include "McpServer.h"
#include "ModuleCache.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Query.h"
#include "Rvsdg.h"
#include "Sema.h"
#include "Source.h"
#include "SpirvEmit.h"

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern char** environ;

#ifndef STRIA_VERSION
#define STRIA_VERSION "0.1.0"
#endif

namespace {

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

bool makeTempDir(std::filesystem::path& outDir, std::string& errOut)
{
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    if (ec || base.empty()) {
        errOut = "failed to resolve temporary directory";
        return false;
    }
    const std::string tmplStr = (base / "stria_build_XXXXXX").string();
    std::vector<char> tmpl(tmplStr.begin(), tmplStr.end());
    tmpl.push_back('\0');
    char* created = mkdtemp(tmpl.data());
    if (!created) {
        errOut = "failed to create temporary build directory";
        return false;
    }
    outDir = created;
    return true;
}

int spawnAndWait(const std::vector<std::string>& args, std::string& errOut,
                 const std::vector<std::pair<std::string, std::string>>& extraEnv = {}, bool suppressStdout = false)
{
    if (args.empty()) {
        errOut = "empty command";
        return -1;
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    std::vector<std::string> envStorage;
    std::vector<char*> envp;
    char** useEnv = environ;
    if (!extraEnv.empty()) {
        std::unordered_set<std::string> overrideKeys;
        for (const auto& kv : extraEnv) {
            overrideKeys.insert(kv.first);
        }
        if (environ != nullptr) {
            for (char** ep = environ; *ep != nullptr; ++ep) {
                const std::string_view entry(*ep);
                const size_t eq = entry.find('=');
                const std::string_view key = (eq == std::string_view::npos) ? entry : entry.substr(0, eq);
                if (!overrideKeys.contains(std::string(key))) {
                    envStorage.emplace_back(entry);
                }
            }
        }
        for (const auto& kv : extraEnv) {
            envStorage.push_back(kv.first + "=" + kv.second);
        }
        envp.reserve(envStorage.size() + 1);
        for (auto& s : envStorage) {
            envp.push_back(s.data());
        }
        envp.push_back(nullptr);
        useEnv = envp.data();
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_t* actionsPtr = nullptr;
    if (suppressStdout) {
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
        actionsPtr = &actions;
    }

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], actionsPtr, nullptr, argv.data(), useEnv);
    if (actionsPtr != nullptr) {
        posix_spawn_file_actions_destroy(&actions);
    }
    if (rc != 0) {
        errOut = "failed to execute '" + args[0] + "'";
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            errOut = "waitpid failed for '" + args[0] + "'";
            return -1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

bool readFileText(const std::filesystem::path& path, std::string& outText, std::string& errOut)
{
    std::ifstream in(path, std::ios::binary);
    if (!in.good()) {
        errOut = "failed to open '" + path.string() + "'";
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    if (in.bad()) {
        errOut = "failed to read '" + path.string() + "'";
        return false;
    }
    outText = oss.str();
    return true;
}

bool writeFileText(const std::filesystem::path& path, std::string_view content, std::string& errOut)
{
    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            errOut = "failed to create directory '" + path.parent_path().string() + "': " + ec.message();
            return false;
        }
    }

    std::error_code statEc;
    const auto existingStatus = std::filesystem::status(path, statEc);
    const bool preservePerms = (!statEc && std::filesystem::is_regular_file(existingStatus));

    static std::atomic<uint64_t> s_tmpSeq{0};
    const uint64_t seq = s_tmpSeq.fetch_add(1U, std::memory_order_relaxed);
    const std::filesystem::path tmpPath(path.string() + ".tmp." + std::to_string(static_cast<long>(::getpid())) + "."
                                        + std::to_string(seq));

    auto removeTemp = [&]() {
        std::error_code rmEc;
        std::filesystem::remove(tmpPath, rmEc);
    };

    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            errOut = "failed to create temporary file for '" + path.string() + "'";
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out.good()) {
            out.close();
            removeTemp();
            errOut = "failed to write '" + path.string() + "'";
            return false;
        }
        out.close();
        if (out.fail()) {
            removeTemp();
            errOut = "failed to close '" + path.string() + "'";
            return false;
        }
    }

    if (preservePerms) {
        std::error_code permEc;
        std::filesystem::permissions(tmpPath, existingStatus.permissions(), std::filesystem::perm_options::replace,
                                     permEc);
    }

    std::error_code renEc;
    std::filesystem::rename(tmpPath, path, renEc);
    if (renEc) {
        removeTemp();
        errOut = "failed to rename temporary file to '" + path.string() + "': " + renEc.message();
        return false;
    }
    return true;
}

bool parseU64Strict(std::string_view text, uint64_t& out)
{
    if (text.empty()) {
        return false;
    }
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), val);
    if (ec != std::errc{} || ptr != text.data() + text.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parseU32Strict(std::string_view text, uint32_t& out)
{
    uint64_t v = 0;
    if (!parseU64Strict(text, v) || v > UINT32_MAX) {
        return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

// Parses a positive base-10 job count fitting in uint32_t.
bool parseJobsValue(std::string_view raw, uint32_t& out)
{
    uint32_t v = 0;
    if (!parseU32Strict(raw, v) || v == 0U) {
        return false;
    }
    out = v;
    return true;
}

enum class JobsFlagStatus {
    Unmatched,
    Matched,
    MissingValue,
    InvalidValue,
};

// Parses -j <N>, -j<N>, --jobs <N>, or --jobs=<N>, advancing i on two-token forms.
JobsFlagStatus tryParseJobsFlag(int argc, char** argv, int& i, uint32_t& cliJobs, bool& hasCliJobs, std::string& errOut)
{
    const std::string_view arg = argv[i];
    if (arg == "-j") {
        if (i + 1 >= argc) {
            errOut = "missing value for '-j'";
            return JobsFlagStatus::MissingValue;
        }
        const std::string_view val = argv[++i];
        uint32_t n = 0;
        if (!parseJobsValue(val, n)) {
            errOut = "invalid '-j' value '" + std::string(val) + "' (expected positive integer)";
            return JobsFlagStatus::InvalidValue;
        }
        cliJobs = n;
        hasCliJobs = true;
        return JobsFlagStatus::Matched;
    }
    if (arg.size() > 2 && arg.starts_with("-j")) {
        const std::string_view val = arg.substr(2);
        uint32_t n = 0;
        if (!parseJobsValue(val, n)) {
            errOut = "invalid '-j' value '" + std::string(val) + "' (expected positive integer)";
            return JobsFlagStatus::InvalidValue;
        }
        cliJobs = n;
        hasCliJobs = true;
        return JobsFlagStatus::Matched;
    }
    if (arg == "--jobs") {
        if (i + 1 >= argc) {
            errOut = "missing value for '--jobs'";
            return JobsFlagStatus::MissingValue;
        }
        const std::string_view val = argv[++i];
        uint32_t n = 0;
        if (!parseJobsValue(val, n)) {
            errOut = "invalid '--jobs' value '" + std::string(val) + "' (expected positive integer)";
            return JobsFlagStatus::InvalidValue;
        }
        cliJobs = n;
        hasCliJobs = true;
        return JobsFlagStatus::Matched;
    }
    if (arg.starts_with("--jobs=")) {
        const std::string_view val = arg.substr(7);
        uint32_t n = 0;
        if (!parseJobsValue(val, n)) {
            errOut = "invalid '--jobs' value '" + std::string(val) + "' (expected positive integer)";
            return JobsFlagStatus::InvalidValue;
        }
        cliJobs = n;
        hasCliJobs = true;
        return JobsFlagStatus::Matched;
    }
    return JobsFlagStatus::Unmatched;
}

// Resolves final job count from explicit CLI flag or STRIA_JOBS environment variable.
std::expected<uint32_t, std::string> resolveEffectiveJobs(bool hasCliJobs, uint32_t cliJobs)
{
    if (hasCliJobs) {
        return cliJobs;
    }
    const char* rawEnv = std::getenv("STRIA_JOBS");
    if (rawEnv == nullptr || rawEnv[0] == '\0') {
        return 0U;
    }
    const std::string_view envView(rawEnv);
    uint32_t n = 0;
    if (!parseJobsValue(envView, n)) {
        return std::unexpected("invalid STRIA_JOBS value '" + std::string(envView) + "' (expected positive integer)");
    }
    return n;
}

bool isValidNewPackageName(std::string_view name)
{
    if (name.empty() || name == "." || name == ".." || name.front() == '-' || name.front() == '.') {
        return false;
    }
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

std::string sanitizeModuleIdent(std::string_view pkgName)
{
    std::string out;
    out.reserve(pkgName.size() + 4U);
    for (char c : pkgName) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty() || (out.front() >= '0' && out.front() <= '9')) {
        out.insert(0, "pkg_");
    }

    auto isSingleIdent = [](const std::string& candidate) -> bool {
        Stria::SourceManager sm;
        Stria::StringPool sp;
        Stria::DiagSink ds;
        const Stria::FileId fid = sm.addFile("<mod>", candidate);
        const Stria::TokenPool toks = Stria::lexFile(fid, sm, sp, ds);
        if (ds.hasErrors()) {
            return false;
        }
        return toks.kinds.size() == 3U && toks.kinds[1] == Stria::TokenKind::Ident
            && toks.kinds[2] == Stria::TokenKind::Eof;
    };

    if (!isSingleIdent(out)) {
        out.insert(0, "pkg_");
    }
    return out;
}

std::string shellSingleQuote(std::string_view text)
{
    std::string out;
    out.reserve(text.size() + 2U);
    out.push_back('\'');
    for (char c : text) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

std::string unescapeTsvField(std::string_view raw)
{
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            const char next = raw[++i];
            if (next == 't') {
                out.push_back('\t');
            } else if (next == 'n') {
                out.push_back('\n');
            } else if (next == 'r') {
                out.push_back('\r');
            } else if (next == '\\') {
                out.push_back('\\');
            } else {
                out.push_back(next);
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

struct TestRunEntry
{
    std::string name;
    bool passed = false;
    uint64_t durationNs = 0;
    std::string error;
};

bool parseTestReportTsv(const std::filesystem::path& reportPath, std::vector<TestRunEntry>& outEntries)
{
    outEntries.clear();
    std::string text;
    std::string err;
    if (!readFileText(reportPath, text, err)) {
        return false;
    }
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) {
            nl = text.size();
        }
        const std::string_view line(text.data() + pos, nl - pos);
        pos = nl + 1U;
        if (line.empty()) {
            continue;
        }
        const size_t t1 = line.find('\t');
        if (t1 == std::string_view::npos) {
            continue;
        }
        const size_t t2 = line.find('\t', t1 + 1U);
        if (t2 == std::string_view::npos) {
            continue;
        }
        const std::string_view status = line.substr(0, t1);
        const std::string_view durStr = line.substr(t1 + 1U, t2 - t1 - 1U);
        const size_t t3 = line.find('\t', t2 + 1U);
        const std::string_view nameRaw =
            (t3 == std::string_view::npos) ? line.substr(t2 + 1U) : line.substr(t2 + 1U, t3 - t2 - 1U);
        const std::string_view errRaw = (t3 == std::string_view::npos) ? std::string_view{} : line.substr(t3 + 1U);

        TestRunEntry entry;
        entry.passed = (status == "PASS");
        (void)parseU64Strict(durStr, entry.durationNs);
        entry.name = unescapeTsvField(nameRaw);
        entry.error = unescapeTsvField(errRaw);
        outEntries.push_back(std::move(entry));
    }
    return true;
}

int hexNibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

void appendUtf8CodePoint(std::string& out, uint32_t cp)
{
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

bool parseHex4(std::string_view json, size_t& pos, uint32_t& out)
{
    if (pos + 4U > json.size()) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4U; ++i) {
        const int nib = hexNibble(json[pos + i]);
        if (nib < 0) {
            return false;
        }
        v = (v << 4U) | static_cast<uint32_t>(nib);
    }
    pos += 4U;
    out = v;
    return true;
}

bool parseJsonStringAt(std::string_view json, size_t& pos, std::string& out)
{
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') {
        return false;
    }
    ++pos;
    out.clear();
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') {
            return true;
        }
        if (c == '\\') {
            if (pos >= json.size()) {
                return false;
            }
            const char esc = json[pos++];
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                uint32_t cp = 0;
                if (!parseHex4(json, pos, cp)) {
                    return false;
                }
                if (cp >= 0xD800U && cp <= 0xDBFFU && pos + 2U <= json.size() && json[pos] == '\\'
                    && json[pos + 1U] == 'u') {
                    size_t probe = pos + 2U;
                    uint32_t low = 0;
                    if (parseHex4(json, probe, low) && low >= 0xDC00U && low <= 0xDFFFU) {
                        pos = probe;
                        cp = 0x10000U + (((cp - 0xD800U) << 10U) | (low - 0xDC00U));
                    }
                }
                appendUtf8CodePoint(out, cp);
                break;
            }
            default:
                return false;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool findJsonFieldPos(std::string_view json, std::string_view key, size_t& outValPos)
{
    size_t pos = 0;
    auto skipWs = [&]() {
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
            ++pos;
        }
    };
    int depth = 0;
    while (pos < json.size()) {
        skipWs();
        if (pos >= json.size()) {
            break;
        }
        const char c = json[pos];
        if (c == '{' || c == '[') {
            ++depth;
            ++pos;
            continue;
        }
        if (c == '}' || c == ']') {
            if (depth > 0) {
                --depth;
            }
            ++pos;
            continue;
        }
        if (c == '"') {
            std::string strVal;
            if (!parseJsonStringAt(json, pos, strVal)) {
                return false;
            }
            skipWs();
            if (pos < json.size() && json[pos] == ':') {
                ++pos;
                skipWs();
                if (depth == 1 && strVal == key) {
                    outValPos = pos;
                    return true;
                }
            }
            continue;
        }
        ++pos;
    }
    return false;
}

bool extractJsonU64Field(std::string_view json, std::string_view key, uint64_t& outVal)
{
    size_t pos = 0;
    if (!findJsonFieldPos(json, key, pos)) {
        return false;
    }
    size_t end = pos;
    while (end < json.size() && json[end] >= '0' && json[end] <= '9') {
        ++end;
    }
    if (end == pos) {
        return false;
    }
    if (end < json.size()) {
        const char next = json[end];
        if (next != ' ' && next != '\t' && next != '\n' && next != '\r' && next != ',' && next != '}' && next != ']') {
            return false;
        }
    }
    return parseU64Strict(json.substr(pos, end - pos), outVal);
}

bool extractJsonStringField(std::string_view json, std::string_view key, std::string& outVal)
{
    size_t pos = 0;
    if (!findJsonFieldPos(json, key, pos)) {
        return false;
    }
    return parseJsonStringAt(json, pos, outVal);
}

bool extractJsonStringArrayField(std::string_view json, std::string_view key, std::vector<std::string>& outArr)
{
    outArr.clear();
    size_t pos = 0;
    if (!findJsonFieldPos(json, key, pos) || pos >= json.size() || json[pos] != '[') {
        return false;
    }
    ++pos;
    while (pos < json.size()) {
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
            ++pos;
        }
        if (pos < json.size() && json[pos] == ']') {
            return true;
        }
        std::string item;
        if (!parseJsonStringAt(json, pos, item)) {
            return false;
        }
        outArr.push_back(std::move(item));
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
            ++pos;
        }
        if (pos < json.size() && json[pos] == ',') {
            ++pos;
        }
    }
    return false;
}

void writeLastTestRunRecord(const std::filesystem::path& cacheDir, const std::vector<std::string>& failedNames)
{
    std::string json = "{\"failed\":[";
    for (size_t i = 0; i < failedNames.size(); ++i) {
        if (i > 0U) {
            json.push_back(',');
        }
        Stria::appendJsonString(json, failedNames[i]);
    }
    json += "]}\n";
    std::string err;
    (void)writeFileText(cacheDir / "last-test-run.json", json, err);
}

std::unordered_set<std::string> readLastTestRunFailed(const std::filesystem::path& cacheDir)
{
    std::unordered_set<std::string> failedSet;
    std::string text;
    std::string err;
    if (!readFileText(cacheDir / "last-test-run.json", text, err)) {
        return failedSet;
    }
    std::vector<std::string> items;
    if (extractJsonStringArrayField(text, "failed", items)) {
        for (auto& s : items) {
            failedSet.insert(std::move(s));
        }
    }
    return failedSet;
}

void writeLastFailureRecord(const std::filesystem::path& cacheDir, uint64_t seed, uint64_t iters,
                            std::string_view filter, const std::vector<std::string>& failedNames)
{
    std::string json = "{\"seed\":" + std::to_string(seed) + ",\"iters\":" + std::to_string(iters) + ",\"filter\":";
    Stria::appendJsonString(json, filter);
    json += ",\"failed\":[";
    for (size_t i = 0; i < failedNames.size(); ++i) {
        if (i > 0U) {
            json.push_back(',');
        }
        Stria::appendJsonString(json, failedNames[i]);
    }
    json += "]}\n";
    std::string err;
    (void)writeFileText(cacheDir / "last-failure.json", json, err);
}

struct ReplayRecord
{
    uint64_t seed = 1;
    uint64_t iters = 100;
    bool hasIters = false;
    std::string filter;
};

bool readReplayRecordFile(const std::filesystem::path& filePath, ReplayRecord& out, std::string& errOut)
{
    std::string text;
    if (!readFileText(filePath, text, errOut)) {
        return false;
    }
    if (!extractJsonU64Field(text, "seed", out.seed)) {
        errOut = "invalid replay record '" + filePath.string() + "': missing numeric 'seed'";
        return false;
    }
    uint64_t parsedIters = 0;
    if (extractJsonU64Field(text, "iters", parsedIters)) {
        if (parsedIters == 0) {
            errOut = "invalid replay record '" + filePath.string() + "': 'iters' must be positive";
            return false;
        }
        out.iters = parsedIters;
        out.hasIters = true;
    }
    (void)extractJsonStringField(text, "filter", out.filter);
    return true;
}

void printUsage()
{
    std::cout
        << "Usage:\n"
        << "  stria check [--incremental] [--cache-stats] [--no-cache] [--offline] [--no-codegen] [--override "
           "<name>=<path>] "
           "[--cache-dir <dir>] [-j <N> | --jobs <N>] [--json] <file.stria | dir | stria.toml>...\n"
        << "  stria emit-c <file.stria | dir | stria.toml> [-o <out.c>] [--lib] [--emit-header <out.h>] "
           "[--emit-cpp-header <out.hpp>] [--depfile <out.d>] [--symbols] [--offline] [--no-codegen] [--override "
           "<name>=<path>] "
           "[-j <N> | --jobs <N>]\n"
        << "  stria emit-spirv <file.stria | dir | stria.toml> [-o <out_file_or_dir>] [--shader <name>] "
           "[--target <target>] [--offline] [--no-codegen] [--override <name>=<path>] [-j <N> | --jobs <N>]\n"
        << "  stria build <file.stria | dir | stria.toml> [-o <output>] [--target <target>] "
           "[--emit-obj | --emit-staticlib | --emit-sharedlib] "
           "[--emit <exe|staticlib|cdylib>] [--emit-header <out.h>] [--emit-cpp-header <out.hpp>] [--depfile <out.d>] "
           "[--cc <compiler>] [--cache-dir <dir>] [--incremental] [--cache-stats] [--no-cache] [--keep-c] [--symbols] "
           "[-g | --debug-info] "
           "[--offline] [--no-codegen] [--override <name>=<path>] [-j <N> | --jobs <N>]\n"
        << "  stria build-native <file.stria | dir | stria.toml> -o <output> [--target <target>] "
           "[--emit-obj | --emit-staticlib | --emit-sharedlib] "
           "[--symbols] [-g | --debug-info] [--link <lib>] [--rpath <dir>] [--dynamic-linker <path>] "
           "[--depfile <out.d>] "
           "[--cache-dir <dir>] [--incremental] [--cache-stats] [--no-cache] [--offline] [--no-codegen] [--override "
           "<name>=<path>] "
           "[-j <N> | --jobs <N>]\n"
        << "  stria run <file.stria | dir | stria.toml> [--cc <compiler>] [--cache-dir <dir>] [--no-cache] "
           "[--symbols] [-g | --debug-info] [--offline] [--no-codegen] [--override <name>=<path>] [-j <N> | --jobs "
           "<N>] "
           "[-- <args>...]\n"
        << "  stria test <file.stria | dir | stria.toml> [--filter <substr|/regex/> | --filter-regex <regex>] [--list] "
           "[--failed] [--slowest <N>] "
           "[--seed <u64>] [--seeds <N>] [--fuzz <N>] [--replay <last|seed|path>] [--cache-dir <dir>] "
           "[--no-tests=error|ok|warn] [--cc <compiler>] [--symbols] [--offline] [--no-codegen] [--override "
           "<name>=<path>] "
           "[-j <N> | --jobs <N>] [--json]\n"
        << "  stria lock [project_dir] [--offline]\n"
        << "  stria new <dir> [--lib] [--name <pkg>]\n"
        << "  stria fmt [--check] <file.stria | dir>...\n"
        << "  stria lint [--fix] [--dry-run] [--json] <file.stria | dir>...\n"
        << "  stria query symbols <path> [--module <mod>] [--filter <substr|/regex/>] [--filter-regex <regex>] "
           "[--regex] [--json]\n"
        << "  stria query type <path> <name> [--module <mod>] [--json]\n"
        << "  stria query layout <path> <TypeName> [--module <mod>] [--json]\n"
        << "  stria query cap-trace <path> <fn_name> [--cap <CapName>] [--module <mod>] [--json]\n"
        << "  stria query ir <path> [fn_name] [--module <mod>] [--json]\n"
        << "  stria query shader <path> [--shader <name>] [--module <mod>] [--json]\n"
        << "  stria query c <path_or_header> [--filter <substr|/regex/>] [--filter-regex <regex>] [--regex] "
           "[--include-dir <dir>] [--define <K=V>] "
           "[--json]\n"
        << "  stria query cpp <path_or_header> [--std <c++23|c++20>] [--filter <substr|/regex/>] "
           "[--filter-regex <regex>] [--regex] [--include-dir <dir>] "
           "[--define <K=V>] [--json]\n"
        << "  stria lsp\n"
        << "  stria mcp\n"
        << "  stria dump-ast <file.stria>\n"
        << "  stria --version\n"
        << "\nTargets:\n"
        << "  x86_64-linux-elf, aarch64-linux-elf, x86_64-freebsd-elf, aarch64-freebsd-elf,\n"
        << "  wasm32, wasm64, x86_64-windows-pe, x86_64-windows-coff,\n"
        << "  aarch64-macos-macho, x86_64-macos-macho\n";
}

bool isSafeOutputStem(std::string_view name)
{
    if (name.empty() || name == "." || name == ".." || name.front() == '-') {
        return false;
    }
    return name.find('/') == std::string_view::npos && name.find('\\') == std::string_view::npos;
}

bool isSafeLinkLib(std::string_view lib)
{
    if (lib.empty() || lib.front() == '-') {
        return false;
    }
    for (char c : lib) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.' || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

struct NativeBuildInfo
{
    std::vector<std::string> cIncludeDirs;
    std::vector<std::string> cDefines;
    std::vector<std::string> pkgConfigLibDirs;
    std::vector<std::string> extraCflags;
    std::vector<std::string> externLinkLibs;
    std::vector<Stria::ResolvedCSource> cSources;
    std::string cppBridgeSource;
    std::string cppStd = "c++23";
    std::vector<std::string> cppIncludeDirs;
    std::vector<std::string> cppDefines;
    std::vector<std::string> cppLinkLibs;
    bool usesConcurrency = false;

    static NativeBuildInfo fromSema(const Stria::SemaResult& sema)
    {
        NativeBuildInfo info;
        info.cIncludeDirs = sema.cIncludeDirs;
        info.cDefines = sema.cDefines;
        info.pkgConfigLibDirs = sema.pkgConfigLibDirs;
        info.extraCflags = sema.extraCflags;
        info.externLinkLibs = sema.externLinkLibs;
        info.cSources = sema.cSources;
        info.cppBridgeSource = sema.cppBridgeSource;
        info.cppStd = sema.cppStd;
        info.cppIncludeDirs = sema.cppIncludeDirs;
        info.cppDefines = sema.cppDefines;
        info.cppLinkLibs = sema.cppLinkLibs;
        info.usesConcurrency = sema.usesConcurrency;
        return info;
    }
};

std::string deriveCxxCompiler(const std::string& cc)
{
    if (cc == "clang") {
        return "clang++";
    }
    if (cc == "gcc") {
        return "g++";
    }
    if (cc.size() > 6 && cc.ends_with("/clang")) {
        return cc + "++";
    }
    if (cc.size() > 4 && cc.ends_with("/gcc")) {
        return cc.substr(0, cc.size() - 3) + "g++";
    }
    return "c++";
}

enum class EmitKind : uint8_t {
    Exe = 0,
    StaticLib,
    Cdylib,
};

bool compileAndLinkProgram(const std::string& cc, const std::filesystem::path& cPath,
                           const std::filesystem::path& binPath, const std::filesystem::path& tmpDir,
                           const NativeBuildInfo& info, std::string& errOut, EmitKind emitKind = EmitKind::Exe,
                           bool debugSymbols = false, const char* optFlag = "-O2")
{
    std::vector<std::string> objFiles;
    const bool needsPic = (emitKind != EmitKind::Exe);
    const bool hideInternalSymbols = (emitKind == EmitKind::Cdylib);
    const bool needsPthread = info.usesConcurrency
        || std::find(info.extraCflags.begin(), info.extraCflags.end(), "-pthread") != info.extraCflags.end();

    // 1. Compile any `[[c_sources]]` C translation units.
    for (size_t i = 0; i < info.cSources.size(); ++i) {
        const auto& cs = info.cSources[i];
        const auto objPath = tmpDir / ("csrc_" + std::to_string(i) + ".o");
        std::vector<std::string> args = {cc, "-std=c11", "-O2", "-Wall", "-Wextra"};
        if (debugSymbols) {
            args.emplace_back("-g");
        }
        if (needsPic) {
            args.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            args.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        args.emplace_back("-c");
        args.push_back(cs.filePath);
        for (const auto& d : cs.includeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& d : info.cIncludeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            args.push_back("-D" + def);
        }
        for (const auto& def : cs.defines) {
            args.push_back("-D" + def);
        }
        args.emplace_back("-o");
        args.push_back(objPath.string());
        if (spawnAndWait(args, errOut) != 0) {
            return false;
        }
        objFiles.push_back(objPath.string());
    }

    // 2. Compile generated C++23 bridge TU when `cppimport` is used.
    const bool hasCpp = !info.cppBridgeSource.empty();
    const std::string cxx = deriveCxxCompiler(cc);
    if (hasCpp) {
        const auto cppPath = tmpDir / "cpp_bridge.cpp";
        const auto cppObj = tmpDir / "cpp_bridge.o";
        {
            std::ofstream out(cppPath, std::ios::binary);
            out << info.cppBridgeSource;
            if (!out.good()) {
                errOut = "failed to write '" + cppPath.string() + "'";
                return false;
            }
        }
        std::vector<std::string> args = {
            cxx, "-std=" + (info.cppStd.empty() ? std::string("c++23") : info.cppStd), "-O2", "-Wall", "-Wextra",
        };
        if (debugSymbols) {
            args.emplace_back("-g");
        }
        if (needsPic) {
            args.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            args.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        args.emplace_back("-c");
        args.push_back(cppPath.string());
        for (const auto& d : info.cppIncludeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& def : info.cppDefines) {
            args.push_back("-D" + def);
        }
        args.emplace_back("-o");
        args.push_back(cppObj.string());
        if (spawnAndWait(args, errOut) != 0) {
            return false;
        }
        objFiles.push_back(cppObj.string());
    }

    auto appendLinkFlags = [&](std::vector<std::string>& args) {
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        for (const auto& ldir : info.pkgConfigLibDirs) {
            args.push_back("-L" + ldir);
        }
        for (const auto& lib : info.externLinkLibs) {
            if (lib != "m" && isSafeLinkLib(lib)) {
                args.push_back("-l" + lib);
            }
        }
        for (const auto& lib : info.cppLinkLibs) {
            if (lib != "m" && isSafeLinkLib(lib)) {
                args.push_back("-l" + lib);
            }
        }
        args.emplace_back("-lm");
    };

    auto appendDeadStripFlags = [](std::vector<std::string>& args) {
#if defined(__APPLE__)
        args.emplace_back("-Wl,-dead_strip");
#elif defined(_WIN32) && !defined(__MINGW32__)
        args.emplace_back("-Wl,/OPT:REF");
#else
        args.emplace_back("-Wl,--gc-sections");
#endif
    };

    if (emitKind == EmitKind::Exe && objFiles.empty()) {
        std::vector<std::string> ccArgs = {
            cc,
            "-std=c11",
            "-ffp-contract=off",
            optFlag,
            "-ffunction-sections",
            "-Wall",
            "-Wextra",
            "-Wno-psabi",
            "-Werror=implicit-function-declaration",
        };
        if (debugSymbols) {
            ccArgs.emplace_back("-g");
        }
        if (needsPthread) {
            ccArgs.emplace_back("-pthread");
        }
        for (const auto& d : info.cIncludeDirs) {
            ccArgs.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            ccArgs.push_back("-D" + def);
        }
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(binPath.string());
        appendDeadStripFlags(ccArgs);
        appendLinkFlags(ccArgs);
        return spawnAndWait(ccArgs, errOut) == 0;
    }

    // 3. Compile main generated C11 file to object, then link or archive.
    const auto mainObj = tmpDir / "stria_main.o";
    {
        std::vector<std::string> ccArgs = {
            cc,      "-std=c11", "-ffp-contract=off", optFlag,
            "-Wall", "-Wextra",  "-Wno-psabi",        "-Werror=implicit-function-declaration",
        };
        if (emitKind == EmitKind::Exe) {
            ccArgs.emplace_back("-ffunction-sections");
        }
        if (debugSymbols) {
            ccArgs.emplace_back("-g");
        }
        if (needsPic) {
            ccArgs.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            ccArgs.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            ccArgs.emplace_back("-pthread");
        }
        ccArgs.emplace_back("-c");
        for (const auto& d : info.cIncludeDirs) {
            ccArgs.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            ccArgs.push_back("-D" + def);
        }
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(mainObj.string());
        if (spawnAndWait(ccArgs, errOut) != 0) {
            return false;
        }
    }

    if (emitKind == EmitKind::StaticLib) {
        std::error_code rmEc;
        std::filesystem::remove(binPath, rmEc);
        std::vector<std::string> arArgs = {"ar", "rcs", binPath.string(), mainObj.string()};
        for (const auto& obj : objFiles) {
            arArgs.push_back(obj);
        }
        return spawnAndWait(arArgs, errOut) == 0;
    }

    std::vector<std::string> linkArgs = {hasCpp ? cxx : cc};
    if (debugSymbols) {
        linkArgs.emplace_back("-g");
    }
    if (emitKind == EmitKind::Cdylib) {
        linkArgs.emplace_back("-shared");
    }
    linkArgs.push_back(mainObj.string());
    for (const auto& obj : objFiles) {
        linkArgs.push_back(obj);
    }
    linkArgs.emplace_back("-o");
    linkArgs.push_back(binPath.string());
    if (emitKind == EmitKind::Exe) {
        appendDeadStripFlags(linkArgs);
    }
    appendLinkFlags(linkArgs);
    return spawnAndWait(linkArgs, errOut) == 0;
}

std::string escapeDepfilePath(std::string_view path, bool isTarget = false)
{
    std::string out;
    out.reserve(path.size() + 8U);
    size_t backslashes = 0;
    for (size_t i = 0; i < path.size(); ++i) {
        const char c = path[i];
        if (c == '\\') {
            ++backslashes;
            out.push_back(c);
            continue;
        }
        const bool isDriveColon = (isTarget && c == ':' && i == 1U
                                   && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')));
        if (c == ' ' || c == '\t' || c == '#' || (isTarget && c == ':' && !isDriveColon)) {
            out.append(backslashes, '\\');
            out.push_back('\\');
            out.push_back(c);
            backslashes = 0;
            continue;
        }
        backslashes = 0;
        if (c == '$') {
            out.append("$$");
        } else {
            out.push_back(c);
        }
    }
    if (backslashes > 0U) {
        out.append(backslashes, '\\');
    }
    return out;
}

std::string normalizeDepPath(const std::filesystem::path& path)
{
    if (path.empty()) {
        return {};
    }
    std::error_code ec;
    const auto abs = std::filesystem::absolute(path, ec);
    const std::filesystem::path base = ec ? path : abs;
    std::string norm = base.lexically_normal().string();
    while (norm.size() > 1U && norm.back() == '/') {
        norm.pop_back();
    }
    return norm;
}

void addResolvedHeaderDep(const std::filesystem::path& rootDir, std::string_view headerName,
                          const std::vector<std::string>& includeDirs, const Stria::Program& program,
                          std::string_view moduleGlob, std::set<std::string>& outDeps)
{
    if (headerName.empty()) {
        return;
    }
    std::error_code ec;
    auto tryAdd = [&](const std::filesystem::path& cand) -> bool {
        ec.clear();
        if (std::filesystem::is_regular_file(cand, ec) && !ec) {
            const std::string norm = normalizeDepPath(cand);
            if (!norm.empty()) {
                outDeps.insert(norm);
            }
            return true;
        }
        return false;
    };

    const std::filesystem::path headerPath(headerName);
    if (headerPath.is_absolute()) {
        (void)tryAdd(headerPath);
        return;
    }
    for (const auto& inc : includeDirs) {
        const std::filesystem::path incPath(inc);
        const std::filesystem::path base = incPath.is_absolute() ? incPath : (rootDir / incPath);
        if (tryAdd(base / headerPath)) {
            return;
        }
    }
    for (const auto& lm : program.modules) {
        if (lm.filePath.empty()) {
            continue;
        }
        if (!moduleGlob.empty() && !Stria::matchModuleGlob(moduleGlob, lm.pathStr)
            && !Stria::matchModuleGlob(moduleGlob, lm.packageLocalPath)) {
            continue;
        }
        if (tryAdd(lm.filePath.parent_path() / headerPath)) {
            return;
        }
    }
    if (!rootDir.empty()) {
        (void)tryAdd(rootDir / headerPath);
    }
}

void addDirectImportHeaderDep(const Stria::LoadedModule& lm, const std::filesystem::path& fallbackRootDir,
                              std::string_view headerName, std::set<std::string>& outDeps)
{
    if (headerName.empty()) {
        return;
    }
    std::error_code ec;
    auto tryAdd = [&](const std::filesystem::path& cand) -> bool {
        ec.clear();
        if (std::filesystem::is_regular_file(cand, ec) && !ec) {
            const std::string norm = normalizeDepPath(cand);
            if (!norm.empty()) {
                outDeps.insert(norm);
            }
            return true;
        }
        return false;
    };

    const std::filesystem::path headerPath(headerName);
    if (headerPath.is_absolute()) {
        (void)tryAdd(headerPath);
        return;
    }
    if (!lm.filePath.empty() && tryAdd(lm.filePath.parent_path() / headerPath)) {
        return;
    }
    if (!lm.packageRoot.empty() && tryAdd(lm.packageRoot / headerPath)) {
        return;
    }
    if (!fallbackRootDir.empty()) {
        (void)tryAdd(fallbackRootDir / headerPath);
    }
}

std::vector<std::string> collectDepfileInputs(const Stria::Program& program, const Stria::AstPool& ast,
                                              const Stria::StringPool& strings)
{
    std::set<std::string> deps;
    std::error_code ec;
    auto addIfRegularFile = [&](const std::filesystem::path& p) {
        if (p.empty()) {
            return;
        }
        ec.clear();
        if (std::filesystem::is_regular_file(p, ec) && !ec) {
            const std::string norm = normalizeDepPath(p);
            if (!norm.empty()) {
                deps.insert(norm);
            }
        }
    };

    const std::filesystem::path manifestRoot = program.manifest ? program.manifest->rootDir : std::filesystem::path{};

    for (const auto& lm : program.modules) {
        if (!lm.filePath.empty()) {
            const std::string norm = normalizeDepPath(lm.filePath);
            if (!norm.empty()) {
                deps.insert(norm);
            }
        }
        if (!lm.packageRoot.empty()) {
            addIfRegularFile(lm.packageRoot / "stria.toml");
            addIfRegularFile(lm.packageRoot / "stria.lock");
            for (const auto& ch : lm.cHeaders) {
                addResolvedHeaderDep(lm.packageRoot, ch.header, ch.includeDirs, program, ch.module, deps);
            }
            for (const auto& cpph : lm.cppHeaders) {
                addResolvedHeaderDep(lm.packageRoot, cpph.header, cpph.includeDirs, program, cpph.module, deps);
            }
            for (const auto& cs : lm.cSources) {
                for (const auto& f : cs.files) {
                    const std::filesystem::path fp(f);
                    addIfRegularFile(fp.is_absolute() ? fp : (lm.packageRoot / fp));
                }
            }
        }
        if (lm.fileRoot != Stria::kInvalidNode && lm.fileRoot < ast.kinds.size()) {
            const uint32_t start = ast.a[lm.fileRoot];
            const uint32_t count = ast.b[lm.fileRoot];
            for (uint32_t di = 0; di < count; ++di) {
                const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(di);
                if (idx >= ast.listPool.size()) {
                    break;
                }
                const Stria::NodeId decl = ast.listPool[static_cast<size_t>(idx)];
                if (decl >= ast.kinds.size()) {
                    continue;
                }
                const Stria::NodeKind nk = ast.kinds[decl];
                if (nk != Stria::NodeKind::CImportDecl && nk != Stria::NodeKind::CppImportDecl) {
                    continue;
                }
                if (!Stria::evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                    continue;
                }
                const Stria::SymId sym = ast.names[decl];
                if (sym == Stria::kInvalidSym) {
                    continue;
                }
                std::string hdrName;
                if (Stria::unquoteStringLit(strings.view(sym), hdrName) && !hdrName.empty()) {
                    addDirectImportHeaderDep(lm, manifestRoot, hdrName, deps);
                }
            }
        }
    }

    std::vector<std::string> embedDeps;
    (void)Stria::collectEmbedAssetPaths(program, ast, strings, /*stopOnInvalid=*/false, embedDeps,
                                        /*includeSymlinkPaths=*/true);
    for (const auto& ep : embedDeps) {
        addIfRegularFile(ep);
    }

    if (program.manifest) {
        const auto& m = *program.manifest;
        addIfRegularFile(m.manifestPath);
        if (!m.rootDir.empty()) {
            addIfRegularFile(m.rootDir / "stria.lock");
            if (const auto wsManifest = Stria::findWorkspaceRoot(m.rootDir)) {
                addIfRegularFile(*wsManifest);
                addIfRegularFile(wsManifest->parent_path() / "stria.lock");
            }
            for (const auto& dep : m.pathDeps) {
                if (!dep.path.empty()) {
                    addIfRegularFile(dep.path / "stria.toml");
                }
            }
            for (const auto& ch : m.cHeaders) {
                addResolvedHeaderDep(m.rootDir, ch.header, ch.includeDirs, program, ch.module, deps);
            }
            for (const auto& cpph : m.cppHeaders) {
                addResolvedHeaderDep(m.rootDir, cpph.header, cpph.includeDirs, program, cpph.module, deps);
            }
            for (const auto& cs : m.cSources) {
                for (const auto& f : cs.files) {
                    const std::filesystem::path fp(f);
                    addIfRegularFile(fp.is_absolute() ? fp : (m.rootDir / fp));
                }
            }
        }
    }

    return std::vector<std::string>(deps.begin(), deps.end());
}

void refreshStaleOutputMtimes(const std::vector<std::string>& deps, const std::vector<std::filesystem::path>& outputs)
{
    std::error_code ec;
    bool hasMaxDep = false;
    std::filesystem::file_time_type maxDepMtime{};
    for (const auto& dep : deps) {
        ec.clear();
        const auto t = std::filesystem::last_write_time(dep, ec);
        if (!ec && (!hasMaxDep || t > maxDepMtime)) {
            maxDepMtime = t;
            hasMaxDep = true;
        }
    }
    if (!hasMaxDep) {
        return;
    }
    const auto now = std::filesystem::file_time_type::clock::now();
    const auto targetTime = (now > maxDepMtime) ? now : maxDepMtime;
    for (const auto& out : outputs) {
        if (out.empty()) {
            continue;
        }
        ec.clear();
        const auto outMtime = std::filesystem::last_write_time(out, ec);
        if (!ec && outMtime < maxDepMtime) {
            ec.clear();
            std::filesystem::last_write_time(out, targetTime, ec);
        }
    }
}

bool writeDepfile(const std::filesystem::path& depfilePath, const std::filesystem::path& outputTarget,
                  const std::vector<std::string>& deps, std::string& errOut)
{
    std::string content = escapeDepfilePath(outputTarget.string(), /*isTarget=*/true);
    content.push_back(':');
    for (const auto& dep : deps) {
        content.push_back(' ');
        content.append(escapeDepfilePath(dep, /*isTarget=*/false));
    }
    content.push_back('\n');
    return writeFileText(depfilePath, content, errOut);
}

bool compileToC(const std::string& path, Stria::SourceManager& sources, Stria::StringPool& strings,
                Stria::DiagSink& diags, std::string& outC, std::string& defaultOutName, NativeBuildInfo& outBuildInfo,
                bool libraryMode = false, std::string* outHeader = nullptr, const Stria::LoadOptions& loadOpts = {},
                bool emitLineDirectives = false, std::vector<std::string>* outDeps = nullptr,
                std::string* outCppHeader = nullptr)
{
    Stria::AstPool ast;
    Stria::Program program;
    if (!Stria::loadProgram(path, sources, strings, ast, diags, program, loadOpts)) {
        return false;
    }
    if (outDeps != nullptr) {
        *outDeps = collectDepfileInputs(program, ast, strings);
    }
    std::string exportPrefix;
    if (program.manifest && !program.manifest->packageName.empty()) {
        defaultOutName = program.manifest->packageName;
        exportPrefix = program.manifest->packageName;
    } else if (program.entryModuleId < program.modules.size()) {
        defaultOutName = program.modules[program.entryModuleId].filePath.stem().string();
        if (!program.modules[program.entryModuleId].pathStr.empty()) {
            exportPrefix = program.modules[program.entryModuleId].pathStr;
        } else {
            exportPrefix = defaultOutName;
        }
    }
    const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
    if (diags.hasErrors()) {
        return false;
    }
    outBuildInfo = NativeBuildInfo::fromSema(sema);
    Stria::EmitOptions emitOpts;
    emitOpts.libraryMode = libraryMode;
    emitOpts.exportPrefix = exportPrefix;
    emitOpts.emitLineDirectives = emitLineDirectives;
    outC = Stria::emitProgramC11(ast, strings, sema, diags, &sources, emitOpts);
    if (diags.hasErrors()) {
        return false;
    }
    if (outHeader != nullptr) {
        *outHeader = Stria::emitProgramCHeader(ast, strings, sema, exportPrefix);
    }
    if (outCppHeader != nullptr) {
        *outCppHeader = Stria::emitProgramCppHeader(ast, strings, sema, exportPrefix);
    }
    return true;
}

bool writeBinaryOutputFile(const std::filesystem::path& outPath, const std::vector<uint8_t>& bytes, bool executable,
                           std::string& errOut)
{
    const std::string_view view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!writeFileText(outPath, view, errOut)) {
        return false;
    }
    if (executable) {
        std::error_code ec;
        std::filesystem::permissions(outPath,
                                     std::filesystem::perms::owner_all | std::filesystem::perms::group_read
                                         | std::filesystem::perms::group_exec | std::filesystem::perms::others_read
                                         | std::filesystem::perms::others_exec,
                                     std::filesystem::perm_options::replace, ec);
        if (ec) {
            errOut = "failed to mark '" + outPath.string() + "' executable: " + ec.message();
            return false;
        }
    }
    return true;
}

std::string deriveDefaultOutStem(const Stria::Program& program, const std::string& inputPath)
{
    if (program.manifest && isSafeOutputStem(program.manifest->packageName)) {
        return program.manifest->packageName;
    }
    if (program.entryModuleId < program.modules.size()) {
        const std::string estem = program.modules[program.entryModuleId].filePath.stem().string();
        if (isSafeOutputStem(estem)) {
            return estem;
        }
    }
    const std::string istem = std::filesystem::path(inputPath).stem().string();
    if (isSafeOutputStem(istem)) {
        return istem;
    }
    return "a.out";
}

std::string deriveArchiveMemberName(const Stria::Program& program, const std::string& inputPath)
{
    const std::string stem = deriveDefaultOutStem(program, inputPath);
    if (stem.empty() || stem.size() > 253U || stem == "a.out") {
        return "stria_lib.o";
    }
    for (char ch : stem) {
        const uint8_t b = static_cast<uint8_t>(ch);
        if (b < 0x20U || b == 0x7FU) {
            return "stria_lib.o";
        }
    }
    return stem + ".o";
}

int runNativeEmitBuild(std::string_view cmdLabel, const std::string& inputPath, const std::string& outputPath,
                       Stria::NativeTarget target, bool emitObj, bool emitStaticLib, bool emitSharedLib,
                       const Stria::LoadOptions& loadOpts, const std::filesystem::path& cacheDir, bool noCache,
                       const std::string& depfilePath = {}, const std::vector<std::string>& extraLinkLibs = {},
                       const std::vector<std::string>& rpaths = {}, const std::string& dynamicLinker = {},
                       bool incremental = false, bool cacheStats = false, bool debugInfo = false,
                       bool emitSymbols = false)
{
    const int modeCount = (emitObj ? 1 : 0) + (emitStaticLib ? 1 : 0) + (emitSharedLib ? 1 : 0);
    if (modeCount > 1) {
        std::cerr << "stria " << cmdLabel
                  << ": '--emit-obj', '--emit-staticlib', and '--emit-sharedlib' cannot be combined\n";
        return 1;
    }
    if (emitObj && !Stria::targetSupportsEmitObj(target)) {
        std::cerr << "stria " << cmdLabel << ": E_TARGET_UNSUPPORTED: target '" << Stria::nativeTargetName(target)
                  << "' does not support '--emit-obj'\n";
        return 1;
    }
    if (emitStaticLib && !Stria::targetSupportsEmitStaticLib(target)) {
        std::cerr << "stria " << cmdLabel << ": E_TARGET_UNSUPPORTED: target '" << Stria::nativeTargetName(target)
                  << "' does not support '--emit-staticlib'\n";
        return 1;
    }
    if (emitSharedLib && !Stria::targetSupportsEmitSharedLib(target)) {
        std::cerr << "stria " << cmdLabel << ": E_TARGET_UNSUPPORTED: target '" << Stria::nativeTargetName(target)
                  << "' does not support '--emit-sharedlib'\n";
        return 1;
    }
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::Program program;
    Stria::LoadOptions nativeLoadOpts = loadOpts;
    nativeLoadOpts.target = Stria::nativeTargetInfo(target);
    if (!Stria::loadProgram(inputPath, sources, strings, ast, diags, program, nativeLoadOpts)) {
        std::cerr << diags.renderHuman(sources);
        return 1;
    }

    std::filesystem::path binPath = outputPath;
    if (binPath.empty()) {
        const std::string stem = deriveDefaultOutStem(program, inputPath);
        if (emitStaticLib) {
            binPath = "lib" + stem + ".a";
        } else if (emitSharedLib) {
            binPath = "lib" + stem + ".so";
        } else if (target == Stria::NativeTarget::Wasm32 || target == Stria::NativeTarget::Wasm64) {
            binPath = stem + ".wasm";
        } else if (target == Stria::NativeTarget::X86_64WindowsCoff
                   || (target == Stria::NativeTarget::X86_64WindowsPe && emitObj)) {
            binPath = stem + ".obj";
        } else if (target == Stria::NativeTarget::X86_64WindowsPe) {
            binPath = stem + ".exe";
        } else if (emitObj) {
            binPath = stem + ".o";
        } else {
            binPath = stem;
        }
    }

    const bool requireExec = Stria::isExecutableOutput(target, emitObj, emitStaticLib, emitSharedLib);
    Stria::BuildCacheRequest cacheReq;
    cacheReq.command = std::string(cmdLabel);
    cacheReq.backend = "native";
    cacheReq.targetTriple = std::string(Stria::nativeTargetName(target));
    cacheReq.emitKind = emitSharedLib ? "sharedlib" : (emitStaticLib ? "staticlib" : (emitObj ? "obj" : "exe"));
    cacheReq.emitObj = emitObj;
    cacheReq.debugSymbols = emitSymbols;
    cacheReq.debugInfo = debugInfo;
    cacheReq.offline = loadOpts.offline;
    cacheReq.depOverrides = loadOpts.depOverrides;

    const bool hasCustomLinkFlags = !extraLinkLibs.empty() || !rpaths.empty() || !dynamicLinker.empty();
    const bool effNoCache = noCache || hasCustomLinkFlags;
    const auto cacheKey = Stria::computeBuildCacheKey(program, ast, sources, strings, cacheReq, effNoCache, cacheDir);
    const std::filesystem::path stampPath =
        cacheKey ? Stria::buildStampPath(cacheDir, binPath) : std::filesystem::path{};

    const bool wantInc = incremental || cacheStats;
    std::optional<std::vector<Stria::ModuleFingerprint>> modFps;
    std::vector<bool> modIrHit;
    size_t cachedMods = 0;
    if (wantInc) {
        const std::string modeTag = "native:" + cacheReq.targetTriple + ":" + cacheReq.emitKind
            + (debugInfo ? ":g" : ":nog") + (emitSymbols ? ":sym" : ":nosym");
        modFps = Stria::computeProgramModuleFingerprints(program, ast, sources, strings, modeTag, effNoCache, cacheDir);
        if (modFps) {
            modIrHit.assign(modFps->size(), false);
            for (size_t i = 0; i < modFps->size(); ++i) {
                if (Stria::verifyModuleIrHit(cacheDir, (*modFps)[i]).has_value()) {
                    modIrHit[i] = true;
                    ++cachedMods;
                }
            }
        }
    }

    bool nobjCacheValid = true;
    if (emitObj && wantInc && cacheKey) {
        const auto nobjPath = Stria::nativeObjectCachePath(cacheDir, *cacheKey);
        const auto nobjStamp = Stria::nativeObjectStampPath(cacheDir, *cacheKey);
        nobjCacheValid = Stria::verifyCachedObjectHit(nobjPath, nobjStamp, *cacheKey);
    }

    const bool allModIrValid = !wantInc || (modFps.has_value() && cachedMods == modFps->size());
    if (cacheKey && diags.diagnostics().empty() && (!wantInc || (allModIrValid && nobjCacheValid))
        && Stria::verifyBuildCacheHit(stampPath, *cacheKey, binPath, requireExec)) {
        if (!depfilePath.empty()) {
            const auto deps = collectDepfileInputs(program, ast, strings);
            std::string depErr;
            if (!writeDepfile(depfilePath, binPath, deps, depErr)) {
                std::cerr << "stria " << cmdLabel << ": " << depErr << '\n';
                return 1;
            }
            refreshStaleOutputMtimes(deps, {binPath});
        }
        if (wantInc) {
            std::cout << "incremental build: " << program.modules.size() << " cached, 0 rebuilt\n";
        }
        return 0;
    }

    if (emitObj && wantInc && cacheKey && diags.diagnostics().empty() && nobjCacheValid && allModIrValid) {
        const auto nobjPath = Stria::nativeObjectCachePath(cacheDir, *cacheKey);
        if (Stria::copyFileAtomic(nobjPath, binPath, /*executable=*/false)) {
            if (!depfilePath.empty()) {
                std::string depErr;
                if (!writeDepfile(depfilePath, binPath, collectDepfileInputs(program, ast, strings), depErr)) {
                    std::cerr << "stria " << cmdLabel << ": " << depErr << '\n';
                    return 1;
                }
            }
            (void)Stria::storeBuildCacheStamp(stampPath, *cacheKey, binPath);
            std::cout << "incremental build: " << program.modules.size() << " cached, 0 rebuilt\n";
            return 0;
        }
    }

    const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
    if (diags.hasErrors()) {
        std::cerr << diags.renderHuman(sources);
        return 1;
    }

    Stria::NativeEmitOptions opts;
    opts.target = target;
    opts.emitObj = emitObj;
    opts.emitStaticLib = emitStaticLib;
    opts.emitSharedLib = emitSharedLib;
    opts.emitDebugInfo = debugInfo;
    opts.emitSymbols = emitSymbols;
    if (emitStaticLib) {
        opts.archiveMemberName = deriveArchiveMemberName(program, inputPath);
    }
    opts.sources = &sources;
    opts.extraLinkLibs = extraLinkLibs;
    opts.rpaths = rpaths;
    opts.dynamicLinker = dynamicLinker;
    auto emitted = Stria::emitProgramNative(ast, strings, sema, diags, opts);
    if (!emitted) {
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        if (!diags.hasErrors()) {
            std::cerr << "stria " << cmdLabel << ": " << emitted.error() << '\n';
        }
        return 1;
    }
    if (!diags.diagnostics().empty()) {
        std::cerr << diags.renderHuman(sources);
    }

    std::string ioErr;
    if (!writeBinaryOutputFile(binPath, *emitted, requireExec, ioErr)) {
        std::cerr << "stria " << cmdLabel << ": " << ioErr << '\n';
        return 1;
    }
    if (!depfilePath.empty()) {
        std::string depErr;
        if (!writeDepfile(depfilePath, binPath, collectDepfileInputs(program, ast, strings), depErr)) {
            std::cerr << "stria " << cmdLabel << ": " << depErr << '\n';
            return 1;
        }
    }
    if (cacheKey && diags.diagnostics().empty()) {
        (void)Stria::storeBuildCacheStamp(stampPath, *cacheKey, binPath);
        if (emitObj && (incremental || cacheStats)) {
            const auto nobjPath = Stria::nativeObjectCachePath(cacheDir, *cacheKey);
            const auto nobjStamp = Stria::nativeObjectStampPath(cacheDir, *cacheKey);
            (void)Stria::storeCachedObject(nobjPath, nobjStamp, *cacheKey, binPath);
        }
    }
    if (modFps && diags.diagnostics().empty()) {
        const Stria::RvsdgModule rvsdg = Stria::buildAndOptimizeRvsdg(ast, strings, sema);
        for (size_t i = 0; i < modFps->size(); ++i) {
            if (!modIrHit[i]) {
                (void)Stria::storeModuleIr(cacheDir, Stria::buildModuleIrArtifact((*modFps)[i], sema, rvsdg));
                (void)Stria::storeModuleSummary(cacheDir,
                                                Stria::buildModuleSummaryArtifact((*modFps)[i], sema, &rvsdg));
            }
        }
    }
    if (incremental || cacheStats) {
        const size_t totalMods = program.modules.size();
        const size_t rebuiltMods = (totalMods >= cachedMods) ? (totalMods - cachedMods) : totalMods;
        std::cout << "incremental build: " << cachedMods << " cached, " << rebuiltMods << " rebuilt\n";
    }
    return 0;
}

bool compileAndLinkSplitC11(const std::string& cc, const Stria::SplitCProgram& split,
                            const std::filesystem::path& binPath, const std::filesystem::path& tmpDir,
                            const std::filesystem::path& cacheDir, bool noCache, const NativeBuildInfo& info,
                            bool debugSymbols, const char* optFlag, size_t& outCached, size_t& outRebuilt,
                            std::string& errOut)
{
    outCached = 0;
    outRebuilt = 0;
    const bool needsPthread = info.usesConcurrency
        || std::find(info.extraCflags.begin(), info.extraCflags.end(), "-pthread") != info.extraCflags.end();
    const std::string declsHash = Stria::sha256Hex(split.declsHeader);
    const auto compilerFp =
        Stria::isBuildCacheDisabled(noCache) ? std::nullopt : Stria::runningCompilerFingerprint(cacheDir);
    const auto ccFp = (compilerFp && !Stria::isBuildCacheDisabled(noCache))
        ? Stria::resolveAndHashCompilerBinary(cc, cacheDir)
        : std::nullopt;
    const bool objCacheAllowed = !Stria::isBuildCacheDisabled(noCache) && compilerFp.has_value() && ccFp.has_value();

    std::string optKey = std::string(optFlag) + (debugSymbols ? ":g" : ":nog") + (needsPthread ? ":pth" : ":nopth");
    const std::filesystem::path headerPath = tmpDir / "stria_decls.h";
    bool headerWritten = false;
    std::vector<std::string> objFiles;
    objFiles.reserve(split.units.size());

    for (const auto& unit : split.units) {
        std::string objKey;
        std::filesystem::path cachedObj;
        std::filesystem::path cachedStamp;
        if (objCacheAllowed) {
            const std::string unitHash = Stria::sha256Hex(unit.cSource);
            objKey = Stria::computeCObjectCacheKey(*compilerFp, *ccFp, optKey, declsHash, unitHash);
            cachedObj = Stria::cObjectCachePath(cacheDir, objKey);
            cachedStamp = Stria::cObjectStampPath(cacheDir, objKey);
            if (Stria::verifyCachedObjectHit(cachedObj, cachedStamp, objKey)) {
                ++outCached;
                objFiles.push_back(cachedObj.string());
                continue;
            }
        }

        if (!headerWritten) {
            if (!writeFileText(headerPath, split.declsHeader, errOut)) {
                return false;
            }
            headerWritten = true;
        }
        const std::filesystem::path unitCPath = tmpDir / (unit.unitName + ".c");
        const std::filesystem::path unitObjPath = tmpDir / (unit.unitName + ".o");
        if (!writeFileText(unitCPath, unit.cSource, errOut)) {
            return false;
        }

        std::vector<std::string> ccArgs = {
            cc,
            "-std=c11",
            "-ffp-contract=off",
            optFlag,
            "-ffunction-sections",
            "-Wall",
            "-Wextra",
            "-Wno-psabi",
            "-Werror=implicit-function-declaration",
        };
        if (debugSymbols) {
            ccArgs.emplace_back("-g");
        }
        if (needsPthread) {
            ccArgs.emplace_back("-pthread");
        }
        ccArgs.emplace_back("-c");
        ccArgs.push_back("-I" + tmpDir.string());
        ccArgs.push_back(unitCPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(unitObjPath.string());
        if (spawnAndWait(ccArgs, errOut) != 0) {
            return false;
        }
        if (objCacheAllowed) {
            (void)Stria::storeCachedObject(cachedObj, cachedStamp, objKey, unitObjPath);
        }
        ++outRebuilt;
        objFiles.push_back(unitObjPath.string());
    }

    std::vector<std::string> linkArgs = {cc};
    if (debugSymbols) {
        linkArgs.emplace_back("-g");
    }
    if (needsPthread) {
        linkArgs.emplace_back("-pthread");
    }
    for (const auto& obj : objFiles) {
        linkArgs.push_back(obj);
    }
    linkArgs.emplace_back("-o");
    linkArgs.push_back(binPath.string());
#if defined(__APPLE__)
    linkArgs.emplace_back("-Wl,-dead_strip");
#elif defined(_WIN32) && !defined(__MINGW32__)
    linkArgs.emplace_back("-Wl,/OPT:REF");
#else
    linkArgs.emplace_back("-Wl,--gc-sections");
#endif
    linkArgs.emplace_back("-lm");
    return spawnAndWait(linkArgs, errOut) == 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        printUsage();
        return 1;
    }

    const std::string_view cmd = argv[1];
    if (cmd == "--version" || cmd == "-V") {
        std::cout << "stria " << STRIA_VERSION << " (stage0)\n";
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        printUsage();
        return 0;
    }

    if (cmd == "check") {
        bool jsonMode = false;
        bool incremental = false;
        bool cacheStats = false;
        bool noCache = false;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;
        std::string cacheDirArg;
        std::vector<std::string> files;
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--incremental") {
                incremental = true;
            } else if (arg == "--cache-stats") {
                cacheStats = true;
            } else if (arg == "--no-cache") {
                noCache = true;
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--override'");
                } else {
                    auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                    if (!parsed) {
                        diags.error(parsed.error().code, Stria::Span{}, parsed.error().message);
                    } else {
                        loadOpts.depOverrides[parsed->first] = parsed->second;
                    }
                }
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    diags.error(parsed.error().code, Stria::Span{}, parsed.error().message);
                } else {
                    loadOpts.depOverrides[parsed->first] = parsed->second;
                }
            } else if (arg == "--cache-dir") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--cache-dir'");
                } else {
                    cacheDirArg = argv[++i];
                }
            } else if (arg.starts_with("--cache-dir=")) {
                cacheDirArg = std::string(arg.substr(12));
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--target'");
                } else {
                    auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                    if (!parsedTarget) {
                        diags.error("E_TARGET_UNSUPPORTED", Stria::Span{}, parsedTarget.error());
                    } else {
                        loadOpts.target = *parsedTarget;
                    }
                }
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    diags.error("E_TARGET_UNSUPPORTED", Stria::Span{}, parsedTarget.error());
                } else {
                    loadOpts.target = *parsedTarget;
                }
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst == JobsFlagStatus::MissingValue) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, jobsErr);
                } else if (jst == JobsFlagStatus::InvalidValue) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, jobsErr);
                } else if (arg.starts_with("-")) {
                    diags.error("E_CLI_UNKNOWN_FLAG", Stria::Span{}, "unknown flag '" + std::string(arg) + "'");
                } else {
                    files.emplace_back(arg);
                }
            }
        }
        if (!diags.hasErrors()) {
            const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs);
            if (!effJobs) {
                diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, effJobs.error());
            }
        }
        if (files.empty() && !diags.hasErrors()) {
            diags.error("E_CLI_NO_INPUT", Stria::Span{}, "expected at least one <file.stria | dir | stria.toml>");
        }

        const auto t0 = std::chrono::steady_clock::now();
        size_t totalCached = 0;
        size_t totalChecked = 0;

        if (!diags.hasErrors()) {
            // Expand virtual [workspace] inputs into their declared member directories.
            std::vector<std::string> expandedFiles;
            expandedFiles.reserve(files.size());
            for (const auto& path : files) {
                std::error_code wsEc;
                const std::filesystem::path p(path);
                std::filesystem::path candMf;
                if (std::filesystem::is_directory(p, wsEc) && !wsEc) {
                    candMf = p / "stria.toml";
                } else if (p.filename() == "stria.toml") {
                    candMf = p;
                }
                if (!candMf.empty() && std::filesystem::is_regular_file(candMf, wsEc) && !wsEc) {
                    Stria::Manifest wsM;
                    Stria::DiagSink wsDiags;
                    if (Stria::loadManifest(candMf, wsM, wsDiags) && wsM.isVirtualWorkspace()) {
                        if (wsM.workspaceMembers.empty()) {
                            diags.error("E_WORKSPACE_EMPTY", Stria::Span{}, "workspace has no members");
                            break;
                        }
                        for (const auto& mem : wsM.workspaceMembers) {
                            expandedFiles.push_back((wsM.rootDir / mem).string());
                        }
                        continue;
                    }
                }
                expandedFiles.push_back(path);
            }
            if (!diags.hasErrors()) {
                for (const auto& path : expandedFiles) {
                    const auto projRoot = Stria::resolveProjectRoot(path);
                    const auto cacheDir = Stria::resolveProjectCacheDir(projRoot, cacheDirArg);
                    const Stria::ScopedCacheDirOverride cacheScope(cacheDir);

                    const size_t diagsBefore = diags.diagnostics().size();
                    Stria::AstPool ast;
                    Stria::Program program;
                    if (!Stria::loadProgram(path, sources, strings, ast, diags, program, loadOpts)) {
                        continue;
                    }
                    bool inputHasErr = false;
                    for (size_t d = diagsBefore; d < diags.diagnostics().size(); ++d) {
                        if (diags.diagnostics()[d].severity == Stria::Severity::Error) {
                            inputHasErr = true;
                            break;
                        }
                    }
                    if (inputHasErr) {
                        continue;
                    }

                    if (incremental || cacheStats) {
                        const auto modFps = Stria::computeProgramModuleFingerprints(program, ast, sources, strings,
                                                                                    "check", noCache, cacheDir);
                        if (modFps) {
                            std::vector<bool> modHit(modFps->size(), false);
                            size_t hitCount = 0;
                            for (size_t mi = 0; mi < modFps->size(); ++mi) {
                                if (Stria::verifyModuleSummaryHit(cacheDir, (*modFps)[mi]).has_value()) {
                                    modHit[mi] = true;
                                    ++hitCount;
                                }
                            }
                            if (hitCount == modFps->size() && diags.diagnostics().size() == diagsBefore) {
                                totalCached += hitCount;
                                continue;
                            }

                            const size_t checkDiagsBefore = diags.diagnostics().size();
                            const Stria::SemaResult res = Stria::checkProgram(ast, program, strings, diags);
                            const bool inputClean = (diags.diagnostics().size() == checkDiagsBefore);
                            if (inputClean) {
                                for (size_t mi = 0; mi < modFps->size(); ++mi) {
                                    if (!modHit[mi]) {
                                        (void)Stria::storeModuleSummary(
                                            cacheDir, Stria::buildModuleSummaryArtifact((*modFps)[mi], res));
                                    }
                                }
                                totalCached += hitCount;
                                totalChecked +=
                                    (modFps->size() >= hitCount) ? (modFps->size() - hitCount) : modFps->size();
                            } else {
                                for (size_t mi = 0; mi < modFps->size(); ++mi) {
                                    if (!modHit[mi]) {
                                        std::error_code rmEc;
                                        std::filesystem::remove(
                                            Stria::moduleSummaryPath(cacheDir, (*modFps)[mi].moduleCacheKey), rmEc);
                                    }
                                }
                            }
                        } else {
                            (void)Stria::checkProgram(ast, program, strings, diags);
                            totalChecked += program.modules.size();
                        }
                    } else {
                        Stria::BuildCacheRequest checkReq;
                        checkReq.command = "check";
                        checkReq.targetTriple = Stria::targetCacheKey(loadOpts.target);
                        checkReq.offline = loadOpts.offline;
                        checkReq.depOverrides = loadOpts.depOverrides;
                        const auto checkKey =
                            Stria::computeBuildCacheKey(program, ast, sources, strings, checkReq, noCache, cacheDir);
                        const std::filesystem::path stampPath =
                            checkKey ? Stria::checkStampPath(cacheDir, path) : std::filesystem::path{};
                        if (checkKey && diags.diagnostics().size() == diagsBefore
                            && Stria::verifyCheckCacheHit(stampPath, *checkKey).has_value()) {
                            continue;
                        }
                        const size_t checkDiagsBefore = diags.diagnostics().size();
                        const Stria::SemaResult res = Stria::checkProgram(ast, program, strings, diags);
                        if (checkKey) {
                            if (diags.diagnostics().size() == checkDiagsBefore) {
                                Stria::CheckCacheStamp st;
                                st.inputHash = *checkKey;
                                st.moduleCount = program.modules.size();
                                st.typeCount = res.types.count();
                                st.fnCount = res.fns.size();
                                (void)Stria::storeCheckCacheStamp(stampPath, st);
                            } else {
                                std::error_code rmEc;
                                std::filesystem::remove(stampPath, rmEc);
                            }
                        }
                    }
                }
            }
        }

        const auto t1 = std::chrono::steady_clock::now();
        const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (jsonMode) {
            std::cout << diags.renderJson(sources, elapsedMs);
        } else if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        } else if (incremental || cacheStats) {
            std::cout << "incremental check: " << totalCached << " cached, " << totalChecked << " checked\n";
        }
        return diags.hasErrors() ? 1 : 0;
    }

    if (cmd == "emit-c") {
        std::string inputPath;
        std::string outputPath;
        std::string emitCppPath;
        std::string emitHeaderPath;
        bool emitHeaderFlag = false;
        std::string emitCppHeaderPath;
        bool emitCppHeaderFlag = false;
        std::string depfilePath;
        bool depfileFlag = false;
        bool libMode = false;
        bool symbols = false;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
            } else if (arg == "--emit-cpp") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--emit-cpp'\n";
                    return 1;
                }
                emitCppPath = argv[++i];
            } else if (arg == "--lib") {
                libMode = true;
            } else if (arg == "--symbols") {
                symbols = true;
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--override'\n";
                    return 1;
                }
                auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                if (!parsed) {
                    std::cerr << "stria emit-c: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    std::cerr << "stria emit-c: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg == "--emit-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--emit-header'\n";
                    return 1;
                }
                emitHeaderFlag = true;
                emitHeaderPath = argv[++i];
            } else if (arg.starts_with("--emit-header=")) {
                emitHeaderFlag = true;
                emitHeaderPath = std::string(arg.substr(14));
            } else if (arg == "--emit-cpp-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--emit-cpp-header'\n";
                    return 1;
                }
                emitCppHeaderFlag = true;
                emitCppHeaderPath = argv[++i];
            } else if (arg.starts_with("--emit-cpp-header=")) {
                emitCppHeaderFlag = true;
                emitCppHeaderPath = std::string(arg.substr(18));
            } else if (arg == "--depfile") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--depfile'\n";
                    return 1;
                }
                depfileFlag = true;
                depfilePath = argv[++i];
            } else if (arg.starts_with("--depfile=")) {
                depfileFlag = true;
                depfilePath = std::string(arg.substr(10));
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--target'\n";
                    return 1;
                }
                auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                if (!parsedTarget) {
                    std::cerr << "stria emit-c: " << parsedTarget.error() << '\n';
                    return 1;
                }
                loadOpts.target = *parsedTarget;
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    std::cerr << "stria emit-c: " << parsedTarget.error() << '\n';
                    return 1;
                }
                loadOpts.target = *parsedTarget;
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst != JobsFlagStatus::Unmatched) {
                    std::cerr << "stria emit-c: " << jobsErr << '\n';
                    return 1;
                }
                if (arg.starts_with("-")) {
                    std::cerr << "stria emit-c: unknown flag '" << arg << "'\n";
                    return 1;
                }
                if (inputPath.empty()) {
                    inputPath = std::string(arg);
                } else {
                    std::cerr << "stria emit-c: unexpected extra argument '" << arg << "'\n";
                    return 1;
                }
            }
        }
        if (const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs); !effJobs) {
            std::cerr << "stria emit-c: " << effJobs.error() << '\n';
            return 1;
        }
        if (emitHeaderFlag && emitHeaderPath.empty()) {
            std::cerr << "stria emit-c: '--emit-header' requires a non-empty path\n";
            return 1;
        }
        if (emitCppHeaderFlag && emitCppHeaderPath.empty()) {
            std::cerr << "stria emit-c: '--emit-cpp-header' requires a non-empty path\n";
            return 1;
        }
        if (depfileFlag && depfilePath.empty()) {
            std::cerr << "stria emit-c: '--depfile' requires a non-empty path\n";
            return 1;
        }
        if (emitHeaderFlag && !libMode) {
            std::cerr << "stria emit-c: '--emit-header' requires '--lib'\n";
            return 1;
        }
        if (emitCppHeaderFlag && !libMode) {
            std::cerr << "stria emit-c: '--emit-cpp-header' requires '--lib'\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria emit-c: expected <file.stria | dir | stria.toml>\n";
            return 1;
        }
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string cCode;
        std::string headerCode;
        std::string cppHeaderCode;
        std::string defaultOutName;
        NativeBuildInfo buildInfo;
        std::vector<std::string> depInputs;
        if (!compileToC(inputPath, sources, strings, diags, cCode, defaultOutName, buildInfo, libMode,
                        emitHeaderPath.empty() ? nullptr : &headerCode, loadOpts, symbols,
                        depfileFlag ? &depInputs : nullptr, emitCppHeaderPath.empty() ? nullptr : &cppHeaderCode)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        std::string ioErr;
        if (outputPath.empty()) {
            std::cout << cCode;
        } else {
            if (!writeFileText(outputPath, cCode, ioErr)) {
                std::cerr << "stria emit-c: " << ioErr << '\n';
                return 1;
            }
        }
        if (!emitCppPath.empty()) {
            if (!writeFileText(emitCppPath, buildInfo.cppBridgeSource, ioErr)) {
                std::cerr << "stria emit-c: " << ioErr << '\n';
                return 1;
            }
        }
        if (!emitHeaderPath.empty()) {
            if (!writeFileText(emitHeaderPath, headerCode, ioErr)) {
                std::cerr << "stria emit-c: " << ioErr << '\n';
                return 1;
            }
        }
        if (!emitCppHeaderPath.empty()) {
            if (!writeFileText(emitCppHeaderPath, cppHeaderCode, ioErr)) {
                std::cerr << "stria emit-c: " << ioErr << '\n';
                return 1;
            }
        }
        if (depfileFlag) {
            const std::filesystem::path depTarget = !outputPath.empty()
                ? std::filesystem::path(outputPath)
                : (!emitHeaderPath.empty()
                       ? std::filesystem::path(emitHeaderPath)
                       : (!emitCppHeaderPath.empty()
                              ? std::filesystem::path(emitCppHeaderPath)
                              : std::filesystem::path((defaultOutName.empty() ? std::string("a.out") : defaultOutName)
                                                      + ".c")));
            if (!writeDepfile(depfilePath, depTarget, depInputs, ioErr)) {
                std::cerr << "stria emit-c: " << ioErr << '\n';
                return 1;
            }
        }
        return 0;
    }

    if (cmd == "emit-spirv") {
        std::string inputPath;
        std::string outputPath;
        bool hasOutputPath = false;
        std::string shaderFilter;
        bool hasShaderFilter = false;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-spirv: missing value for '-o'\n";
                    return 1;
                }
                hasOutputPath = true;
                outputPath = argv[++i];
            } else if (arg == "--shader") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-spirv: missing value for '--shader'\n";
                    return 1;
                }
                hasShaderFilter = true;
                shaderFilter = argv[++i];
            } else if (arg.starts_with("--shader=")) {
                hasShaderFilter = true;
                shaderFilter = std::string(arg.substr(9));
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-spirv: missing value for '--override'\n";
                    return 1;
                }
                auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                if (!parsed) {
                    std::cerr << "stria emit-spirv: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    std::cerr << "stria emit-spirv: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-spirv: missing value for '--target'\n";
                    return 1;
                }
                auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                if (!parsedTarget) {
                    std::cerr << "stria emit-spirv: " << parsedTarget.error() << '\n';
                    return 1;
                }
                loadOpts.target = *parsedTarget;
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    std::cerr << "stria emit-spirv: " << parsedTarget.error() << '\n';
                    return 1;
                }
                loadOpts.target = *parsedTarget;
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst != JobsFlagStatus::Unmatched) {
                    std::cerr << "stria emit-spirv: " << jobsErr << '\n';
                    return 1;
                }
                if (arg.starts_with("-")) {
                    std::cerr << "stria emit-spirv: unknown flag '" << arg << "'\n";
                    return 1;
                }
                if (inputPath.empty()) {
                    inputPath = std::string(arg);
                } else {
                    std::cerr << "stria emit-spirv: unexpected extra argument '" << arg << "'\n";
                    return 1;
                }
            }
        }
        if (const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs); !effJobs) {
            std::cerr << "stria emit-spirv: " << effJobs.error() << '\n';
            return 1;
        }
        if (hasOutputPath && outputPath.empty()) {
            std::cerr << "stria emit-spirv: '-o' requires a non-empty path\n";
            return 1;
        }
        if (hasShaderFilter && shaderFilter.empty()) {
            std::cerr << "stria emit-spirv: '--shader' requires a non-empty name\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria emit-spirv: expected <file.stria | dir | stria.toml>\n";
            return 1;
        }

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        Stria::AstPool ast;
        Stria::Program program;
        if (!Stria::loadProgram(inputPath, sources, strings, ast, diags, program, loadOpts) || diags.hasErrors()) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
        if (diags.hasErrors()) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }

        std::vector<uint32_t> selected;
        for (uint32_t ki = 0; ki < static_cast<uint32_t>(sema.kernels.size()); ++ki) {
            const auto& fn = sema.fns[sema.kernels[ki].fnIdx];
            const std::string fnName(strings.view(fn.name));
            const std::string modPath =
                (fn.moduleId < program.modules.size()) ? program.modules[fn.moduleId].pathStr : "";
            if (!shaderFilter.empty()) {
                const std::string qual = modPath.empty() ? fnName : (modPath + "." + fnName);
                if (fnName != shaderFilter && qual != shaderFilter) {
                    continue;
                }
            }
            selected.push_back(ki);
        }

        if (selected.empty()) {
            if (!shaderFilter.empty()) {
                std::cerr << "stria emit-spirv: shader '" << shaderFilter << "' not found\n";
            } else {
                std::cerr << "stria emit-spirv: no shaders found in '" << inputPath << "'\n";
            }
            return 1;
        }
        if (!shaderFilter.empty() && selected.size() > 1U) {
            std::cerr << "stria emit-spirv: shader '" << shaderFilter
                      << "' is ambiguous. Qualify it as '<module>.<name>'\n";
            return 1;
        }

        bool writeSingleDirectFile = false;
        std::filesystem::path outDir;
        if (selected.size() == 1U && hasOutputPath) {
            std::error_code ec;
            const bool isDir = std::filesystem::is_directory(outputPath, ec) && !ec;
            const bool endsWithSep = (outputPath.back() == '/' || outputPath.back() == '\\');
            if (!isDir && !endsWithSep) {
                writeSingleDirectFile = true;
            } else {
                outDir = std::filesystem::path(outputPath);
            }
        } else if (selected.size() > 1U && hasOutputPath) {
            std::error_code ec;
            const bool exists = std::filesystem::exists(outputPath, ec) && !ec;
            const bool isDir = exists && std::filesystem::is_directory(outputPath, ec) && !ec;
            const bool looksLikeSpvFile = outputPath.ends_with(".spv");
            if ((exists && !isDir) || looksLikeSpvFile) {
                std::cerr << "stria emit-spirv: multiple shaders require an output directory for '-o' or '--shader "
                             "<name>'\n";
                return 1;
            }
            outDir = std::filesystem::path(outputPath);
        } else if (hasOutputPath) {
            outDir = std::filesystem::path(outputPath);
        }

        if (!writeSingleDirectFile && !outDir.empty()) {
            std::error_code ec;
            std::filesystem::create_directories(outDir, ec);
            if (ec) {
                std::cerr << "stria emit-spirv: failed to create directory '" << outDir.string()
                          << "': " << ec.message() << '\n';
                return 1;
            }
        }

        const Stria::RvsdgModule rvsdg = Stria::buildAndOptimizeRvsdg(ast, strings, sema);
        std::unordered_map<uint32_t, uint32_t> rvsdgByFn;
        for (uint32_t ri = 0; ri < static_cast<uint32_t>(rvsdg.functions.size()); ++ri) {
            rvsdgByFn[rvsdg.functions[ri].fnIdx] = ri;
        }

        std::unordered_map<std::string, uint32_t> nameCounts;
        for (uint32_t ki : selected) {
            const auto& fn = sema.fns[sema.kernels[ki].fnIdx];
            nameCounts[std::string(strings.view(fn.name))]++;
        }

        std::vector<std::pair<std::filesystem::path, std::string>> outputs;
        outputs.reserve(selected.size());
        for (uint32_t ki : selected) {
            const auto& kinfo = sema.kernels[ki];
            const auto& fn = sema.fns[kinfo.fnIdx];
            const std::string fnName(strings.view(fn.name));
            const auto it = rvsdgByFn.find(kinfo.fnIdx);
            if (it == rvsdgByFn.end()) {
                std::cerr << "stria emit-spirv: failed to locate lowered RVSDG for shader '" << fnName << "'\n";
                return 1;
            }
            const Stria::SpirvEmitResult spv = Stria::emitKernelSpirv(rvsdg, it->second, sema, strings);
            if (!spv.ok) {
                std::cerr << "stria emit-spirv: "
                          << (spv.error.empty() ? ("failed to emit SPIR-V for shader '" + fnName + "'") : spv.error)
                          << '\n';
                return 1;
            }
            std::string rawBytes;
            rawBytes.reserve(spv.words.size() * 4U);
            for (uint32_t w : spv.words) {
                rawBytes.push_back(static_cast<char>(w & 0xFFU));
                rawBytes.push_back(static_cast<char>((w >> 8U) & 0xFFU));
                rawBytes.push_back(static_cast<char>((w >> 16U) & 0xFFU));
                rawBytes.push_back(static_cast<char>((w >> 24U) & 0xFFU));
            }
            std::filesystem::path dest;
            if (writeSingleDirectFile) {
                dest = std::filesystem::path(outputPath);
            } else {
                std::string fileName = fnName;
                if (nameCounts[fnName] > 1U && fn.moduleId < program.modules.size()
                    && !program.modules[fn.moduleId].pathStr.empty()) {
                    std::string modPrefix = program.modules[fn.moduleId].pathStr;
                    for (char& ch : modPrefix) {
                        if (ch == '/' || ch == '\\') {
                            ch = '_';
                        }
                    }
                    fileName = modPrefix + "." + fnName;
                }
                fileName += ".spv";
                dest = outDir.empty() ? std::filesystem::path(fileName) : (outDir / fileName);
            }
            outputs.emplace_back(std::move(dest), std::move(rawBytes));
        }

        // Check for duplicate destination paths (for example, modules 'a/b' and 'a_b').
        std::unordered_set<std::string> seenDests;
        for (const auto& [dest, bytes] : outputs) {
            (void)bytes;
            const std::string key = dest.string();
            if (!seenDests.insert(key).second) {
                std::cerr << "stria emit-spirv: duplicate output path '" << key
                          << "'. Use '--shader <module>.<name>' with '-o'\n";
                return 1;
            }
        }

        for (const auto& [dest, bytes] : outputs) {
            std::string ioErr;
            if (!writeFileText(dest, bytes, ioErr)) {
                std::cerr << "stria emit-spirv: " << ioErr << '\n';
                return 1;
            }
        }
        return 0;
    }

    if (cmd == "build-native") {
        std::string inputPath;
        std::string outputPath;
        std::string targetArg(Stria::hostNativeTargetTriple());
        std::string cacheDirArg;
        std::string depfilePath;
        bool depfileFlag = false;
        bool emitObj = false;
        bool emitStaticLib = false;
        bool emitSharedLib = false;
        bool symbols = false;
        bool debugInfo = false;
        bool noCache = false;
        bool incremental = false;
        bool cacheStats = false;
        std::vector<std::string> extraLinkLibs;
        std::vector<std::string> rpaths;
        std::string dynamicLinker;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--target'\n";
                    return 1;
                }
                targetArg = argv[++i];
            } else if (arg.starts_with("--target=")) {
                targetArg = std::string(arg.substr(9));
            } else if (arg == "--emit-obj") {
                emitObj = true;
            } else if (arg == "--emit-staticlib") {
                emitStaticLib = true;
            } else if (arg == "--emit-sharedlib") {
                emitSharedLib = true;
            } else if (arg == "--symbols") {
                symbols = true;
            } else if (arg == "-g" || arg == "--debug-info") {
                debugInfo = true;
            } else if (arg == "--link") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--link'\n";
                    return 1;
                }
                const std::string val = argv[++i];
                if (val.empty()) {
                    std::cerr << "stria build-native: '--link' requires a non-empty library name\n";
                    return 1;
                }
                extraLinkLibs.push_back(val);
            } else if (arg.starts_with("--link=")) {
                const std::string val(arg.substr(7));
                if (val.empty()) {
                    std::cerr << "stria build-native: '--link' requires a non-empty library name\n";
                    return 1;
                }
                extraLinkLibs.push_back(val);
            } else if (arg == "--rpath") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--rpath'\n";
                    return 1;
                }
                const std::string val = argv[++i];
                if (val.empty()) {
                    std::cerr << "stria build-native: '--rpath' requires a non-empty directory\n";
                    return 1;
                }
                rpaths.push_back(val);
            } else if (arg.starts_with("--rpath=")) {
                const std::string val(arg.substr(8));
                if (val.empty()) {
                    std::cerr << "stria build-native: '--rpath' requires a non-empty directory\n";
                    return 1;
                }
                rpaths.push_back(val);
            } else if (arg == "--dynamic-linker") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--dynamic-linker'\n";
                    return 1;
                }
                dynamicLinker = argv[++i];
                if (dynamicLinker.empty()) {
                    std::cerr << "stria build-native: '--dynamic-linker' requires a non-empty path\n";
                    return 1;
                }
            } else if (arg.starts_with("--dynamic-linker=")) {
                dynamicLinker = std::string(arg.substr(17));
                if (dynamicLinker.empty()) {
                    std::cerr << "stria build-native: '--dynamic-linker' requires a non-empty path\n";
                    return 1;
                }
            } else if (arg == "--depfile") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--depfile'\n";
                    return 1;
                }
                depfileFlag = true;
                depfilePath = argv[++i];
            } else if (arg.starts_with("--depfile=")) {
                depfileFlag = true;
                depfilePath = std::string(arg.substr(10));
            } else if (arg == "--cache-dir") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--cache-dir'\n";
                    return 1;
                }
                cacheDirArg = argv[++i];
            } else if (arg.starts_with("--cache-dir=")) {
                cacheDirArg = std::string(arg.substr(12));
            } else if (arg == "--no-cache") {
                noCache = true;
            } else if (arg == "--incremental") {
                incremental = true;
            } else if (arg == "--cache-stats") {
                cacheStats = true;
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    std::cerr << "stria build-native: missing value for '--override'\n";
                    return 1;
                }
                auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                if (!parsed) {
                    std::cerr << "stria build-native: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    std::cerr << "stria build-native: " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst != JobsFlagStatus::Unmatched) {
                    std::cerr << "stria build-native: " << jobsErr << '\n';
                    return 1;
                }
                if (arg.starts_with("-")) {
                    std::cerr << "stria build-native: unknown flag '" << arg << "'\n";
                    return 1;
                }
                if (inputPath.empty()) {
                    inputPath = std::string(arg);
                } else {
                    std::cerr << "stria build-native: unexpected extra argument '" << arg << "'\n";
                    return 1;
                }
            }
        }
        if (const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs); !effJobs) {
            std::cerr << "stria build-native: " << effJobs.error() << '\n';
            return 1;
        }
        if (depfileFlag && depfilePath.empty()) {
            std::cerr << "stria build-native: '--depfile' requires a non-empty path\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria build-native: expected <file.stria | dir | stria.toml>\n";
            return 1;
        }
        if (outputPath.empty()) {
            std::cerr << "stria build-native: expected '-o <output>'\n";
            return 1;
        }
        auto parsedTarget = Stria::parseNativeTarget(targetArg);
        if (!parsedTarget) {
            std::cerr << "stria build-native: " << parsedTarget.error() << '\n';
            return 1;
        }
        const auto projRoot = Stria::resolveProjectRoot(inputPath);
        const auto cacheDir = Stria::resolveProjectCacheDir(projRoot, cacheDirArg);
        const Stria::ScopedCacheDirOverride cacheScope(cacheDir);
        return runNativeEmitBuild("build-native", inputPath, outputPath, *parsedTarget, emitObj, emitStaticLib,
                                  emitSharedLib, loadOpts, cacheDir, noCache, depfilePath, extraLinkLibs, rpaths,
                                  dynamicLinker, incremental, cacheStats, debugInfo, symbols);
    }

    if (cmd == "build" || cmd == "run") {
        const bool isRun = (cmd == "run");
        std::string inputPath;
        std::string outputPath;
        std::string targetArg;
        bool hasTargetFlag = false;
        bool emitObj = false;
        bool emitStaticLib = false;
        bool emitSharedLib = false;
        std::string emitHeaderPath;
        bool emitHeaderFlag = false;
        std::string emitCppHeaderPath;
        bool emitCppHeaderFlag = false;
        std::string depfilePath;
        bool depfileFlag = false;
        std::string cc = "cc";
        bool ccFlag = false;
        std::string cacheDirArg;
        EmitKind emitKind = EmitKind::Exe;
        std::string backendArg;
        bool releaseMode = false;
        bool keepC = false;
        bool symbols = false;
        bool debugInfo = false;
        bool noCache = false;
        bool incremental = false;
        bool cacheStats = false;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;
        std::vector<std::string> runArgs;

        auto parseEmitKind = [&](std::string_view mode) -> bool {
            if (mode == "exe") {
                emitKind = EmitKind::Exe;
                return true;
            }
            if (mode == "staticlib") {
                emitKind = EmitKind::StaticLib;
                return true;
            }
            if (mode == "cdylib") {
                emitKind = EmitKind::Cdylib;
                return true;
            }
            std::cerr << "stria " << cmd << ": invalid --emit value '" << mode
                      << "' (expected exe, staticlib, or cdylib)\n";
            return false;
        };

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (isRun && arg == "--") {
                for (int j = i + 1; j < argc; ++j) {
                    runArgs.emplace_back(argv[j]);
                }
                break;
            }
            if (!isRun && arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
            } else if (!isRun && arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--target'\n";
                    return 1;
                }
                hasTargetFlag = true;
                targetArg = argv[++i];
            } else if (!isRun && arg.starts_with("--target=")) {
                hasTargetFlag = true;
                targetArg = std::string(arg.substr(9));
            } else if (!isRun && arg == "--emit-obj") {
                emitObj = true;
            } else if (!isRun && arg == "--emit-staticlib") {
                emitStaticLib = true;
            } else if (!isRun && arg == "--emit-sharedlib") {
                emitSharedLib = true;
            } else if (!isRun && arg == "--emit") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--emit'\n";
                    return 1;
                }
                if (!parseEmitKind(argv[++i])) {
                    return 1;
                }
            } else if (!isRun && arg.starts_with("--emit=")) {
                if (!parseEmitKind(arg.substr(7))) {
                    return 1;
                }
            } else if (!isRun && arg == "--emit-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--emit-header'\n";
                    return 1;
                }
                emitHeaderFlag = true;
                emitHeaderPath = argv[++i];
            } else if (!isRun && arg.starts_with("--emit-header=")) {
                emitHeaderFlag = true;
                emitHeaderPath = std::string(arg.substr(14));
            } else if (!isRun && arg == "--emit-cpp-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--emit-cpp-header'\n";
                    return 1;
                }
                emitCppHeaderFlag = true;
                emitCppHeaderPath = argv[++i];
            } else if (!isRun && arg.starts_with("--emit-cpp-header=")) {
                emitCppHeaderFlag = true;
                emitCppHeaderPath = std::string(arg.substr(18));
            } else if (!isRun && arg == "--depfile") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--depfile'\n";
                    return 1;
                }
                depfileFlag = true;
                depfilePath = argv[++i];
            } else if (!isRun && arg.starts_with("--depfile=")) {
                depfileFlag = true;
                depfilePath = std::string(arg.substr(10));
            } else if (arg == "--backend") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--backend'\n";
                    return 1;
                }
                backendArg = argv[++i];
                if (backendArg != "c" && backendArg != "native") {
                    std::cerr << "stria " << cmd << ": invalid --backend value '" << backendArg
                              << "' (expected native or c)\n";
                    return 1;
                }
            } else if (arg.starts_with("--backend=")) {
                backendArg = std::string(arg.substr(10));
                if (backendArg != "c" && backendArg != "native") {
                    std::cerr << "stria " << cmd << ": invalid --backend value '" << backendArg
                              << "' (expected native or c)\n";
                    return 1;
                }
            } else if (arg == "--release") {
                releaseMode = true;
            } else if (!isRun && arg == "--incremental") {
                incremental = true;
            } else if (!isRun && arg == "--cache-stats") {
                cacheStats = true;
            } else if (arg == "--cc") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--cc'\n";
                    return 1;
                }
                ccFlag = true;
                cc = argv[++i];
            } else if (arg == "--cache-dir") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--cache-dir'\n";
                    return 1;
                }
                cacheDirArg = argv[++i];
            } else if (arg.starts_with("--cache-dir=")) {
                cacheDirArg = std::string(arg.substr(12));
            } else if (arg == "--no-cache") {
                noCache = true;
            } else if (!isRun && arg == "--keep-c") {
                keepC = true;
            } else if (arg == "--symbols") {
                symbols = true;
            } else if (arg == "-g" || arg == "--debug-info") {
                debugInfo = true;
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--override'\n";
                    return 1;
                }
                auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                if (!parsed) {
                    std::cerr << "stria " << cmd << ": " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    std::cerr << "stria " << cmd << ": " << parsed.error().message << '\n';
                    return 1;
                }
                loadOpts.depOverrides[parsed->first] = parsed->second;
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst != JobsFlagStatus::Unmatched) {
                    std::cerr << "stria " << cmd << ": " << jobsErr << '\n';
                    return 1;
                }
                if (arg.starts_with("-")) {
                    std::cerr << "stria " << cmd << ": unknown flag '" << arg << "'\n";
                    return 1;
                }
                if (inputPath.empty()) {
                    inputPath = std::string(arg);
                } else {
                    std::cerr << "stria " << cmd << ": unexpected extra argument '" << arg << "'\n";
                    return 1;
                }
            }
        }
        if (const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs); !effJobs) {
            std::cerr << "stria " << cmd << ": " << effJobs.error() << '\n';
            return 1;
        }
        if (emitHeaderFlag && emitHeaderPath.empty()) {
            std::cerr << "stria " << cmd << ": '--emit-header' requires a non-empty path\n";
            return 1;
        }
        if (emitCppHeaderFlag && emitCppHeaderPath.empty()) {
            std::cerr << "stria " << cmd << ": '--emit-cpp-header' requires a non-empty path\n";
            return 1;
        }
        if (depfileFlag && depfilePath.empty()) {
            std::cerr << "stria " << cmd << ": '--depfile' requires a non-empty path\n";
            return 1;
        }
        if (emitHeaderFlag && emitKind == EmitKind::Exe) {
            std::cerr << "stria " << cmd << ": '--emit-header' requires '--emit staticlib' or '--emit cdylib'\n";
            return 1;
        }
        if (emitCppHeaderFlag && emitKind == EmitKind::Exe) {
            std::cerr << "stria " << cmd << ": '--emit-cpp-header' requires '--emit staticlib' or '--emit cdylib'\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria " << cmd << ": expected <file.stria | dir | stria.toml>\n";
            return 1;
        }

        const auto projRoot = Stria::resolveProjectRoot(inputPath);
        const auto cacheDir = Stria::resolveProjectCacheDir(projRoot, cacheDirArg);
        const Stria::ScopedCacheDirOverride cacheScope(cacheDir);

        if (!isRun && (backendArg == "native" || hasTargetFlag || emitObj || emitStaticLib || emitSharedLib)) {
            if (backendArg == "c" && (hasTargetFlag || emitObj || emitStaticLib || emitSharedLib)) {
                std::cerr << "stria " << cmd
                          << ": '--backend=c' cannot be combined with '--target', '--emit-obj', '--emit-staticlib', or "
                             "'--emit-sharedlib'\n";
                return 1;
            }
            if (emitKind != EmitKind::Exe || emitHeaderFlag || emitCppHeaderFlag || ccFlag || keepC) {
                std::cerr << "stria " << cmd
                          << ": C-backend flags (--emit staticlib/cdylib, --emit-header, --emit-cpp-header, --cc, "
                             "--keep-c) cannot be combined with --target, --emit-obj, --emit-staticlib, "
                             "--emit-sharedlib, or --backend=native\n";
                return 1;
            }
            const std::string useTarget = hasTargetFlag ? targetArg : std::string(Stria::hostNativeTargetTriple());
            auto parsedTarget = Stria::parseNativeTarget(useTarget);
            if (!parsedTarget) {
                std::cerr << "stria " << cmd << ": " << parsedTarget.error() << '\n';
                return 1;
            }
            return runNativeEmitBuild(cmd, inputPath, outputPath, *parsedTarget, emitObj, emitStaticLib, emitSharedLib,
                                      loadOpts, cacheDir, noCache, depfilePath, {}, {}, {}, incremental, cacheStats,
                                      debugInfo, symbols);
        }

        const bool libraryMode = (emitKind != EmitKind::Exe);
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        Stria::AstPool ast;
        Stria::Program program;
        if (!Stria::loadProgram(inputPath, sources, strings, ast, diags, program, loadOpts)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }

        std::string defaultOutName;
        std::string exportPrefix;
        if (program.manifest && !program.manifest->packageName.empty()) {
            defaultOutName = program.manifest->packageName;
            exportPrefix = program.manifest->packageName;
        } else if (program.entryModuleId < program.modules.size()) {
            defaultOutName = program.modules[program.entryModuleId].filePath.stem().string();
            if (!program.modules[program.entryModuleId].pathStr.empty()) {
                exportPrefix = program.modules[program.entryModuleId].pathStr;
            } else {
                exportPrefix = defaultOutName;
            }
        }

        std::filesystem::path persistentOutPath;
        if (!isRun) {
            if (!outputPath.empty()) {
                persistentOutPath = outputPath;
            } else {
                std::string baseStem;
                if (isSafeOutputStem(defaultOutName)) {
                    baseStem = defaultOutName;
                } else {
                    const std::string stem = std::filesystem::path(inputPath).stem().string();
                    baseStem = isSafeOutputStem(stem) ? stem : "a.out";
                }
                if (emitKind == EmitKind::StaticLib) {
                    persistentOutPath = "lib" + baseStem + ".a";
                } else if (emitKind == EmitKind::Cdylib) {
                    persistentOutPath = "lib" + baseStem + ".so";
                } else {
                    persistentOutPath = baseStem;
                }
            }
        }

        const bool useFastOpt = (incremental || cacheStats || isRun) && !releaseMode;
        Stria::BuildCacheRequest cacheReq;
        cacheReq.command = std::string(cmd);
        cacheReq.backend = "c";
        cacheReq.emitKind =
            (emitKind == EmitKind::StaticLib) ? "staticlib" : ((emitKind == EmitKind::Cdylib) ? "cdylib" : "exe");
        cacheReq.releaseMode = !useFastOpt;
        cacheReq.debugSymbols = symbols;
        cacheReq.debugInfo = debugInfo;
        cacheReq.keepC = keepC;
        cacheReq.hasHeader = !emitHeaderPath.empty();
        cacheReq.headerPath = emitHeaderPath;
        cacheReq.hasCppHeader = !emitCppHeaderPath.empty();
        cacheReq.cppHeaderPath = emitCppHeaderPath;
        cacheReq.exportPrefix = libraryMode ? exportPrefix : std::string{};
        cacheReq.ccArg = cc;
        cacheReq.offline = loadOpts.offline;
        cacheReq.depOverrides = loadOpts.depOverrides;

        const bool useSplitIncremental = !isRun && (incremental || cacheStats) && emitKind == EmitKind::Exe && !keepC
            && program.modules.size() > 1U && !Stria::programHasExternalFfi(program, ast, strings);
        std::optional<std::vector<Stria::ModuleFingerprint>> modFps;
        bool allSmodValid = true;
        if (useSplitIncremental) {
            modFps =
                Stria::computeProgramModuleFingerprints(program, ast, sources, strings, "build-c", noCache, cacheDir);
            if (modFps) {
                for (const auto& fp : *modFps) {
                    if (!Stria::verifyModuleSummaryHit(cacheDir, fp).has_value()) {
                        allSmodValid = false;
                        break;
                    }
                }
            } else {
                allSmodValid = false;
            }
        }

        const auto cacheKey = Stria::computeBuildCacheKey(program, ast, sources, strings, cacheReq, noCache, cacheDir);
        if (cacheKey && diags.diagnostics().empty() && (!useSplitIncremental || allSmodValid)) {
            if (isRun) {
                const auto cachedBin = Stria::runCachedBinPath(cacheDir, *cacheKey);
                const auto cachedStamp = Stria::runCachedStampPath(cacheDir, *cacheKey);
                if (!cachedBin.empty() && !cachedStamp.empty()
                    && Stria::verifyBuildCacheHit(cachedStamp, *cacheKey, cachedBin, /*requireExecutable=*/true)) {
                    std::vector<std::string> execCmd;
                    execCmd.reserve(1U + runArgs.size());
                    execCmd.push_back(cachedBin.string());
                    execCmd.insert(execCmd.end(), runArgs.begin(), runArgs.end());
                    std::string runErr;
                    const int runRc = spawnAndWait(execCmd, runErr);
                    if (runRc >= 0) {
                        return runRc;
                    }
                }
            } else {
                const auto stampPath = Stria::buildStampPath(cacheDir, persistentOutPath);
                if (Stria::verifyBuildCacheHit(stampPath, *cacheKey, persistentOutPath,
                                               /*requireExecutable=*/emitKind == EmitKind::Exe, emitHeaderPath,
                                               /*noFollowOutput=*/false, emitCppHeaderPath)) {
                    if (depfileFlag) {
                        const auto deps = collectDepfileInputs(program, ast, strings);
                        std::string depErr;
                        if (!writeDepfile(depfilePath, persistentOutPath, deps, depErr)) {
                            std::cerr << "stria " << cmd << ": " << depErr << '\n';
                            return 1;
                        }
                        refreshStaleOutputMtimes(deps,
                                                 {persistentOutPath, std::filesystem::path(emitHeaderPath),
                                                  std::filesystem::path(emitCppHeaderPath)});
                    }
                    if (incremental || cacheStats) {
                        std::cout << "incremental build: " << program.modules.size() << " cached, 0 rebuilt\n";
                    }
                    return 0;
                }
            }
        }

        const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
        if (diags.hasErrors()) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        const NativeBuildInfo buildInfo = NativeBuildInfo::fromSema(sema);
        const bool cDebugSymbols = symbols || debugInfo;
        Stria::EmitOptions emitOpts;
        emitOpts.libraryMode = libraryMode;
        emitOpts.exportPrefix = exportPrefix;
        emitOpts.emitLineDirectives = cDebugSymbols;

        std::filesystem::path tmpDir;
        std::string err;
        if (!makeTempDir(tmpDir, err)) {
            std::cerr << "stria " << cmd << ": " << err << '\n';
            return 1;
        }
        const TempDirGuard guard(tmpDir);

        const std::filesystem::path binPath = isRun ? (tmpDir / "program") : persistentOutPath;
        if (binPath.has_parent_path()) {
            std::error_code dirEc;
            std::filesystem::create_directories(binPath.parent_path(), dirEc);
            if (dirEc) {
                std::cerr << "stria " << cmd << ": failed to create directory '" << binPath.parent_path().string()
                          << "': " << dirEc.message() << '\n';
                return 1;
            }
        }

        size_t splitObjCached = 0;
        size_t splitObjRebuilt = 0;
        std::string headerCode;
        std::string cppHeaderCode;
        const bool canUseSplitC11 = useSplitIncremental && buildInfo.cSources.empty()
            && buildInfo.cppBridgeSource.empty() && buildInfo.externLinkLibs.empty() && buildInfo.cIncludeDirs.empty()
            && buildInfo.cDefines.empty();
        if (canUseSplitC11) {
            const Stria::SplitCProgram splitProg =
                Stria::emitProgramC11Split(ast, strings, sema, diags, &sources, emitOpts);
            if (diags.hasErrors()) {
                std::cerr << diags.renderHuman(sources);
                return 1;
            }
            if (!diags.diagnostics().empty()) {
                std::cerr << diags.renderHuman(sources);
            }
            const char* optFlag = useFastOpt ? "-O1" : "-O2";
            if (!compileAndLinkSplitC11(cc, splitProg, binPath, tmpDir, cacheDir, noCache, buildInfo, cDebugSymbols,
                                        optFlag, splitObjCached, splitObjRebuilt, err)) {
                if (!err.empty()) {
                    std::cerr << "stria " << cmd << ": " << err << '\n';
                }
                return 1;
            }
            if (modFps && diags.diagnostics().empty()) {
                for (const auto& fp : *modFps) {
                    if (!Stria::verifyModuleSummaryHit(cacheDir, fp).has_value()) {
                        (void)Stria::storeModuleSummary(cacheDir, Stria::buildModuleSummaryArtifact(fp, sema));
                    }
                }
            }
        } else {
            const std::string cCode = Stria::emitProgramC11(ast, strings, sema, diags, &sources, emitOpts);
            if (diags.hasErrors()) {
                std::cerr << diags.renderHuman(sources);
                return 1;
            }
            if (!emitHeaderPath.empty()) {
                headerCode = Stria::emitProgramCHeader(ast, strings, sema, exportPrefix);
            }
            if (!emitCppHeaderPath.empty()) {
                cppHeaderCode = Stria::emitProgramCppHeader(ast, strings, sema, exportPrefix);
            }
            if (!diags.diagnostics().empty()) {
                std::cerr << diags.renderHuman(sources);
            }

            const std::filesystem::path cPath =
                keepC ? std::filesystem::path(binPath.string() + ".c") : (tmpDir / "out.c");
            if (!writeFileText(cPath, cCode, err)) {
                std::cerr << "stria " << cmd << ": " << err << '\n';
                return 1;
            }

            const char* optFlag = (isRun && !releaseMode) ? "-O0" : (useFastOpt ? "-O1" : "-O2");
            if (!compileAndLinkProgram(cc, cPath, binPath, tmpDir, buildInfo, err, emitKind, cDebugSymbols, optFlag)) {
                if (!err.empty()) {
                    std::cerr << "stria " << cmd << ": " << err << '\n';
                }
                return 1;
            }
            splitObjRebuilt = program.modules.size();
        }

        if (!emitHeaderPath.empty()) {
            if (!writeFileText(emitHeaderPath, headerCode, err)) {
                std::cerr << "stria " << cmd << ": " << err << '\n';
                return 1;
            }
        }
        if (!emitCppHeaderPath.empty()) {
            if (!writeFileText(emitCppHeaderPath, cppHeaderCode, err)) {
                std::cerr << "stria " << cmd << ": " << err << '\n';
                return 1;
            }
        }

        if (!isRun && depfileFlag) {
            std::string depErr;
            if (!writeDepfile(depfilePath, binPath, collectDepfileInputs(program, ast, strings), depErr)) {
                std::cerr << "stria " << cmd << ": " << depErr << '\n';
                return 1;
            }
        }

        {
            std::string meta = "{\"command\":";
            Stria::appendJsonString(meta, cmd);
            meta += ",\"input\":";
            Stria::appendJsonString(meta, inputPath);
            meta += ",\"compiler\":";
            Stria::appendJsonString(meta, cc);
            meta += "}\n";
            std::string metaErr;
            (void)writeFileText(cacheDir / "last-build.json", meta, metaErr);
        }

        if (cacheKey && diags.diagnostics().empty()) {
            if (isRun) {
                (void)Stria::storeRunCachedArtifact(cacheDir, *cacheKey, binPath);
            } else {
                const auto stampPath = Stria::buildStampPath(cacheDir, binPath);
                (void)Stria::storeBuildCacheStamp(stampPath, *cacheKey, binPath, emitHeaderPath, emitCppHeaderPath);
            }
        }

        if (isRun) {
            std::vector<std::string> execCmd;
            execCmd.reserve(1 + runArgs.size());
            execCmd.push_back(binPath.string());
            execCmd.insert(execCmd.end(), runArgs.begin(), runArgs.end());
            const int runRc = spawnAndWait(execCmd, err);
            if (runRc < 0) {
                std::cerr << "stria run: " << err << '\n';
                return 1;
            }
            return runRc;
        }
        if (incremental || cacheStats) {
            std::cout << "incremental build: " << splitObjCached << " cached, " << splitObjRebuilt << " rebuilt\n";
        }
        return 0;
    }

    if (cmd == "test") {
        std::string inputPath;
        std::string filter;
        bool hasFilterCli = false;
        bool hasLiteralFilterCli = false;
        bool hasRegexFilterCli = false;
        std::string noTestsCli;
        bool hasNoTestsCli = false;
        std::string cc = "cc";
        std::string cacheDirArg;
        bool jsonMode = false;
        bool listOnly = false;
        bool failedOnly = false;
        uint32_t slowestCount = 0;
        uint64_t seed = 1;
        bool hasSeedCli = false;
        uint32_t seedsCount = 1;
        uint64_t fuzzIters = 100;
        bool hasFuzzCli = false;
        std::string replayArg;
        bool hasReplayCli = false;
        bool symbols = false;
        uint32_t cliJobs = 0;
        bool hasCliJobs = false;
        Stria::LoadOptions loadOpts;

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--list") {
                listOnly = true;
            } else if (arg == "--failed") {
                failedOnly = true;
            } else if (arg == "--filter") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--filter'");
                } else {
                    filter = argv[++i];
                    hasFilterCli = true;
                    hasLiteralFilterCli = true;
                }
            } else if (arg.starts_with("--filter=")) {
                filter = std::string(arg.substr(9));
                hasFilterCli = true;
                hasLiteralFilterCli = true;
            } else if (arg == "--filter-regex") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--filter-regex'");
                } else {
                    filter = argv[++i];
                    hasFilterCli = true;
                    hasRegexFilterCli = true;
                }
            } else if (arg.starts_with("--filter-regex=")) {
                filter = std::string(arg.substr(15));
                hasFilterCli = true;
                hasRegexFilterCli = true;
            } else if (arg == "--no-tests") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--no-tests'");
                } else {
                    noTestsCli = argv[++i];
                    hasNoTestsCli = true;
                }
            } else if (arg.starts_with("--no-tests=")) {
                noTestsCli = std::string(arg.substr(11));
                hasNoTestsCli = true;
            } else if (arg == "--cc") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--cc'");
                } else {
                    cc = argv[++i];
                }
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--target'");
                } else {
                    auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                    if (!parsedTarget) {
                        diags.error("E_TARGET_UNSUPPORTED", Stria::Span{}, parsedTarget.error());
                    } else {
                        loadOpts.target = *parsedTarget;
                    }
                }
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    diags.error("E_TARGET_UNSUPPORTED", Stria::Span{}, parsedTarget.error());
                } else {
                    loadOpts.target = *parsedTarget;
                }
            } else if (arg == "--cache-dir") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--cache-dir'");
                } else {
                    cacheDirArg = argv[++i];
                }
            } else if (arg.starts_with("--cache-dir=")) {
                cacheDirArg = std::string(arg.substr(12));
            } else if (arg == "--slowest") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--slowest'");
                } else if (!parseU32Strict(argv[++i], slowestCount) || slowestCount == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--slowest'");
                }
            } else if (arg.starts_with("--slowest=")) {
                if (!parseU32Strict(arg.substr(10), slowestCount) || slowestCount == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--slowest'");
                }
            } else if (arg == "--seed") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--seed'");
                } else if (!parseU64Strict(argv[++i], seed)) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected unsigned 64-bit integer for '--seed'");
                } else {
                    hasSeedCli = true;
                }
            } else if (arg.starts_with("--seed=")) {
                if (!parseU64Strict(arg.substr(7), seed)) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected unsigned 64-bit integer for '--seed'");
                } else {
                    hasSeedCli = true;
                }
            } else if (arg == "--seeds") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--seeds'");
                } else if (!parseU32Strict(argv[++i], seedsCount) || seedsCount == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--seeds'");
                }
            } else if (arg.starts_with("--seeds=")) {
                if (!parseU32Strict(arg.substr(8), seedsCount) || seedsCount == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--seeds'");
                }
            } else if (arg == "--fuzz") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--fuzz'");
                } else if (!parseU64Strict(argv[++i], fuzzIters) || fuzzIters == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--fuzz'");
                } else {
                    hasFuzzCli = true;
                }
            } else if (arg.starts_with("--fuzz=")) {
                if (!parseU64Strict(arg.substr(7), fuzzIters) || fuzzIters == 0) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "expected positive integer for '--fuzz'");
                } else {
                    hasFuzzCli = true;
                }
            } else if (arg == "--replay") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--replay'");
                } else {
                    replayArg = argv[++i];
                    hasReplayCli = true;
                }
            } else if (arg.starts_with("--replay=")) {
                replayArg = std::string(arg.substr(9));
                hasReplayCli = true;
            } else if (arg == "--symbols") {
                symbols = true;
            } else if (arg == "--offline") {
                loadOpts.offline = true;
            } else if (arg == "--no-codegen") {
                loadOpts.noCodegen = true;
            } else if (arg == "--override") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--override'");
                } else {
                    auto parsed = Stria::parseDepOverrideArg(argv[++i]);
                    if (!parsed) {
                        diags.error(parsed.error().code, Stria::Span{}, parsed.error().message);
                    } else {
                        loadOpts.depOverrides[parsed->first] = parsed->second;
                    }
                }
            } else if (arg.starts_with("--override=")) {
                auto parsed = Stria::parseDepOverrideArg(arg.substr(11));
                if (!parsed) {
                    diags.error(parsed.error().code, Stria::Span{}, parsed.error().message);
                } else {
                    loadOpts.depOverrides[parsed->first] = parsed->second;
                }
            } else {
                std::string jobsErr;
                const JobsFlagStatus jst = tryParseJobsFlag(argc, argv, i, cliJobs, hasCliJobs, jobsErr);
                if (jst == JobsFlagStatus::Matched) {
                    continue;
                }
                if (jst == JobsFlagStatus::MissingValue) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, jobsErr);
                } else if (jst == JobsFlagStatus::InvalidValue) {
                    diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, jobsErr);
                } else if (arg.starts_with("-")) {
                    diags.error("E_CLI_UNKNOWN_FLAG", Stria::Span{}, "unknown flag '" + std::string(arg) + "'");
                } else if (inputPath.empty()) {
                    inputPath = std::string(arg);
                } else {
                    diags.error("E_CLI_EXTRA_ARG", Stria::Span{},
                                "unexpected extra argument '" + std::string(arg) + "'");
                }
            }
        }
        if (!diags.hasErrors()) {
            const auto effJobs = resolveEffectiveJobs(hasCliJobs, cliJobs);
            if (!effJobs) {
                diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, effJobs.error());
            }
        }
        if (hasLiteralFilterCli && hasRegexFilterCli) {
            diags.error("E_CLI_CONFLICTING_FLAGS", Stria::Span{}, "cannot combine '--filter' and '--filter-regex'");
        }
        if (hasReplayCli && replayArg.empty()) {
            diags.error("E_CLI_INVALID_VALUE", Stria::Span{}, "'--replay' requires a non-empty seed, 'last', or path");
        }
        if (hasNoTestsCli && noTestsCli != "error" && noTestsCli != "ok" && noTestsCli != "warn") {
            diags.error("E_CLI_INVALID_VALUE", Stria::Span{},
                        "invalid value '" + noTestsCli + "' for '--no-tests' (expected 'error', 'ok', or 'warn')");
        }
        if (inputPath.empty() && !diags.hasErrors()) {
            diags.error("E_CLI_NO_INPUT", Stria::Span{}, "expected <file.stria | dir | stria.toml>");
        }

        const auto projRoot = Stria::resolveProjectRoot(inputPath);
        const auto cacheDir = Stria::resolveProjectCacheDir(projRoot, cacheDirArg);
        const Stria::ScopedCacheDirOverride cacheScope(cacheDir);

        if (!diags.hasErrors() && !replayArg.empty()) {
            std::filesystem::path replayPath;
            bool loadFromFile = false;
            if (replayArg == "last") {
                replayPath = cacheDir / "last-failure.json";
                loadFromFile = true;
            } else {
                std::error_code ec;
                const std::filesystem::path cand(replayArg);
                if (std::filesystem::is_regular_file(cand, ec) || replayArg.find('/') != std::string::npos
                    || replayArg.ends_with(".json")) {
                    replayPath = cand;
                    loadFromFile = true;
                } else {
                    uint64_t parsedSeed = 0;
                    if (parseU64Strict(replayArg, parsedSeed)) {
                        if (!hasSeedCli) {
                            seed = parsedSeed;
                        }
                    } else {
                        replayPath = cand;
                        loadFromFile = true;
                    }
                }
            }
            if (loadFromFile) {
                ReplayRecord rec;
                std::string replayErr;
                if (!readReplayRecordFile(replayPath, rec, replayErr)) {
                    diags.error("E_TEST_REPLAY", Stria::Span{}, replayErr);
                } else {
                    if (!hasSeedCli) {
                        seed = rec.seed;
                    }
                    if (!hasFuzzCli && rec.hasIters) {
                        fuzzIters = rec.iters;
                    }
                    if (!hasFilterCli && !rec.filter.empty()) {
                        filter = rec.filter;
                    }
                }
            }
        }

        std::string effectiveFilter = filter;
        std::optional<Stria::LinearRegex> compiledFilterRegex;
        if (!diags.hasErrors() && hasFilterCli) {
            const Stria::ParsedFilterPattern parsedFilter = Stria::parseFilterPattern(filter, hasRegexFilterCli);
            effectiveFilter = parsedFilter.pattern;
            if (parsedFilter.isRegex) {
                auto re = Stria::LinearRegex::compile(parsedFilter.pattern);
                if (!re) {
                    diags.error("E_CLI_INVALID_REGEX", Stria::Span{}, "invalid regex filter: " + re.error());
                } else {
                    compiledFilterRegex = std::move(*re);
                }
            }
        }
        auto matchesTestFilter = [&](std::string_view fullName, std::string_view testName) -> bool {
            if (compiledFilterRegex.has_value()) {
                return compiledFilterRegex->isMatch(fullName) || compiledFilterRegex->isMatch(testName);
            }
            if (!effectiveFilter.empty()) {
                return fullName.find(effectiveFilter) != std::string_view::npos
                    || testName.find(effectiveFilter) != std::string_view::npos;
            }
            return true;
        };

        const std::unordered_set<std::string> prevFailed =
            failedOnly ? readLastTestRunFailed(cacheDir) : std::unordered_set<std::string>{};

        const auto t0 = std::chrono::steady_clock::now();
        Stria::AstPool ast;
        Stria::Program program;
        if (!diags.hasErrors()) {
            (void)Stria::loadProgram(inputPath, sources, strings, ast, diags, program, loadOpts);
        }

        auto renderTestErrors = [&]() -> int {
            const auto t1 = std::chrono::steady_clock::now();
            const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
            if (jsonMode) {
                std::cout << diags.renderJson(sources, elapsedMs);
            } else {
                std::cerr << diags.renderHuman(sources);
            }
            return 1;
        };

        if (diags.hasErrors()) {
            return renderTestErrors();
        }

        const bool entryIsStd =
            (program.entryModuleId < program.modules.size() && program.modules[program.entryModuleId].isStd);

        if (listOnly) {
            std::vector<std::string> discovered;
            bool programHasAnyTest = false;
            for (const auto& lm : program.modules) {
                if (lm.isStd && !entryIsStd) {
                    continue;
                }
                if (lm.fileRoot == Stria::kInvalidNode || lm.fileRoot >= ast.kinds.size()) {
                    continue;
                }
                const uint32_t start = ast.a[lm.fileRoot];
                const uint32_t count = ast.b[lm.fileRoot];
                for (uint32_t di = 0; di < count; ++di) {
                    const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(di);
                    if (idx >= ast.listPool.size()) {
                        break;
                    }
                    const Stria::NodeId decl = ast.listPool[static_cast<size_t>(idx)];
                    if (decl >= ast.kinds.size() || ast.kinds[decl] != Stria::NodeKind::TestDecl) {
                        continue;
                    }
                    if (!Stria::evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                        continue;
                    }
                    programHasAnyTest = true;
                    std::string testName;
                    if (ast.names[decl] != Stria::kInvalidSym) {
                        if (!Stria::unquoteStringLit(strings.view(ast.names[decl]), testName)) {
                            testName = std::string(strings.view(ast.names[decl]));
                        }
                    }
                    const std::string fullName = lm.pathStr.empty() ? testName : (lm.pathStr + "::" + testName);
                    if (!matchesTestFilter(fullName, testName)) {
                        continue;
                    }
                    if (failedOnly && !prevFailed.contains(fullName)) {
                        continue;
                    }
                    discovered.push_back(fullName);
                }
            }
            if (discovered.empty()) {
                const bool failedEmptyOk = (failedOnly && programHasAnyTest && !hasNoTestsCli);
                const std::string policy = failedEmptyOk
                    ? std::string("ok")
                    : (hasNoTestsCli
                           ? noTestsCli
                           : (program.manifest && !program.manifest->noTests.empty() ? program.manifest->noTests
                                                                                     : "ok"));
                if (policy == "error") {
                    diags.error("E_TEST_NONE", Stria::Span{}, "no tests matched");
                    return renderTestErrors();
                }
                if (policy == "warn" && !jsonMode) {
                    std::cerr << "warning: no tests matched\n";
                }
            }
            if (jsonMode) {
                std::string out = "{\"ok\":true,\"tests\":[";
                for (size_t i = 0; i < discovered.size(); ++i) {
                    if (i > 0U) {
                        out.push_back(',');
                    }
                    Stria::appendJsonString(out, discovered[i]);
                }
                out += "]}\n";
                std::cout << out;
            } else {
                for (const auto& name : discovered) {
                    std::cout << name << '\n';
                }
            }
            return 0;
        }

        const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
        if (diags.hasErrors()) {
            return renderTestErrors();
        }

        std::vector<uint32_t> selected;
        bool programHasAnyTest = false;
        for (uint32_t i = 0; i < sema.tests.size(); ++i) {
            const auto& ti = sema.tests[i];
            if (ti.isStd && !entryIsStd) {
                continue;
            }
            programHasAnyTest = true;
            const std::string fullName = ti.modulePath.empty() ? ti.name : (ti.modulePath + "::" + ti.name);
            if (!matchesTestFilter(fullName, ti.name)) {
                continue;
            }
            if (failedOnly && !prevFailed.contains(fullName)) {
                continue;
            }
            selected.push_back(i);
        }

        if (selected.empty()) {
            const bool failedEmptyOk = (failedOnly && programHasAnyTest && !hasNoTestsCli);
            std::string policy = failedEmptyOk
                ? std::string("ok")
                : (hasNoTestsCli
                       ? noTestsCli
                       : (program.manifest && !program.manifest->noTests.empty() ? program.manifest->noTests : "ok"));
            if (policy == "error") {
                diags.error("E_TEST_NONE", Stria::Span{}, "no tests matched");
                return renderTestErrors();
            }
            if (policy == "warn" && !jsonMode) {
                std::cerr << "warning: no tests matched\n";
            }
            if (jsonMode) {
                std::cout << "{\"ok\":true,\"passed\":0,\"failed\":0,\"tests\":[]}\n";
            } else {
                std::cout << "test result: ok. 0 passed, 0 failed\n";
            }
            return 0;
        }

        Stria::EmitOptions opts;
        opts.testRunner = true;
        opts.selectedTestIndices = selected;
        opts.emitLineDirectives = symbols;
        const std::string cCode = Stria::emitProgramC11(ast, strings, sema, diags, &sources, opts);
        if (diags.hasErrors()) {
            return renderTestErrors();
        }

        std::filesystem::path tmpDir;
        std::string err;
        if (!makeTempDir(tmpDir, err)) {
            std::cerr << "stria test: " << err << '\n';
            return 1;
        }
        const TempDirGuard guard(tmpDir);
        const std::filesystem::path cPath = tmpDir / "tests.c";
        const std::filesystem::path binPath = tmpDir / "tests_bin";
        {
            std::ofstream out(cPath, std::ios::binary);
            out << cCode;
            if (!out.good()) {
                std::cerr << "stria test: failed to write '" << cPath.string() << "'\n";
                return 1;
            }
        }

        const NativeBuildInfo buildInfo = NativeBuildInfo::fromSema(sema);
        if (!compileAndLinkProgram(cc, cPath, binPath, tmpDir, buildInfo, err, EmitKind::Exe, symbols, "-O0")) {
            if (!err.empty()) {
                std::cerr << "stria test: " << err << '\n';
            }
            return 1;
        }

        int finalRc = 0;
        bool anyFailed = false;
        uint64_t firstFailSeed = seed;
        std::string firstFailedName;
        std::set<std::string> failedNameSet;
        std::set<std::string> passedNameSet;
        std::unordered_map<std::string, uint64_t> maxDurationNs;
        std::vector<TestRunEntry> allRunEntries;

        for (uint32_t si = 0; si < seedsCount; ++si) {
            const uint64_t curSeed = seed + static_cast<uint64_t>(si);
            const auto reportPath = tmpDir / ("report_" + std::to_string(si) + ".tsv");
            const std::vector<std::pair<std::string, std::string>> env = {
                {"STRIA_TEST_SEED", std::to_string(curSeed)},
                {"STRIA_TEST_ITERS", std::to_string(fuzzIters)},
                {"STRIA_TEST_REPORT_FILE", reportPath.string()},
            };
            const int runRc = spawnAndWait({binPath.string()}, err, env, /*suppressStdout=*/jsonMode);
            if (runRc < 0) {
                if (jsonMode) {
                    std::string out = "{\"ok\":false,\"error\":";
                    Stria::appendJsonString(out, err);
                    out += "}\n";
                    std::cout << out;
                } else {
                    std::cerr << "stria test: " << err << '\n';
                }
                return 1;
            }
            std::vector<TestRunEntry> entries;
            if (parseTestReportTsv(reportPath, entries)) {
                for (const auto& entry : entries) {
                    auto it = maxDurationNs.find(entry.name);
                    if (it == maxDurationNs.end() || entry.durationNs > it->second) {
                        maxDurationNs[entry.name] = entry.durationNs;
                    }
                    if (entry.passed) {
                        passedNameSet.insert(entry.name);
                    } else {
                        failedNameSet.insert(entry.name);
                        if (!anyFailed) {
                            firstFailSeed = curSeed;
                            firstFailedName = entry.name;
                        }
                        anyFailed = true;
                    }
                    allRunEntries.push_back(entry);
                }
            }
            if (runRc != 0) {
                if (!anyFailed) {
                    firstFailSeed = curSeed;
                    if (!selected.empty()) {
                        const size_t crashIdx = (entries.size() < selected.size()) ? entries.size() : 0U;
                        const auto& ti = sema.tests[selected[crashIdx]];
                        firstFailedName = ti.modulePath.empty() ? ti.name : (ti.modulePath + "::" + ti.name);
                    }
                }
                if (failedNameSet.empty() && !firstFailedName.empty()) {
                    failedNameSet.insert(firstFailedName);
                }
                anyFailed = true;
                finalRc = runRc;
            }
        }

        // Persist last test run failed set for `--failed`.
        {
            std::set<std::string> nextFailed;
            if (failedOnly || !effectiveFilter.empty() || compiledFilterRegex.has_value()) {
                const auto existingFailed = readLastTestRunFailed(cacheDir);
                for (const auto& name : existingFailed) {
                    if (!passedNameSet.contains(name)) {
                        nextFailed.insert(name);
                    }
                }
            }
            for (const auto& name : failedNameSet) {
                nextFailed.insert(name);
            }
            std::vector<std::string> failedVec(nextFailed.begin(), nextFailed.end());
            writeLastTestRunRecord(cacheDir, failedVec);
        }

        std::vector<std::pair<std::string, uint64_t>> rankedSlowest;
        if (slowestCount > 0 && !maxDurationNs.empty()) {
            rankedSlowest.assign(maxDurationNs.begin(), maxDurationNs.end());
            std::sort(rankedSlowest.begin(), rankedSlowest.end(), [](const auto& a, const auto& b) {
                if (a.second != b.second) {
                    return a.second > b.second;
                }
                return a.first < b.first;
            });
            if (rankedSlowest.size() > static_cast<size_t>(slowestCount)) {
                rankedSlowest.resize(static_cast<size_t>(slowestCount));
            }
        }

        std::string replayHint;
        if (anyFailed) {
            std::vector<std::string> failedVec(failedNameSet.begin(), failedNameSet.end());
            writeLastFailureRecord(cacheDir, firstFailSeed, fuzzIters, firstFailedName, failedVec);
            replayHint =
                "stria test --seed " + std::to_string(firstFailSeed) + " --filter " + shellSingleQuote(firstFailedName);
        }

        if (jsonMode) {
            size_t totalPassed = 0;
            size_t totalFailed = 0;
            for (const auto& e : allRunEntries) {
                if (e.passed) {
                    ++totalPassed;
                } else {
                    ++totalFailed;
                }
            }
            if (anyFailed && totalFailed == 0) {
                totalFailed = 1;
            }
            std::ostringstream js;
            js << "{\"ok\":" << (anyFailed ? "false" : "true") << ",\"passed\":" << totalPassed
               << ",\"failed\":" << totalFailed << ",\"seed\":" << (anyFailed ? firstFailSeed : seed)
               << ",\"iters\":" << fuzzIters << ",\"tests\":[";
            for (size_t i = 0; i < allRunEntries.size(); ++i) {
                if (i > 0U) {
                    js << ',';
                }
                const auto& e = allRunEntries[i];
                std::string nameJson;
                Stria::appendJsonString(nameJson, e.name);
                js << "{\"name\":" << nameJson << ",\"passed\":" << (e.passed ? "true" : "false")
                   << ",\"duration_ms\":" << std::fixed << std::setprecision(3)
                   << (static_cast<double>(e.durationNs) / 1000000.0);
                if (!e.passed && !e.error.empty()) {
                    std::string errJson;
                    Stria::appendJsonString(errJson, e.error);
                    js << ",\"error\":" << errJson;
                }
                js << '}';
            }
            js << ']';
            if (!rankedSlowest.empty()) {
                js << ",\"slowest\":[";
                for (size_t i = 0; i < rankedSlowest.size(); ++i) {
                    if (i > 0U) {
                        js << ',';
                    }
                    std::string nameJson;
                    Stria::appendJsonString(nameJson, rankedSlowest[i].first);
                    js << "{\"name\":" << nameJson << ",\"duration_ms\":" << std::fixed << std::setprecision(3)
                       << (static_cast<double>(rankedSlowest[i].second) / 1000000.0) << '}';
                }
                js << ']';
            }
            if (anyFailed) {
                std::string hintJson;
                Stria::appendJsonString(hintJson, replayHint);
                js << ",\"replay\":" << hintJson;
            }
            js << "}\n";
            std::cout << js.str();
            return anyFailed ? (finalRc != 0 ? finalRc : 1) : finalRc;
        }

        if (!rankedSlowest.empty()) {
            std::cout << "slowest tests:\n";
            for (const auto& [name, durNs] : rankedSlowest) {
                const double ms = static_cast<double>(durNs) / 1000000.0;
                std::ostringstream line;
                line << "  " << std::fixed << std::setprecision(3) << ms << " ms  " << name << '\n';
                std::cout << line.str();
            }
        }

        if (anyFailed) {
            std::cout << "replay: " << replayHint << '\n';
            return finalRc != 0 ? finalRc : 1;
        }
        return finalRc;
    }

    if (cmd == "new") {
        std::string targetDir;
        std::string pkgName;
        bool hasNameCli = false;
        bool isLib = false;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--lib") {
                isLib = true;
            } else if (arg == "--name") {
                if (i + 1 >= argc) {
                    std::cerr << "stria new: missing value for '--name'\n";
                    return 1;
                }
                pkgName = argv[++i];
                hasNameCli = true;
            } else if (arg.starts_with("--name=")) {
                pkgName = std::string(arg.substr(7));
                hasNameCli = true;
            } else if (arg.starts_with("-")) {
                std::cerr << "stria new: unknown flag '" << arg << "'\n";
                return 1;
            } else if (targetDir.empty()) {
                targetDir = std::string(arg);
            } else {
                std::cerr << "stria new: unexpected extra argument '" << arg << "'\n";
                return 1;
            }
        }
        if (targetDir.empty()) {
            std::cerr << "stria new: expected <dir>\n";
            return 1;
        }
        if (hasNameCli && pkgName.empty()) {
            std::cerr << "stria new: '--name' requires a non-empty package name\n";
            return 1;
        }

        std::string trimmedDir = targetDir;
        while (trimmedDir.size() > 1U && trimmedDir.back() == '/') {
            trimmedDir.pop_back();
        }
        const std::filesystem::path dirPath(trimmedDir);
        std::error_code ec;
        const auto symStat = std::filesystem::symlink_status(dirPath, ec);
        if (ec && ec != std::errc::no_such_file_or_directory) {
            std::cerr << "stria new: failed to inspect '" << targetDir << "': " << ec.message() << '\n';
            return 1;
        }
        if (!ec && (std::filesystem::exists(symStat) || std::filesystem::is_symlink(symStat))) {
            std::error_code dirEc;
            if (!std::filesystem::is_directory(dirPath, dirEc) || dirEc) {
                std::cerr << "stria new: target '" << targetDir << "' exists and is not a directory\n";
                return 1;
            }
            std::error_code emptyEc;
            const bool empty = std::filesystem::is_empty(dirPath, emptyEc);
            if (emptyEc || !empty) {
                std::cerr << "stria new: target directory '" << targetDir << "' is not empty\n";
                return 1;
            }
        }

        if (!hasNameCli) {
            std::error_code canonEc;
            std::filesystem::path resolved = std::filesystem::weakly_canonical(dirPath, canonEc);
            if (canonEc) {
                resolved = dirPath.lexically_normal();
            }
            std::string normStr = resolved.string();
            while (normStr.size() > 1U && normStr.back() == '/') {
                normStr.pop_back();
            }
            pkgName = std::filesystem::path(normStr).filename().string();
        }
        if (!isValidNewPackageName(pkgName)) {
            std::cerr << "stria new: invalid package name '" << pkgName << "'\n";
            return 1;
        }

        const std::string modIdent = sanitizeModuleIdent(pkgName);
        const std::string entryRel = isLib ? "src/lib.stria" : "src/main.stria";

        const std::string tomlContent = "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                                        "# SPDX-License-Identifier: GPL-3.0-or-later\n"
                                        "\n"
                                        "[package]\n"
                                        "name = \""
            + pkgName
            + "\"\n"
              "version = \"0.1.0\"\n"
              "edition = \"2026\"\n"
              "entry = \""
            + entryRel
            + "\"\n"
              "\n"
              "[test]\n"
              "no_tests = \"error\"\n";

        const std::string gitignoreContent =
            "# SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
            "# SPDX-License-Identifier: CC0-1.0\n"
            "\n"
            "/build/\n"
            "*.o\n"
            "*.a\n"
            "*.so\n";

        std::string srcContent;
        if (isLib) {
            srcContent = "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                         "// SPDX-License-Identifier: GPL-3.0-or-later\n"
                         "\n"
                         "module "
                + modIdent
                + "\n"
                  "\n"
                  "pub fn add(a: i32, b: i32) -> i32 {\n"
                  "    a + b\n"
                  "}\n"
                  "\n"
                  "test \"add works\" {\n"
                  "    assert(add(2, 3) == 5)\n"
                  "}\n";
        } else {
            srcContent = "// SPDX-FileCopyrightText: 2026 Phosphor Works Team\n"
                         "// SPDX-License-Identifier: GPL-3.0-or-later\n"
                         "\n"
                         "module "
                + modIdent
                + "\n"
                  "\n"
                  "fn add(a: i32, b: i32) -> i32 {\n"
                  "    a + b\n"
                  "}\n"
                  "\n"
                  "fn main() -> i32 {\n"
                  "    io.println(\"hello from "
                + pkgName
                + "\")\n"
                  "    0\n"
                  "}\n"
                  "\n"
                  "test \"add works\" {\n"
                  "    assert(add(2, 3) == 5)\n"
                  "}\n";
        }

        std::string ioErr;
        if (!writeFileText(dirPath / "stria.toml", tomlContent, ioErr)
            || !writeFileText(dirPath / ".gitignore", gitignoreContent, ioErr)
            || !writeFileText(dirPath / entryRel, srcContent, ioErr)) {
            std::cerr << "stria new: " << ioErr << '\n';
            return 1;
        }
        std::cout << "created " << (isLib ? "library" : "package") << " '" << pkgName << "' in " << targetDir << '\n';
        return 0;
    }

    if (cmd == "fmt") {
        bool checkOnly = false;
        std::vector<std::string> inputs;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--check") {
                checkOnly = true;
            } else if (arg.starts_with("-")) {
                std::cerr << "stria fmt: unknown flag '" << arg << "'\n";
                return 1;
            } else {
                inputs.emplace_back(arg);
            }
        }
        if (inputs.empty()) {
            std::cerr << "stria fmt: expected at least one <file.stria | dir>\n";
            return 1;
        }

        std::vector<std::filesystem::path> files;
        std::string collectErr;
        if (!Stria::collectStriaFiles(inputs, files, collectErr)) {
            std::cerr << "stria fmt: " << collectErr << '\n';
            return 1;
        }

        bool needsFormatting = false;
        for (const auto& file : files) {
            std::string original;
            std::string ioErr;
            if (!readFileText(file, original, ioErr)) {
                std::cerr << "stria fmt: " << ioErr << '\n';
                return 1;
            }
            std::string formatted;
            std::string fmtErr;
            if (!Stria::formatStriaSource(original, formatted, fmtErr)) {
                std::cerr << "stria fmt: failed to format '" << file.string() << "':\n" << fmtErr;
                return 1;
            }
            if (formatted != original) {
                if (checkOnly) {
                    std::cout << file.string() << '\n';
                    needsFormatting = true;
                } else {
                    if (!writeFileText(file, formatted, ioErr)) {
                        std::cerr << "stria fmt: " << ioErr << '\n';
                        return 1;
                    }
                }
            }
        }
        return (checkOnly && needsFormatting) ? 1 : 0;
    }

    if (cmd == "lint") {
        bool fixMode = false;
        bool dryRun = false;
        bool jsonMode = false;
        Stria::TargetInfo lintTarget = Stria::hostTargetInfo();
        std::vector<std::string> inputs;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--fix") {
                fixMode = true;
            } else if (arg == "--dry-run") {
                dryRun = true;
            } else if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria lint: missing value for '--target'\n";
                    return 1;
                }
                auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                if (!parsedTarget) {
                    std::cerr << "stria lint: " << parsedTarget.error() << '\n';
                    return 1;
                }
                lintTarget = *parsedTarget;
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    std::cerr << "stria lint: " << parsedTarget.error() << '\n';
                    return 1;
                }
                lintTarget = *parsedTarget;
            } else if (arg.starts_with("-")) {
                std::cerr << "stria lint: unknown flag '" << arg << "'\n";
                return 1;
            } else {
                inputs.emplace_back(arg);
            }
        }
        if (inputs.empty()) {
            std::cerr << "stria lint: expected at least one <file.stria | dir>\n";
            return 1;
        }

        std::vector<std::filesystem::path> files;
        std::string collectErr;
        if (!Stria::collectStriaFiles(inputs, files, collectErr)) {
            std::cerr << "stria lint: " << collectErr << '\n';
            return 1;
        }

        std::vector<Stria::LintDiagnostic> allDiags;
        uint32_t totalFixed = 0;
        const bool applyFixes = fixMode && !dryRun;

        for (const auto& file : files) {
            std::string original;
            std::string ioErr;
            if (!readFileText(file, original, ioErr)) {
                std::cerr << "stria lint: " << ioErr << '\n';
                return 1;
            }
            Stria::LintFileResult res = Stria::lintStriaSource(file.string(), original, applyFixes, lintTarget);
            if (applyFixes && !res.hasSyntaxErrors && res.contentChanged) {
                if (!writeFileText(file, res.updatedContent, ioErr)) {
                    std::cerr << "stria lint: " << ioErr << '\n';
                    return 1;
                }
            }
            totalFixed += res.fixedCount;
            for (auto& d : res.diagnostics) {
                allDiags.push_back(std::move(d));
            }
        }

        const bool ok = allDiags.empty();
        if (jsonMode) {
            std::cout << Stria::renderLintJson(allDiags, totalFixed, dryRun, ok);
        } else if (!allDiags.empty()) {
            std::cout << Stria::renderLintHuman(allDiags, dryRun);
        }
        return ok ? 0 : 1;
    }

    if (cmd == "query") {
        auto emitCliError = [](bool jsonMode, std::string_view msg) -> int {
            if (jsonMode) {
                std::string out = "{\"ok\":false,\"error\":";
                Stria::appendJsonString(out, msg);
                out += "}\n";
                std::cout << out;
            } else {
                std::cerr << "stria query: " << msg << '\n';
            }
            return 1;
        };

        bool anyJsonFlag = false;
        for (int i = 2; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--json") {
                anyJsonFlag = true;
                break;
            }
        }
        if (argc < 3) {
            return emitCliError(anyJsonFlag,
                                "expected subcommand (symbols, type, layout, cap-trace, ir, shader, c, cpp)");
        }

        const std::string_view sub = argv[2];
        if (sub != "symbols" && sub != "type" && sub != "layout" && sub != "cap-trace" && sub != "ir" && sub != "shader"
            && sub != "c" && sub != "cpp") {
            return emitCliError(anyJsonFlag, "unknown query subcommand '" + std::string(sub) + "'");
        }

        const bool allowModule = (sub == "symbols" || sub == "type" || sub == "layout" || sub == "cap-trace"
                                  || sub == "ir" || sub == "shader");
        const bool allowFilter = (sub == "symbols" || sub == "c" || sub == "cpp");
        const bool allowCap = (sub == "cap-trace");
        const bool allowShader = (sub == "shader");
        const bool allowStd = (sub == "cpp");
        const bool allowHeaderFlags = (sub == "c" || sub == "cpp");

        bool jsonMode = false;
        std::string moduleFilter;
        std::string nameFilter;
        bool hasFilterFlag = false;
        bool hasFilterRegexFlag = false;
        bool hasRegexFlag = false;
        std::string capFilter;
        std::string shaderFilter;
        bool hasShaderFlag = false;
        std::string cppStd = "c++23";
        std::vector<std::string> includeDirs;
        std::vector<std::string> defines;
        std::vector<std::string> positional;

        auto takeOptVal = [&](int& idx, std::string_view flag, std::string& dst) -> bool {
            if (idx + 1 >= argc) {
                return false;
            }
            dst = argv[++idx];
            (void)flag;
            return true;
        };

        auto rejectFlagForSub = [&](std::string_view flag) -> int {
            return emitCliError(anyJsonFlag,
                                "flag '" + std::string(flag) + "' is not valid for 'stria query " + std::string(sub)
                                    + "'");
        };

        for (int i = 3; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--module") {
                if (!allowModule) {
                    return rejectFlagForSub("--module");
                }
                if (!takeOptVal(i, arg, moduleFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--module'");
                }
            } else if (arg.starts_with("--module=")) {
                if (!allowModule) {
                    return rejectFlagForSub("--module");
                }
                moduleFilter = std::string(arg.substr(9));
            } else if (arg == "--filter") {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter");
                }
                if (!takeOptVal(i, arg, nameFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--filter'");
                }
                hasFilterFlag = true;
            } else if (arg.starts_with("--filter=")) {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter");
                }
                nameFilter = std::string(arg.substr(9));
                hasFilterFlag = true;
            } else if (arg == "--filter-regex") {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter-regex");
                }
                if (!takeOptVal(i, arg, nameFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--filter-regex'");
                }
                hasFilterRegexFlag = true;
            } else if (arg.starts_with("--filter-regex=")) {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter-regex");
                }
                nameFilter = std::string(arg.substr(15));
                hasFilterRegexFlag = true;
            } else if (arg == "--regex") {
                if (!allowFilter) {
                    return rejectFlagForSub("--regex");
                }
                hasRegexFlag = true;
            } else if (arg == "--cap") {
                if (!allowCap) {
                    return rejectFlagForSub("--cap");
                }
                if (!takeOptVal(i, arg, capFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--cap'");
                }
            } else if (arg.starts_with("--cap=")) {
                if (!allowCap) {
                    return rejectFlagForSub("--cap");
                }
                capFilter = std::string(arg.substr(6));
            } else if (arg == "--shader") {
                if (!allowShader) {
                    return rejectFlagForSub("--shader");
                }
                if (!takeOptVal(i, arg, shaderFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--shader'");
                }
                hasShaderFlag = true;
            } else if (arg.starts_with("--shader=")) {
                if (!allowShader) {
                    return rejectFlagForSub("--shader");
                }
                shaderFilter = std::string(arg.substr(9));
                hasShaderFlag = true;
            } else if (arg == "--std") {
                if (!allowStd) {
                    return rejectFlagForSub("--std");
                }
                if (!takeOptVal(i, arg, cppStd)) {
                    return emitCliError(anyJsonFlag, "missing value for '--std'");
                }
            } else if (arg.starts_with("--std=")) {
                if (!allowStd) {
                    return rejectFlagForSub("--std");
                }
                cppStd = std::string(arg.substr(6));
            } else if (arg == "--include-dir") {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--include-dir");
                }
                std::string val;
                if (!takeOptVal(i, arg, val)) {
                    return emitCliError(anyJsonFlag, "missing value for '--include-dir'");
                }
                includeDirs.push_back(std::move(val));
            } else if (arg.starts_with("--include-dir=")) {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--include-dir");
                }
                includeDirs.emplace_back(arg.substr(14));
            } else if (arg == "--define") {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--define");
                }
                std::string val;
                if (!takeOptVal(i, arg, val)) {
                    return emitCliError(anyJsonFlag, "missing value for '--define'");
                }
                defines.push_back(std::move(val));
            } else if (arg.starts_with("--define=")) {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--define");
                }
                defines.emplace_back(arg.substr(9));
            } else if (arg.starts_with("-")) {
                return emitCliError(anyJsonFlag, "unknown flag '" + std::string(arg) + "'");
            } else {
                positional.emplace_back(arg);
            }
        }

        if (hasFilterFlag && hasFilterRegexFlag) {
            return emitCliError(anyJsonFlag, "cannot combine '--filter' and '--filter-regex'");
        }
        if (hasRegexFlag && !hasFilterFlag && !hasFilterRegexFlag) {
            return emitCliError(anyJsonFlag, "flag '--regex' requires '--filter'");
        }
        const bool filterIsRegex = hasFilterRegexFlag || hasRegexFlag;

        auto finishQuery = [&](const Stria::QueryResult& res) -> int {
            if (jsonMode) {
                std::cout << res.json;
            } else if (res.ok) {
                std::cout << res.human;
            } else {
                std::cerr << res.human;
            }
            return res.ok ? 0 : 1;
        };

        if (sub == "symbols") {
            if (positional.size() != 1) {
                return emitCliError(anyJsonFlag, "expected: stria query symbols <path>");
            }
            return finishQuery(Stria::querySymbols(
                Stria::SymbolsQueryOptions{positional[0], moduleFilter, nameFilter, filterIsRegex}));
        }
        if (sub == "type") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query type <path> <name>");
            }
            return finishQuery(Stria::queryType(Stria::TypeQueryOptions{positional[0], positional[1], moduleFilter}));
        }
        if (sub == "layout") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query layout <path> <TypeName>");
            }
            return finishQuery(
                Stria::queryLayout(Stria::LayoutQueryOptions{positional[0], positional[1], moduleFilter}));
        }
        if (sub == "cap-trace") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query cap-trace <path> <fn_name>");
            }
            return finishQuery(Stria::queryCapTrace(
                Stria::CapTraceQueryOptions{positional[0], positional[1], capFilter, moduleFilter}));
        }
        if (sub == "ir") {
            if (positional.empty() || positional.size() > 2) {
                return emitCliError(anyJsonFlag, "expected: stria query ir <path> [fn_name]");
            }
            const std::string fnName = (positional.size() == 2) ? positional[1] : std::string{};
            return finishQuery(Stria::queryIr(Stria::IrQueryOptions{positional[0], fnName, moduleFilter}));
        }
        if (sub == "shader") {
            if (positional.empty() || positional.size() > 2) {
                return emitCliError(anyJsonFlag, "expected: stria query shader <path> [--shader <name>]");
            }
            if (hasShaderFlag && shaderFilter.empty()) {
                return emitCliError(anyJsonFlag, "'--shader' requires a non-empty name");
            }
            if (hasShaderFlag && positional.size() == 2) {
                return emitCliError(anyJsonFlag, "cannot combine positional shader name with '--shader'");
            }
            const std::string sFilter =
                hasShaderFlag ? shaderFilter : ((positional.size() == 2) ? positional[1] : std::string{});
            return finishQuery(Stria::queryShader(Stria::ShaderQueryOptions{positional[0], sFilter, moduleFilter}));
        }
        if (sub == "c" || sub == "cpp") {
            if (positional.size() != 1) {
                return emitCliError(anyJsonFlag, "expected: stria query " + std::string(sub) + " <path_or_header>");
            }
            Stria::HeaderQueryOptions hopts;
            hopts.lang = (sub == "cpp") ? Stria::CIndexLang::Cpp : Stria::CIndexLang::C;
            hopts.path = positional[0];
            hopts.cppStd = cppStd;
            hopts.filter = nameFilter;
            hopts.filterIsRegex = filterIsRegex;
            hopts.includeDirs = std::move(includeDirs);
            hopts.defines = std::move(defines);
            return finishQuery(Stria::queryHeader(hopts));
        }

        return emitCliError(anyJsonFlag, "unknown query subcommand '" + std::string(sub) + "'");
    }

    if (cmd == "lock") {
        std::string targetArg;
        bool offline = false;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--offline") {
                offline = true;
            } else if (arg.starts_with("-")) {
                std::cerr << "stria lock: unknown flag '" << arg << "'\n";
                return 1;
            } else if (targetArg.empty()) {
                targetArg = std::string(arg);
            } else {
                std::cerr << "stria lock: unexpected extra argument '" << arg << "'\n";
                return 1;
            }
        }

        const std::filesystem::path inputPath =
            targetArg.empty() ? std::filesystem::path(".") : std::filesystem::path(targetArg);
        std::error_code ec;
        if (!targetArg.empty() && (!std::filesystem::exists(inputPath, ec) || ec)) {
            std::cerr << "stria lock: path does not exist: '" << targetArg << "'\n";
            return 1;
        }
        std::filesystem::path manifestPath;
        if (std::filesystem::is_directory(inputPath, ec) && !ec) {
            manifestPath = inputPath / "stria.toml";
        } else if (inputPath.filename() == "stria.toml") {
            manifestPath = inputPath;
        } else {
            const auto found = Stria::findManifestUpward(inputPath);
            if (found) {
                manifestPath = *found;
            }
        }

        if (manifestPath.empty() || !std::filesystem::is_regular_file(manifestPath, ec) || ec) {
            std::cerr << "stria lock: no stria.toml found for '" << inputPath.string() << "'\n";
            return 1;
        }

        Stria::SourceManager sources;
        Stria::DiagSink diags;
        Stria::Manifest manifest;
        if (!Stria::loadManifest(manifestPath, manifest, diags)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }

        const auto lockPath = Stria::resolveLockfilePath(manifest);
        if (offline) {
            if (auto verify = Stria::verifyLockfileOffline(manifest); !verify) {
                std::cerr << "stria lock: " << verify.error().code << ": " << verify.error().message << '\n';
                return 1;
            }
            std::cout << "verified " << lockPath.string() << '\n';
            return 0;
        }

        auto lock = Stria::buildLockfile(manifest);
        if (!lock) {
            std::cerr << "stria lock: " << lock.error().code << ": " << lock.error().message << '\n';
            return 1;
        }
        if (auto written = Stria::writeLockfileAtomic(lockPath, *lock); !written) {
            std::cerr << "stria lock: " << written.error().code << ": " << written.error().message << '\n';
            return 1;
        }
        std::cout << "wrote " << lockPath.string() << " (" << lock->packages.size() << " packages)\n";
        return 0;
    }

    if (cmd == "lsp") {
        Stria::TargetInfo lspTarget = Stria::hostTargetInfo();
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--target") {
                if (i + 1 >= argc) {
                    std::cerr << "stria lsp: missing value for '--target'\n";
                    return 1;
                }
                auto parsedTarget = Stria::parseTargetTriple(argv[++i]);
                if (!parsedTarget) {
                    std::cerr << "stria lsp: " << parsedTarget.error() << '\n';
                    return 1;
                }
                lspTarget = *parsedTarget;
            } else if (arg.starts_with("--target=")) {
                auto parsedTarget = Stria::parseTargetTriple(arg.substr(9));
                if (!parsedTarget) {
                    std::cerr << "stria lsp: " << parsedTarget.error() << '\n';
                    return 1;
                }
                lspTarget = *parsedTarget;
            } else {
                std::cerr << "stria lsp: unexpected argument '" << arg << "'\n";
                return 1;
            }
        }
        return Stria::runLspServer(std::cin, std::cout, lspTarget);
    }

    if (cmd == "mcp") {
        if (argc > 2) {
            std::cerr << "stria mcp: unexpected argument '" << argv[2] << "'\n";
            return 1;
        }
        return Stria::runMcpServer(std::cin, std::cout);
    }

    if (cmd == "dump-ast") {
        if (argc < 3) {
            std::cerr << "stria dump-ast: expected <file.stria>\n";
            return 1;
        }
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string ioErr;
        const auto fid = sources.loadFile(argv[2], ioErr);
        if (!fid) {
            std::cerr << ioErr << '\n';
            return 1;
        }
        const auto tokens = Stria::lexFile(*fid, sources, strings, diags);
        Stria::AstPool ast;
        const Stria::NodeId root = Stria::parseFile(tokens, sources, strings, ast, diags);
        std::cout << Stria::dumpAst(ast, root, strings);
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        return diags.hasErrors() ? 1 : 0;
    }

    std::cerr << "stria: unknown command '" << cmd << "'\n";
    printUsage();
    return 1;
}
