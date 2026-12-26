// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "CIndex.h"

#include "CacheDir.h"
#include "Manifest.h"

#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

extern char** environ;

namespace Stria {

namespace {

constexpr const char* kCidxMagic = "STRIA_CIDX_V4";
std::atomic<uint64_t> g_cidxTmpSeq{0};

bool isSafeCachedIdent(std::string_view s, bool allowEmpty = false, bool allowQualified = false)
{
    if (s.empty()) {
        return allowEmpty;
    }
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || (allowQualified && (c == ':' || c == '<' || c == '>' || c == ',' || c == ' '));
        if (!ok) {
            return false;
        }
    }
    return true;
}

struct SpawnResult
{
    int exitCode = -1;
    std::string stdoutText;
    std::string stderrText;
};

SpawnResult runProcess(const std::vector<std::string>& args)
{
    SpawnResult res;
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

uint64_t fnv1aInit()
{
    return 14695981039346656037ULL;
}

void fnv1aMixBytes(uint64_t& h, std::string_view data)
{
    for (unsigned char c : data) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
}

void fnv1aMixU64(uint64_t& h, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i) {
        h ^= (v >> (i * 8U)) & 0xFFULL;
        h *= 1099511628211ULL;
    }
}

void fnv1aMixStr(uint64_t& h, std::string_view s)
{
    fnv1aMixU64(h, static_cast<uint64_t>(s.size()));
    fnv1aMixBytes(h, s);
}

std::string hexU64(uint64_t v)
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::setw(16) << v;
    return oss.str();
}

bool readFileBytes(const std::filesystem::path& p, std::string& out)
{
    std::ifstream in(p, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return in.good() || in.eof();
}

std::string escapeLineField(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c == '\\') {
            out += "\\\\";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string unescapeLineField(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            if (n == 't') {
                out.push_back('\t');
            } else if (n == 'n') {
                out.push_back('\n');
            } else if (n == 'r') {
                out.push_back('\r');
            } else {
                out.push_back(n);
            }
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::vector<std::string> splitTabs(std::string_view line)
{
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= line.size()) {
        const size_t tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            parts.push_back(unescapeLineField(line.substr(start)));
            break;
        }
        parts.push_back(unescapeLineField(line.substr(start, tab - start)));
        start = tab + 1;
    }
    return parts;
}

std::string serializeTypeRef(const CTypeRef& t)
{
    std::ostringstream oss;
    oss << static_cast<unsigned>(t.kind) << ',' << static_cast<unsigned>(t.pointerDepth) << ',' << (t.isConst ? 1 : 0)
        << ',' << (t.isArray ? 1 : 0) << ',' << t.arrayLen << ',' << (t.isStdStringView ? 1 : 0) << ','
        << (t.isStdSpan ? 1 : 0) << ',' << (t.isSpanConst ? 1 : 0) << ',' << (t.isRef ? 1 : 0) << ','
        << (t.isPlainChar ? 1 : 0) << ',' << t.name;
    return oss.str();
}

bool deserializeTypeRef(std::string_view s, CTypeRef& out)
{
    out = CTypeRef{};
    uint64_t vals[10] = {};
    size_t pos = 0;
    for (int i = 0; i < 10; ++i) {
        const size_t comma = s.find(',', pos);
        if (comma == std::string_view::npos) {
            return false;
        }
        const std::string_view tok = s.substr(pos, comma - pos);
        const auto [ptr, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), vals[i]);
        if (ec != std::errc{} || ptr != tok.data() + tok.size()) {
            return false;
        }
        pos = comma + 1;
    }
    if (vals[0] > static_cast<uint64_t>(CTypeRef::Kind::Named) || vals[1] > 8ULL) {
        return false;
    }
    out.kind = static_cast<CTypeRef::Kind>(vals[0]);
    out.pointerDepth = static_cast<uint8_t>(vals[1]);
    out.isConst = vals[2] != 0;
    out.isArray = vals[3] != 0;
    out.arrayLen = vals[4];
    out.isStdStringView = vals[5] != 0;
    out.isStdSpan = vals[6] != 0;
    out.isSpanConst = vals[7] != 0;
    out.isRef = vals[8] != 0;
    out.isPlainChar = vals[9] != 0;
    out.name = std::string(s.substr(pos));
    if (!isSafeCachedIdent(out.name, /*allowEmpty=*/true, /*allowQualified=*/true)) {
        return false;
    }
    return true;
}

bool writeCidxCache(const std::filesystem::path& cachePath, const CIndex& idx)
{
    if (cachePath.empty()) {
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(cachePath.parent_path(), ec);
    if (ec) {
        return false;
    }

    const uint64_t seq = g_cidxTmpSeq.fetch_add(1, std::memory_order_relaxed);
    const std::filesystem::path tmpPath =
        cachePath.string() + ".tmp." + std::to_string(static_cast<long>(getpid())) + "." + std::to_string(seq);
    std::ofstream out(tmpPath, std::ios::binary);
    if (!out.is_open()) {
        return false;
    }

    out << kCidxMagic << '\n';
    out << "META\t" << (idx.lang == CIndexLang::Cpp ? 1 : 0) << '\t' << idx.contentHash << '\t'
        << escapeLineField(idx.headerName) << '\t' << escapeLineField(idx.resolvedHeaderPath) << '\n';
    for (const auto& dep : idx.deps) {
        out << "DEP\t" << escapeLineField(dep.path) << '\t' << dep.hash << '\n';
    }

    for (const auto& m : idx.macros) {
        out << "MACRO\t" << escapeLineField(m.name) << '\t' << static_cast<unsigned>(m.kind) << '\t' << m.intVal << '\t'
            << m.uintVal << '\t' << escapeLineField(m.strVal) << '\n';
    }
    for (const auto& e : idx.enums) {
        out << "ENUM\t" << escapeLineField(e.name) << '\t' << escapeLineField(e.cppNamespace) << '\t'
            << escapeLineField(e.underlyingType) << '\t' << (e.isTypedef ? 1 : 0) << '\t' << (e.isScopedCpp ? 1 : 0)
            << '\n';
        for (const auto& v : e.values) {
            out << "EVAL\t" << escapeLineField(v.name) << '\t' << v.value << '\n';
        }
    }
    for (const auto& td : idx.typedefs) {
        out << "TYPEDEF\t" << escapeLineField(td.name) << '\t' << escapeLineField(serializeTypeRef(td.target)) << '\n';
    }
    auto emitFunc = [&](const char* tag, const CFuncDecl& fn) {
        out << tag << '\t' << escapeLineField(fn.name) << '\t' << escapeLineField(fn.cppOwner) << '\t'
            << escapeLineField(fn.cppNamespace) << '\t' << (fn.isCppMethod ? 1 : 0) << '\t' << (fn.isCppCtor ? 1 : 0)
            << '\t' << (fn.isCppDtor ? 1 : 0) << '\t' << (fn.isCppConstMethod ? 1 : 0) << '\t'
            << (fn.isStaticMethod ? 1 : 0) << '\t' << (fn.isNoexcept ? 1 : 0) << '\t' << (fn.isVariadic ? 1 : 0) << '\t'
            << (fn.isDeleted ? 1 : 0) << '\t' << escapeLineField(serializeTypeRef(fn.returnType)) << '\n';
        for (const auto& p : fn.params) {
            out << "PARAM\t" << escapeLineField(p.name) << '\t' << escapeLineField(serializeTypeRef(p.type)) << '\n';
        }
    };
    for (const auto& r : idx.records) {
        out << "REC\t" << escapeLineField(r.name) << '\t' << escapeLineField(r.cppNamespace) << '\t'
            << (r.isUnion ? 1 : 0) << '\t' << (r.isClass ? 1 : 0) << '\t' << (r.isTypedef ? 1 : 0) << '\t'
            << (r.isOpaque ? 1 : 0) << '\t' << (r.isTrivialByValue ? 1 : 0) << '\t' << (r.hasExplicitDtor ? 1 : 0)
            << '\t' << (r.hasVirtualOrBase ? 1 : 0) << '\t' << (r.hasNonPublicFields ? 1 : 0) << '\t'
            << (r.hasDeletedDefaultCtor ? 1 : 0) << '\t' << (r.hasNonPublicCtor ? 1 : 0) << '\n';
        for (const auto& f : r.fields) {
            out << "FIELD\t" << escapeLineField(f.name) << '\t' << (f.isPublic ? 1 : 0) << '\t'
                << escapeLineField(serializeTypeRef(f.type)) << '\n';
        }
        for (const auto& c : r.ctors) {
            emitFunc("CTOR", c);
        }
        for (const auto& m : r.methods) {
            emitFunc("METH", m);
        }
    }
    for (const auto& fn : idx.functions) {
        emitFunc("FN", fn);
    }
    out << "END\n";

    out.flush();
    const bool good = out.good();
    out.close();
    if (!good) {
        std::filesystem::remove(tmpPath, ec);
        return false;
    }
    std::filesystem::rename(tmpPath, cachePath, ec);
    if (ec) {
        std::filesystem::remove(tmpPath, ec);
        return false;
    }
    return true;
}

bool readCidxCache(const std::filesystem::path& cachePath, uint64_t expectedHash, CIndex& out)
{
    if (cachePath.empty()) {
        return false;
    }
    std::ifstream in(cachePath, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    std::string line;
    if (!std::getline(in, line) || line != kCidxMagic) {
        return false;
    }

    CIndex parsed;
    parsed.loadedFromCache = true;
    parsed.cacheFilePath = cachePath;
    CFuncDecl* lastFn = nullptr;
    bool sawMeta = false;
    bool sawEnd = false;

    auto parseI64 = [](std::string_view s, int64_t& v) -> bool {
        const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
        return ec == std::errc{} && ptr == s.data() + s.size();
    };
    auto parseU64 = [](std::string_view s, uint64_t& v) -> bool {
        const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
        return ec == std::errc{} && ptr == s.data() + s.size();
    };

    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        const auto cols = splitTabs(line);
        if (cols.empty()) {
            continue;
        }
        const std::string& tag = cols[0];
        if (tag == "META") {
            if (cols.size() < 5) {
                return false;
            }
            uint64_t langVal = 0;
            uint64_t hashVal = 0;
            if (!parseU64(cols[1], langVal) || langVal > 1ULL || !parseU64(cols[2], hashVal)
                || hashVal != expectedHash) {
                return false;
            }
            parsed.lang = (langVal != 0) ? CIndexLang::Cpp : CIndexLang::C;
            parsed.contentHash = hashVal;
            parsed.headerName = cols[3];
            parsed.resolvedHeaderPath = cols[4];
            sawMeta = true;
            lastFn = nullptr;
        } else if (tag == "DEP") {
            if (cols.size() < 3 || cols[1].empty()) {
                return false;
            }
            uint64_t expectedDepHash = 0;
            if (!parseU64(cols[2], expectedDepHash)) {
                return false;
            }
            std::string depBytes;
            if (!readFileBytes(cols[1], depBytes)) {
                return false;
            }
            uint64_t actualDepHash = fnv1aInit();
            fnv1aMixBytes(actualDepHash, depBytes);
            if (actualDepHash != expectedDepHash) {
                return false;
            }
            parsed.deps.push_back(CIndexDep{cols[1], expectedDepHash});
            lastFn = nullptr;
        } else if (tag == "MACRO") {
            if (cols.size() < 6 || !isSafeCachedIdent(cols[1])) {
                return false;
            }
            uint64_t k = 0;
            int64_t iv = 0;
            uint64_t uv = 0;
            if (!parseU64(cols[2], k) || k > static_cast<uint64_t>(CMacroConst::Kind::String) || !parseI64(cols[3], iv)
                || !parseU64(cols[4], uv)) {
                return false;
            }
            parsed.macros.push_back(CMacroConst{cols[1], static_cast<CMacroConst::Kind>(k), iv, uv, cols[5]});
            lastFn = nullptr;
        } else if (tag == "ENUM") {
            if (cols.size() < 6 || !isSafeCachedIdent(cols[1]) || !isSafeCachedIdent(cols[2], true, true)
                || !isSafeCachedIdent(cols[3], true, true)) {
                return false;
            }
            CEnumDecl e;
            e.name = cols[1];
            e.cppNamespace = cols[2];
            e.underlyingType = cols[3];
            e.isTypedef = (cols[4] != "0");
            e.isScopedCpp = (cols[5] != "0");
            parsed.enums.push_back(std::move(e));
            lastFn = nullptr;
        } else if (tag == "EVAL") {
            if (cols.size() < 3 || parsed.enums.empty() || !isSafeCachedIdent(cols[1])) {
                return false;
            }
            int64_t ev = 0;
            if (!parseI64(cols[2], ev)) {
                return false;
            }
            parsed.enums.back().values.push_back(CEnumValue{cols[1], ev});
            lastFn = nullptr;
        } else if (tag == "TYPEDEF") {
            if (cols.size() < 3 || !isSafeCachedIdent(cols[1])) {
                return false;
            }
            CTypeRef tr;
            if (!deserializeTypeRef(cols[2], tr)) {
                return false;
            }
            parsed.typedefs.push_back(CTypedefDecl{cols[1], std::move(tr)});
            lastFn = nullptr;
        } else if (tag == "REC") {
            if (cols.size() < 13 || !isSafeCachedIdent(cols[1]) || !isSafeCachedIdent(cols[2], true, true)) {
                return false;
            }
            CRecordDecl r;
            r.name = cols[1];
            r.cppNamespace = cols[2];
            r.isUnion = (cols[3] != "0");
            r.isClass = (cols[4] != "0");
            r.isTypedef = (cols[5] != "0");
            r.isOpaque = (cols[6] != "0");
            r.isTrivialByValue = (cols[7] != "0");
            r.hasExplicitDtor = (cols[8] != "0");
            r.hasVirtualOrBase = (cols[9] != "0");
            r.hasNonPublicFields = (cols[10] != "0");
            r.hasDeletedDefaultCtor = (cols[11] != "0");
            r.hasNonPublicCtor = (cols[12] != "0");
            parsed.records.push_back(std::move(r));
            lastFn = nullptr;
        } else if (tag == "FIELD") {
            if (cols.size() < 4 || parsed.records.empty() || !isSafeCachedIdent(cols[1])) {
                return false;
            }
            CTypeRef tr;
            if (!deserializeTypeRef(cols[3], tr)) {
                return false;
            }
            parsed.records.back().fields.push_back(CFieldDecl{cols[1], std::move(tr), cols[2] != "0"});
            lastFn = nullptr;
        } else if (tag == "FN" || tag == "CTOR" || tag == "METH") {
            if (cols.size() < 13 || !isSafeCachedIdent(cols[1]) || !isSafeCachedIdent(cols[2], true, true)
                || !isSafeCachedIdent(cols[3], true, true)) {
                return false;
            }
            CFuncDecl fn;
            fn.name = cols[1];
            fn.cppOwner = cols[2];
            fn.cppNamespace = cols[3];
            fn.isCppMethod = (cols[4] != "0");
            fn.isCppCtor = (cols[5] != "0");
            fn.isCppDtor = (cols[6] != "0");
            fn.isCppConstMethod = (cols[7] != "0");
            fn.isStaticMethod = (cols[8] != "0");
            fn.isNoexcept = (cols[9] != "0");
            fn.isVariadic = (cols[10] != "0");
            fn.isDeleted = (cols[11] != "0");
            if (!deserializeTypeRef(cols[12], fn.returnType)) {
                return false;
            }
            if (tag == "FN") {
                parsed.functions.push_back(std::move(fn));
                lastFn = &parsed.functions.back();
            } else if (tag == "CTOR") {
                if (parsed.records.empty()) {
                    return false;
                }
                parsed.records.back().ctors.push_back(std::move(fn));
                lastFn = &parsed.records.back().ctors.back();
            } else {
                if (parsed.records.empty()) {
                    return false;
                }
                parsed.records.back().methods.push_back(std::move(fn));
                lastFn = &parsed.records.back().methods.back();
            }
        } else if (tag == "PARAM") {
            if (cols.size() < 3 || !lastFn || !isSafeCachedIdent(cols[1], true)) {
                return false;
            }
            CTypeRef tr;
            if (!deserializeTypeRef(cols[2], tr)) {
                return false;
            }
            lastFn->params.push_back(CParamDecl{cols[1], std::move(tr)});
        } else if (tag == "END") {
            sawEnd = true;
            lastFn = nullptr;
            break;
        } else {
            return false;
        }
    }

    if (!sawMeta || !sawEnd) {
        return false;
    }
    out = std::move(parsed);
    return true;
}

std::filesystem::path resolveHeaderOnDisk(const std::string& headerName,
                                          const std::vector<std::filesystem::path>& includeDirs)
{
    std::error_code ec;
    const std::filesystem::path direct(headerName);
    if (direct.is_absolute() && std::filesystem::is_regular_file(direct, ec)) {
        const auto c = std::filesystem::weakly_canonical(direct, ec);
        return ec ? direct : c;
    }
    for (const auto& dir : includeDirs) {
        const auto cand = dir / headerName;
        if (std::filesystem::is_regular_file(cand, ec)) {
            const auto c = std::filesystem::weakly_canonical(cand, ec);
            return ec ? cand : c;
        }
    }
    return {};
}

// Extract `#define NAME ...` object-like macro names authored directly in `headerPath`.
void collectAuthoredMacroNames(const std::filesystem::path& headerPath, std::unordered_set<std::string>& outNames)
{
    std::ifstream in(headerPath, std::ios::binary);
    if (!in.is_open()) {
        return;
    }
    std::string line;
    while (std::getline(in, line)) {
        size_t i = 0;
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        if (i >= line.size() || line[i] != '#') {
            continue;
        }
        ++i;
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        if (line.compare(i, 6, "define") != 0) {
            continue;
        }
        i += 6;
        if (i >= line.size() || !(line[i] == ' ' || line[i] == '\t')) {
            continue;
        }
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        const size_t start = i;
        while (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) != 0 || line[i] == '_')) {
            ++i;
        }
        if (i == start) {
            continue;
        }
        // Skip function-like macros `#define FOO(...)`.
        if (i < line.size() && line[i] == '(') {
            continue;
        }
        outNames.insert(line.substr(start, i - start));
    }
}

// Filter GCC/Clang `-E` output using `# line "file" flags` line markers so only the target header and
// non-system project headers remain.
std::string filterPreprocessedOutput(const std::string& raw, const std::string& headerName,
                                     const std::filesystem::path& resolvedHeaderPath,
                                     const std::vector<std::filesystem::path>& includeDirs,
                                     std::vector<std::filesystem::path>& outKeptFiles)
{
    std::istringstream in(raw);
    std::ostringstream out;
    std::string line;
    bool keep = false;
    std::unordered_set<std::string> seenKept;
    const std::string resolvedStr = resolvedHeaderPath.string();
    std::vector<std::string> dirPrefixes;
    for (const auto& d : includeDirs) {
        std::error_code ec;
        const auto c = std::filesystem::weakly_canonical(d, ec);
        std::string s = (ec ? d : c).string();
        if (!s.empty() && s.back() != '/') {
            s.push_back('/');
        }
        if (!s.empty()) {
            dirPrefixes.push_back(std::move(s));
        }
    }

    auto shouldKeepFile = [&](std::string_view file, bool isSystemFlag) -> bool {
        if (file.empty() || file == "<built-in>" || file == "<command-line>") {
            return false;
        }
        if (!resolvedStr.empty() && file == resolvedStr) {
            return true;
        }
        if (file == headerName) {
            return true;
        }
        if (file.size() > headerName.size() && file.ends_with(headerName)
            && file[file.size() - headerName.size() - 1] == '/') {
            return true;
        }
        if (isSystemFlag) {
            return false;
        }
        for (const auto& pfx : dirPrefixes) {
            if (file.starts_with(pfx)) {
                return true;
            }
        }
        return false;
    };

    while (std::getline(in, line)) {
        if (line.starts_with("# ")) {
            // Format: # <linenum> "<filename>" [flags...]
            const size_t q1 = line.find('"');
            const size_t q2 = (q1 != std::string::npos) ? line.find('"', q1 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 != std::string::npos) {
                const std::string_view fname(line.data() + q1 + 1, q2 - q1 - 1);
                const std::string_view rest(line.data() + q2 + 1, line.size() - q2 - 1);
                bool isSys = (rest.find(" 3") != std::string_view::npos);
                keep = shouldKeepFile(fname, isSys);
                if (keep && !fname.empty()) {
                    std::error_code ec;
                    const std::filesystem::path p(fname);
                    const auto canon = std::filesystem::weakly_canonical(p, ec);
                    const std::filesystem::path finalP = ec ? p : canon;
                    if (seenKept.insert(finalP.string()).second) {
                        outKeptFiles.push_back(finalP);
                    }
                }
                continue;
            }
        }
        if (keep) {
            out << line << '\n';
        }
    }
    return out.str();
}

// Parse simple integer constant expressions in `#define` values and `enum` enumerators.
class ConstExprParser
{
public:
    ConstExprParser(std::string_view src, const std::unordered_map<std::string, int64_t>* env)
        : m_src(src)
        , m_env(env)
    {
    }

    bool parse(int64_t& out)
    {
        skipWs();
        if (m_pos >= m_src.size()) {
            return false;
        }
        if (!parseBitOr(out)) {
            return false;
        }
        skipWs();
        return m_pos == m_src.size();
    }

private:
    std::string_view m_src;
    const std::unordered_map<std::string, int64_t>* m_env = nullptr;
    size_t m_pos = 0;

    void skipWs()
    {
        while (m_pos < m_src.size() && std::isspace(static_cast<unsigned char>(m_src[m_pos])) != 0) {
            ++m_pos;
        }
    }

    bool parseBitOr(int64_t& out)
    {
        if (!parseBitXor(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos < m_src.size() && m_src[m_pos] == '|' && (m_pos + 1 >= m_src.size() || m_src[m_pos + 1] != '|')) {
                ++m_pos;
                int64_t rhs = 0;
                if (!parseBitXor(rhs)) {
                    return false;
                }
                out = static_cast<int64_t>(static_cast<uint64_t>(out) | static_cast<uint64_t>(rhs));
            } else {
                break;
            }
        }
        return true;
    }

    bool parseBitXor(int64_t& out)
    {
        if (!parseBitAnd(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos < m_src.size() && m_src[m_pos] == '^') {
                ++m_pos;
                int64_t rhs = 0;
                if (!parseBitAnd(rhs)) {
                    return false;
                }
                out = static_cast<int64_t>(static_cast<uint64_t>(out) ^ static_cast<uint64_t>(rhs));
            } else {
                break;
            }
        }
        return true;
    }

    bool parseBitAnd(int64_t& out)
    {
        if (!parseShift(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos < m_src.size() && m_src[m_pos] == '&' && (m_pos + 1 >= m_src.size() || m_src[m_pos + 1] != '&')) {
                ++m_pos;
                int64_t rhs = 0;
                if (!parseShift(rhs)) {
                    return false;
                }
                out = static_cast<int64_t>(static_cast<uint64_t>(out) & static_cast<uint64_t>(rhs));
            } else {
                break;
            }
        }
        return true;
    }

    bool parseShift(int64_t& out)
    {
        if (!parseAdd(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos + 1 < m_src.size() && m_src[m_pos] == '<' && m_src[m_pos + 1] == '<') {
                m_pos += 2;
                int64_t rhs = 0;
                if (!parseAdd(rhs) || rhs < 0 || rhs >= 64) {
                    return false;
                }
                out = static_cast<int64_t>(static_cast<uint64_t>(out) << static_cast<unsigned>(rhs));
            } else if (m_pos + 1 < m_src.size() && m_src[m_pos] == '>' && m_src[m_pos + 1] == '>') {
                m_pos += 2;
                int64_t rhs = 0;
                if (!parseAdd(rhs) || rhs < 0 || rhs >= 64) {
                    return false;
                }
                out = out >> static_cast<unsigned>(rhs);
            } else {
                break;
            }
        }
        return true;
    }

    bool parseAdd(int64_t& out)
    {
        if (!parseMul(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos < m_src.size() && (m_src[m_pos] == '+' || m_src[m_pos] == '-')) {
                const char op = m_src[m_pos++];
                int64_t rhs = 0;
                if (!parseMul(rhs)) {
                    return false;
                }
                if (op == '+') {
                    out = static_cast<int64_t>(static_cast<uint64_t>(out) + static_cast<uint64_t>(rhs));
                } else {
                    out = static_cast<int64_t>(static_cast<uint64_t>(out) - static_cast<uint64_t>(rhs));
                }
            } else {
                break;
            }
        }
        return true;
    }

    bool parseMul(int64_t& out)
    {
        if (!parseUnary(out)) {
            return false;
        }
        while (true) {
            skipWs();
            if (m_pos < m_src.size() && (m_src[m_pos] == '*' || m_src[m_pos] == '/' || m_src[m_pos] == '%')) {
                const char op = m_src[m_pos++];
                int64_t rhs = 0;
                if (!parseUnary(rhs)) {
                    return false;
                }
                if (op == '*') {
                    out = static_cast<int64_t>(static_cast<uint64_t>(out) * static_cast<uint64_t>(rhs));
                } else if (rhs == 0 || (out == std::numeric_limits<int64_t>::min() && rhs == -1)) {
                    return false;
                } else if (op == '/') {
                    out /= rhs;
                } else {
                    out %= rhs;
                }
            } else {
                break;
            }
        }
        return true;
    }

    bool parseUnary(int64_t& out)
    {
        skipWs();
        if (m_pos >= m_src.size()) {
            return false;
        }
        if (m_src[m_pos] == '+') {
            ++m_pos;
            return parseUnary(out);
        }
        if (m_src[m_pos] == '-') {
            ++m_pos;
            if (!parseUnary(out)) {
                return false;
            }
            out = static_cast<int64_t>(0ULL - static_cast<uint64_t>(out));
            return true;
        }
        if (m_src[m_pos] == '~') {
            ++m_pos;
            if (!parseUnary(out)) {
                return false;
            }
            out = static_cast<int64_t>(~static_cast<uint64_t>(out));
            return true;
        }
        return parsePrimary(out);
    }

    bool parsePrimary(int64_t& out)
    {
        skipWs();
        if (m_pos >= m_src.size()) {
            return false;
        }
        if (m_src[m_pos] == '(') {
            const size_t saved = m_pos++;
            // Check for simple C cast `(uint32_t)expr` or `(int)expr`.
            skipWs();
            size_t scan = m_pos;
            while (scan < m_src.size()
                   && (std::isalnum(static_cast<unsigned char>(m_src[scan])) != 0 || m_src[scan] == '_'
                       || m_src[scan] == ' ')) {
                ++scan;
            }
            if (scan < m_src.size() && m_src[scan] == ')') {
                const std::string_view inside = m_src.substr(m_pos, scan - m_pos);
                bool looksLikeType = inside.find("int") != std::string_view::npos
                    || inside.find("char") != std::string_view::npos || inside.find("short") != std::string_view::npos
                    || inside.find("long") != std::string_view::npos || inside.find("size_t") != std::string_view::npos
                    || inside.find("unsigned") != std::string_view::npos
                    || inside.find("signed") != std::string_view::npos;
                if (looksLikeType) {
                    m_pos = scan + 1;
                    return parseUnary(out);
                }
            }
            m_pos = saved + 1;
            if (!parseBitOr(out)) {
                return false;
            }
            skipWs();
            if (m_pos >= m_src.size() || m_src[m_pos] != ')') {
                return false;
            }
            ++m_pos;
            return true;
        }
        if (std::isdigit(static_cast<unsigned char>(m_src[m_pos])) != 0) {
            const size_t start = m_pos;
            int base = 10;
            if (m_src[m_pos] == '0' && m_pos + 1 < m_src.size()) {
                const char n = m_src[m_pos + 1];
                if (n == 'x' || n == 'X') {
                    base = 16;
                    m_pos += 2;
                } else if (n == 'b' || n == 'B') {
                    base = 2;
                    m_pos += 2;
                } else if (n >= '0' && n <= '7') {
                    base = 8;
                    m_pos += 1;
                }
            }
            const size_t dStart = m_pos;
            while (m_pos < m_src.size()) {
                const char c = m_src[m_pos];
                const bool ok = (base == 16) ? (std::isxdigit(static_cast<unsigned char>(c)) != 0)
                                             : (base == 2 ? (c == '0' || c == '1') : (c >= '0' && c <= '9'));
                if (!ok) {
                    break;
                }
                ++m_pos;
            }
            if (m_pos == dStart && base != 10) {
                return false;
            }
            const std::string_view digits =
                (base == 10) ? m_src.substr(start, m_pos - start) : m_src.substr(dStart, m_pos - dStart);
            uint64_t val = 0;
            const auto [ptr, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), val, base);
            if (ec != std::errc{} || ptr != digits.data() + digits.size()) {
                return false;
            }
            // Consume integer suffixes (`u`, `U`, `l`, `L`).
            while (m_pos < m_src.size()
                   && (m_src[m_pos] == 'u' || m_src[m_pos] == 'U' || m_src[m_pos] == 'l' || m_src[m_pos] == 'L')) {
                ++m_pos;
            }
            out = static_cast<int64_t>(val);
            return true;
        }
        if (std::isalpha(static_cast<unsigned char>(m_src[m_pos])) != 0 || m_src[m_pos] == '_') {
            const size_t start = m_pos;
            while (m_pos < m_src.size()
                   && (std::isalnum(static_cast<unsigned char>(m_src[m_pos])) != 0 || m_src[m_pos] == '_')) {
                ++m_pos;
            }
            const std::string ident(m_src.substr(start, m_pos - start));
            if (m_env) {
                if (const auto it = m_env->find(ident); it != m_env->end()) {
                    out = it->second;
                    return true;
                }
            }
            return false;
        }
        return false;
    }
};

bool unquoteCStrLiteral(std::string_view s, std::string& out)
{
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
        s.remove_suffix(1);
    }
    if (s.size() < 2 || s.front() != '"' || s.back() != '"') {
        return false;
    }
    out.clear();
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        if (s[i] == '\\' && i + 2 < s.size()) {
            const char n = s[++i];
            switch (n) {
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '"':
                out.push_back('"');
                break;
            default:
                out.push_back(n);
                break;
            }
        } else if (s[i] == '"') {
            return false;
        } else {
            out.push_back(s[i]);
        }
    }
    return true;
}

void parseMacrosFromDump(const std::string& dumpOut, const std::unordered_set<std::string>& authoredNames,
                         std::vector<CMacroConst>& outMacros)
{
    std::istringstream in(dumpOut);
    std::string line;
    std::unordered_map<std::string, int64_t> env;
    std::vector<std::pair<std::string, std::string>> rawDefs;

    while (std::getline(in, line)) {
        if (!line.starts_with("#define ")) {
            continue;
        }
        size_t pos = 8;
        const size_t nameStart = pos;
        while (pos < line.size() && (std::isalnum(static_cast<unsigned char>(line[pos])) != 0 || line[pos] == '_')) {
            ++pos;
        }
        if (pos == nameStart) {
            continue;
        }
        // Skip function-like macros.
        if (pos < line.size() && line[pos] == '(') {
            continue;
        }
        std::string name = line.substr(nameStart, pos - nameStart);
        if (!authoredNames.empty() && !authoredNames.contains(name)) {
            continue;
        }
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
            ++pos;
        }
        if (pos >= line.size()) {
            continue;
        }
        std::string val = line.substr(pos);
        while (!val.empty() && std::isspace(static_cast<unsigned char>(val.back())) != 0) {
            val.pop_back();
        }
        rawDefs.emplace_back(std::move(name), std::move(val));
    }

    for (const auto& [name, val] : rawDefs) {
        std::string strVal;
        if (unquoteCStrLiteral(val, strVal)) {
            CMacroConst mc;
            mc.name = name;
            mc.kind = CMacroConst::Kind::String;
            mc.strVal = std::move(strVal);
            outMacros.push_back(std::move(mc));
            continue;
        }
        int64_t iv = 0;
        ConstExprParser cep(val, &env);
        if (cep.parse(iv)) {
            env[name] = iv;
            CMacroConst mc;
            mc.name = name;
            bool hasUnsignedSuffix = false;
            size_t tail = val.size();
            while (tail > 0 && (val[tail - 1] == ')' || std::isspace(static_cast<unsigned char>(val[tail - 1])) != 0)) {
                --tail;
            }
            while (tail > 0) {
                const char ch = val[tail - 1];
                if (ch == 'u' || ch == 'U') {
                    hasUnsignedSuffix = true;
                    --tail;
                } else if (ch == 'l' || ch == 'L') {
                    --tail;
                } else {
                    break;
                }
            }
            if (hasUnsignedSuffix) {
                mc.kind = CMacroConst::Kind::UInt;
                mc.uintVal = static_cast<uint64_t>(iv);
            } else {
                mc.kind = CMacroConst::Kind::Int;
                mc.intVal = iv;
            }
            outMacros.push_back(std::move(mc));
        }
    }
}

// Lightweight C/C++ token stream for header declaration indexing.
enum class CTokKind : uint8_t {
    Eof = 0,
    Ident,
    Number,
    String,
    Char,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Semi,
    Comma,
    Colon,
    ColonColon,
    Star,
    Amp,
    Eq,
    Tilde,
    Ellipsis,
    Other,
};

struct CTok
{
    CTokKind kind = CTokKind::Eof;
    std::string text;
};

std::vector<CTok> lexHeaderText(std::string_view src)
{
    std::vector<CTok> toks;
    size_t i = 0;
    const size_t n = src.size();
    while (i < n) {
        const char c = src[i];
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
                ++i;
            }
            i = std::min(n, i + 2);
            continue;
        }
        if (c == '#') {
            while (i < n && src[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (c == '"') {
            const size_t start = i++;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                } else if (src[i] == '"') {
                    ++i;
                    break;
                } else {
                    ++i;
                }
            }
            toks.push_back(CTok{CTokKind::String, std::string(src.substr(start, i - start))});
            continue;
        }
        if (c == '\'') {
            const size_t start = i++;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                } else if (src[i] == '\'') {
                    ++i;
                    break;
                } else {
                    ++i;
                }
            }
            toks.push_back(CTok{CTokKind::Char, std::string(src.substr(start, i - start))});
            continue;
        }
        if (std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_') {
            const size_t start = i++;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) != 0 || src[i] == '_')) {
                ++i;
            }
            toks.push_back(CTok{CTokKind::Ident, std::string(src.substr(start, i - start))});
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            const size_t start = i++;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) != 0 || src[i] == '_' || src[i] == '.')) {
                ++i;
            }
            toks.push_back(CTok{CTokKind::Number, std::string(src.substr(start, i - start))});
            continue;
        }
        if (c == ':' && i + 1 < n && src[i + 1] == ':') {
            toks.push_back(CTok{CTokKind::ColonColon, "::"});
            i += 2;
            continue;
        }
        if (c == '.' && i + 2 < n && src[i + 1] == '.' && src[i + 2] == '.') {
            toks.push_back(CTok{CTokKind::Ellipsis, "..."});
            i += 3;
            continue;
        }
        CTokKind k = CTokKind::Other;
        switch (c) {
        case '{':
            k = CTokKind::LBrace;
            break;
        case '}':
            k = CTokKind::RBrace;
            break;
        case '(':
            k = CTokKind::LParen;
            break;
        case ')':
            k = CTokKind::RParen;
            break;
        case '[':
            k = CTokKind::LBracket;
            break;
        case ']':
            k = CTokKind::RBracket;
            break;
        case '<':
            k = CTokKind::LAngle;
            break;
        case '>':
            k = CTokKind::RAngle;
            break;
        case ';':
            k = CTokKind::Semi;
            break;
        case ',':
            k = CTokKind::Comma;
            break;
        case ':':
            k = CTokKind::Colon;
            break;
        case '*':
            k = CTokKind::Star;
            break;
        case '&':
            k = CTokKind::Amp;
            break;
        case '=':
            k = CTokKind::Eq;
            break;
        case '~':
            k = CTokKind::Tilde;
            break;
        default:
            break;
        }
        toks.push_back(CTok{k, std::string(1, c)});
        ++i;
    }
    toks.push_back(CTok{CTokKind::Eof, {}});
    return toks;
}

class HeaderParser
{
public:
    HeaderParser(const std::vector<CTok>& toks, CIndexLang lang, CIndex& out)
        : m_toks(toks)
        , m_lang(lang)
        , m_out(out)
    {
    }

    void parseAll()
    {
        parseDeclList(false);
        finalizeTriviality();
    }

private:
    const std::vector<CTok>& m_toks;
    CIndexLang m_lang;
    CIndex& m_out;
    size_t m_pos = 0;
    std::vector<std::string> m_nsStack;
    std::unordered_map<std::string, int64_t> m_enumEnv;

    const CTok& peek(size_t delta = 0) const
    {
        const size_t idx = m_pos + delta;
        if (idx >= m_toks.size()) {
            return m_toks.back();
        }
        return m_toks[idx];
    }

    bool atEof() const
    {
        return peek().kind == CTokKind::Eof;
    }

    const CTok& advance()
    {
        const CTok& cur = peek();
        if (!atEof()) {
            ++m_pos;
        }
        return cur;
    }

    bool check(CTokKind k, size_t delta = 0) const
    {
        return peek(delta).kind == k;
    }

    bool checkWord(std::string_view w, size_t delta = 0) const
    {
        const auto& t = peek(delta);
        return t.kind == CTokKind::Ident && t.text == w;
    }

    bool match(CTokKind k)
    {
        if (check(k)) {
            advance();
            return true;
        }
        return false;
    }

    bool matchWord(std::string_view w)
    {
        if (checkWord(w)) {
            advance();
            return true;
        }
        return false;
    }

    std::string currentNs() const
    {
        std::string out;
        for (size_t i = 0; i < m_nsStack.size(); ++i) {
            if (i > 0) {
                out += "::";
            }
            out += m_nsStack[i];
        }
        return out;
    }

    void skipBalanced(CTokKind openK, CTokKind closeK)
    {
        if (!match(openK)) {
            return;
        }
        uint32_t depth = 1;
        while (!atEof() && depth > 0) {
            if (check(openK)) {
                ++depth;
            } else if (check(closeK)) {
                --depth;
            }
            advance();
        }
    }

    void skipToSemiOrRBrace()
    {
        uint32_t brace = 0;
        while (!atEof()) {
            if (check(CTokKind::LBrace)) {
                ++brace;
                advance();
            } else if (check(CTokKind::RBrace)) {
                if (brace == 0) {
                    return;
                }
                --brace;
                advance();
                if (brace == 0) {
                    match(CTokKind::Semi);
                    return;
                }
            } else if (check(CTokKind::Semi) && brace == 0) {
                advance();
                return;
            } else {
                advance();
            }
        }
    }

    void skipAttributesAndQualifiers(bool& isVirtual, bool& isStatic)
    {
        while (!atEof()) {
            if (checkWord("__attribute__") || checkWord("__declspec")) {
                advance();
                if (check(CTokKind::LParen)) {
                    skipBalanced(CTokKind::LParen, CTokKind::RParen);
                }
            } else if (check(CTokKind::LBracket) && check(CTokKind::LBracket, 1)) {
                advance();
                advance();
                while (!atEof() && !(check(CTokKind::RBracket) && check(CTokKind::RBracket, 1))) {
                    advance();
                }
                match(CTokKind::RBracket);
                match(CTokKind::RBracket);
            } else if (matchWord("virtual")) {
                isVirtual = true;
            } else if (matchWord("static")) {
                isStatic = true;
            } else if (matchWord("inline") || matchWord("__inline") || matchWord("__inline__") || matchWord("extern")
                       || matchWord("explicit") || matchWord("constexpr") || matchWord("__extension__")
                       || matchWord("friend") || matchWord("register")) {
                continue;
            } else {
                break;
            }
        }
    }

    void parseDeclList(bool stopAtRBrace)
    {
        while (!atEof()) {
            if (stopAtRBrace && check(CTokKind::RBrace)) {
                break;
            }
            if (match(CTokKind::Semi)) {
                continue;
            }
            const size_t before = m_pos;
            parseTopDecl();
            if (m_pos == before && !atEof()) {
                advance();
            }
        }
    }

    void parseTopDecl()
    {
        // `extern "C" { ... }` or `extern "C" <decl>`
        if (checkWord("extern") && check(CTokKind::String, 1)) {
            advance();
            advance();
            if (match(CTokKind::LBrace)) {
                parseDeclList(true);
                match(CTokKind::RBrace);
            } else {
                parseTopDecl();
            }
            return;
        }

        // `namespace foo { ... }`
        if (m_lang == CIndexLang::Cpp && matchWord("namespace")) {
            std::vector<std::string> pushed;
            while (check(CTokKind::Ident)) {
                pushed.push_back(advance().text);
                if (!match(CTokKind::ColonColon)) {
                    break;
                }
            }
            if (match(CTokKind::LBrace)) {
                for (const auto& ns : pushed) {
                    m_nsStack.push_back(ns);
                }
                parseDeclList(true);
                match(CTokKind::RBrace);
                for (size_t i = 0; i < pushed.size(); ++i) {
                    m_nsStack.pop_back();
                }
            } else {
                skipToSemiOrRBrace();
            }
            return;
        }

        // Skip `template <...>` and `using ...;` cleanly.
        if (m_lang == CIndexLang::Cpp && matchWord("template")) {
            if (check(CTokKind::LAngle)) {
                skipBalanced(CTokKind::LAngle, CTokKind::RAngle);
            }
            skipToSemiOrRBrace();
            return;
        }
        if (m_lang == CIndexLang::Cpp && (checkWord("using") || checkWord("static_assert"))) {
            skipToSemiOrRBrace();
            return;
        }

        if (matchWord("typedef")) {
            parseTypedef();
            return;
        }

        if (checkWord("struct") || checkWord("union") || (m_lang == CIndexLang::Cpp && checkWord("class"))) {
            // Could be a record declaration (`struct Foo { ... };` / `struct Foo;`) or a function returning
            // `struct Foo fn(...)`! Disambiguate with lookahead.
            const size_t saved = m_pos;
            const bool isUnion = checkWord("union");
            const bool isClass = checkWord("class");
            advance();
            std::string tagName;
            if (check(CTokKind::Ident)) {
                tagName = advance().text;
            }
            if (check(CTokKind::LBrace) || check(CTokKind::Colon) || check(CTokKind::Semi)) {
                m_pos = saved;
                parseRecordDecl(false, isUnion, isClass);
                return;
            }
            m_pos = saved;
        }

        if (checkWord("enum")) {
            const size_t saved = m_pos;
            advance();
            matchWord("class");
            matchWord("struct");
            if (check(CTokKind::Ident)) {
                advance();
            }
            if (check(CTokKind::LBrace) || check(CTokKind::Colon) || check(CTokKind::Semi)) {
                m_pos = saved;
                parseEnumDecl(false);
                return;
            }
            m_pos = saved;
        }

        parseFunctionOrVarDecl();
    }

    void upsertRecord(CRecordDecl rec)
    {
        for (auto& existing : m_out.records) {
            if (existing.name == rec.name && existing.cppNamespace == rec.cppNamespace) {
                if (existing.isOpaque && !rec.isOpaque) {
                    const bool wasTypedef = existing.isTypedef;
                    existing = std::move(rec);
                    existing.isTypedef = existing.isTypedef || wasTypedef;
                } else if (rec.isTypedef) {
                    existing.isTypedef = true;
                }
                return;
            }
        }
        m_out.records.push_back(std::move(rec));
    }

    void parseTypedef()
    {
        if (checkWord("struct") || checkWord("union") || (m_lang == CIndexLang::Cpp && checkWord("class"))) {
            const bool isUnion = checkWord("union");
            const bool isClass = checkWord("class");
            advance();
            std::string tagName;
            if (check(CTokKind::Ident)) {
                tagName = advance().text;
            }
            if (check(CTokKind::LBrace)) {
                CRecordDecl rec = parseRecordBody(tagName, isUnion, isClass);
                std::string alias;
                if (check(CTokKind::Ident)) {
                    alias = advance().text;
                }
                match(CTokKind::Semi);
                if (!alias.empty()) {
                    rec.name = alias;
                    rec.isTypedef = true;
                    upsertRecord(std::move(rec));
                } else if (!tagName.empty()) {
                    upsertRecord(std::move(rec));
                }
                return;
            }
            // `typedef struct Foo Foo;` or `typedef struct Foo* FooPtr;`
            uint8_t ptrDepth = 0;
            while (match(CTokKind::Star)) {
                ++ptrDepth;
            }
            std::string alias;
            if (check(CTokKind::Ident)) {
                alias = advance().text;
            }
            skipToSemiOrRBrace();
            if (!tagName.empty()) {
                CRecordDecl opaque;
                opaque.name = tagName;
                opaque.cppNamespace = currentNs();
                opaque.isUnion = isUnion;
                opaque.isClass = isClass;
                opaque.isOpaque = true;
                opaque.isTypedef = (ptrDepth == 0 && alias == tagName);
                upsertRecord(std::move(opaque));
                if (!alias.empty() && !(ptrDepth == 0 && alias == tagName)) {
                    CTypeRef target;
                    target.kind = CTypeRef::Kind::Named;
                    target.name = tagName;
                    target.pointerDepth = ptrDepth;
                    m_out.typedefs.push_back(CTypedefDecl{alias, std::move(target)});
                }
            }
            return;
        }

        if (checkWord("enum")) {
            advance();
            std::string tagName;
            if (check(CTokKind::Ident)) {
                tagName = advance().text;
            }
            if (check(CTokKind::LBrace)) {
                CEnumDecl en = parseEnumBody(tagName, false, {});
                std::string alias;
                if (check(CTokKind::Ident)) {
                    alias = advance().text;
                }
                match(CTokKind::Semi);
                if (!alias.empty()) {
                    en.name = alias;
                    en.isTypedef = true;
                }
                if (!en.name.empty()) {
                    m_out.enums.push_back(std::move(en));
                }
                return;
            }
            skipToSemiOrRBrace();
            return;
        }

        CTypeRef baseTy;
        if (!parseTypeRef(baseTy)) {
            skipToSemiOrRBrace();
            return;
        }
        // Skip function pointer typedefs `typedef void (*cb)(...);` safely.
        if (check(CTokKind::LParen)) {
            skipToSemiOrRBrace();
            return;
        }
        if (check(CTokKind::Ident)) {
            const std::string alias = advance().text;
            skipToSemiOrRBrace();
            m_out.typedefs.push_back(CTypedefDecl{alias, std::move(baseTy)});
        } else {
            skipToSemiOrRBrace();
        }
    }

    void parseRecordDecl(bool fromTypedef, bool isUnion, bool isClass)
    {
        advance(); // struct / union / class
        std::string name;
        if (check(CTokKind::Ident)) {
            name = advance().text;
        }
        bool hasBase = false;
        if (m_lang == CIndexLang::Cpp && match(CTokKind::Colon)) {
            hasBase = true;
            while (!atEof() && !check(CTokKind::LBrace) && !check(CTokKind::Semi)) {
                advance();
            }
        }
        if (match(CTokKind::Semi)) {
            if (!name.empty()) {
                CRecordDecl rec;
                rec.name = name;
                rec.cppNamespace = currentNs();
                rec.isUnion = isUnion;
                rec.isClass = isClass;
                rec.isTypedef = fromTypedef;
                rec.isOpaque = true;
                upsertRecord(std::move(rec));
            }
            return;
        }
        if (check(CTokKind::LBrace)) {
            CRecordDecl rec = parseRecordBody(name, isUnion, isClass);
            rec.hasVirtualOrBase = rec.hasVirtualOrBase || hasBase;
            rec.isTypedef = fromTypedef;
            match(CTokKind::Semi);
            if (!rec.name.empty()) {
                upsertRecord(std::move(rec));
            }
            return;
        }
        skipToSemiOrRBrace();
    }

    CRecordDecl parseRecordBody(const std::string& name, bool isUnion, bool isClass)
    {
        CRecordDecl rec;
        rec.name = name;
        rec.cppNamespace = currentNs();
        rec.isUnion = isUnion;
        rec.isClass = isClass;
        rec.isOpaque = false;

        match(CTokKind::LBrace);
        bool isPublic = !isClass;

        while (!atEof() && !check(CTokKind::RBrace)) {
            if (match(CTokKind::Semi)) {
                continue;
            }
            if (m_lang == CIndexLang::Cpp) {
                if (checkWord("public") && check(CTokKind::Colon, 1)) {
                    advance();
                    advance();
                    isPublic = true;
                    continue;
                }
                if ((checkWord("private") || checkWord("protected")) && check(CTokKind::Colon, 1)) {
                    advance();
                    advance();
                    isPublic = false;
                    continue;
                }
            }

            const size_t before = m_pos;
            bool isVirtual = false;
            bool isStatic = false;
            skipAttributesAndQualifiers(isVirtual, isStatic);
            if (isVirtual) {
                rec.hasVirtualOrBase = true;
            }

            // Destructor `~Name()`
            if (m_lang == CIndexLang::Cpp && check(CTokKind::Tilde)) {
                advance();
                std::string dtorName = name;
                if (check(CTokKind::Ident)) {
                    dtorName = advance().text;
                }
                rec.hasExplicitDtor = true;
                CFuncDecl dtor;
                dtor.name = dtorName.empty() ? name : dtorName;
                dtor.cppOwner = name;
                dtor.cppNamespace = rec.cppNamespace;
                dtor.isCppMethod = true;
                dtor.isCppDtor = true;
                if (check(CTokKind::LParen)) {
                    skipBalanced(CTokKind::LParen, CTokKind::RParen);
                }
                while (matchWord("noexcept") || matchWord("override") || matchWord("final") || matchWord("default")
                       || matchWord("delete")) {
                    if (m_toks[m_pos - 1].text == "noexcept") {
                        dtor.isNoexcept = true;
                    }
                    if (check(CTokKind::LParen)) {
                        skipBalanced(CTokKind::LParen, CTokKind::RParen);
                    }
                }
                if (match(CTokKind::Eq)) {
                    if (checkWord("delete")) {
                        dtor.isDeleted = true;
                    }
                    advance();
                }
                if (check(CTokKind::LBrace)) {
                    skipBalanced(CTokKind::LBrace, CTokKind::RBrace);
                } else {
                    match(CTokKind::Semi);
                }
                if (isPublic && !dtor.name.empty()) {
                    rec.methods.push_back(std::move(dtor));
                }
                continue;
            }

            // Constructor `Name(...)`
            if (m_lang == CIndexLang::Cpp && !name.empty() && checkWord(name) && check(CTokKind::LParen, 1)) {
                advance();
                CFuncDecl ctor;
                ctor.name = name;
                ctor.cppOwner = name;
                ctor.cppNamespace = rec.cppNamespace;
                ctor.isCppCtor = true;
                parseParamList(ctor);
                while (matchWord("noexcept") || matchWord("const")) {
                    if (check(CTokKind::LParen)) {
                        skipBalanced(CTokKind::LParen, CTokKind::RParen);
                    }
                }
                if (match(CTokKind::Colon)) {
                    // Member initializer list until `{`.
                    while (!atEof() && !check(CTokKind::LBrace) && !check(CTokKind::Semi)) {
                        if (check(CTokKind::LParen)) {
                            skipBalanced(CTokKind::LParen, CTokKind::RParen);
                        } else if (check(CTokKind::LBrace)) {
                            break;
                        } else {
                            advance();
                        }
                    }
                }
                if (match(CTokKind::Eq)) {
                    const bool isDeleted = checkWord("delete");
                    advance();
                    match(CTokKind::Semi);
                    if (isDeleted) {
                        ctor.isDeleted = true;
                        if (ctor.params.empty()) {
                            rec.hasDeletedDefaultCtor = true;
                        }
                    }
                } else if (check(CTokKind::LBrace)) {
                    skipBalanced(CTokKind::LBrace, CTokKind::RBrace);
                } else {
                    match(CTokKind::Semi);
                }
                if (isPublic) {
                    rec.ctors.push_back(std::move(ctor));
                } else if (!ctor.isDeleted) {
                    rec.hasNonPublicCtor = true;
                }
                continue;
            }

            // Skip nested `using`/`typedef`/`static_assert` inside class bodies.
            if (checkWord("using") || checkWord("typedef") || checkWord("static_assert") || checkWord("template")) {
                skipToSemiOrRBrace();
                continue;
            }

            CTypeRef memberTy;
            if (!parseTypeRef(memberTy)) {
                skipToSemiOrRBrace();
                if (m_pos == before && !atEof()) {
                    advance();
                }
                continue;
            }

            if (check(CTokKind::Ident) && check(CTokKind::LParen, 1)) {
                // Member method
                CFuncDecl meth;
                meth.name = advance().text;
                meth.cppOwner = name;
                meth.cppNamespace = rec.cppNamespace;
                meth.isCppMethod = true;
                meth.isStaticMethod = isStatic;
                meth.returnType = std::move(memberTy);
                parseParamList(meth);
                while (!atEof()) {
                    if (matchWord("const")) {
                        meth.isCppConstMethod = true;
                    } else if (matchWord("noexcept")) {
                        meth.isNoexcept = true;
                        if (check(CTokKind::LParen)) {
                            skipBalanced(CTokKind::LParen, CTokKind::RParen);
                        }
                    } else if (matchWord("override") || matchWord("final")) {
                        continue;
                    } else {
                        break;
                    }
                }
                if (match(CTokKind::Eq)) {
                    if (checkWord("delete")) {
                        meth.isDeleted = true;
                    }
                    advance();
                    match(CTokKind::Semi);
                } else if (check(CTokKind::LBrace)) {
                    skipBalanced(CTokKind::LBrace, CTokKind::RBrace);
                } else {
                    match(CTokKind::Semi);
                }
                if (isPublic && !meth.name.starts_with("operator")) {
                    rec.methods.push_back(std::move(meth));
                }
                continue;
            }

            // Data field(s): `T a, b[4];` or `int *a, b;` / `int a, *b;`
            CTypeRef baseMemberTy = memberTy;
            baseMemberTy.pointerDepth = 0;
            bool firstDeclarator = true;
            while (true) {
                CTypeRef curDeclTy = firstDeclarator ? memberTy : baseMemberTy;
                if (!firstDeclarator) {
                    while (match(CTokKind::Star)) {
                        ++curDeclTy.pointerDepth;
                    }
                }
                firstDeclarator = false;
                if (!check(CTokKind::Ident)) {
                    break;
                }
                CFieldDecl fd;
                fd.name = advance().text;
                fd.type = std::move(curDeclTy);
                fd.isPublic = isPublic;
                if (match(CTokKind::LBracket)) {
                    std::string exprStr;
                    while (!atEof() && !check(CTokKind::RBracket)) {
                        exprStr += advance().text;
                    }
                    match(CTokKind::RBracket);
                    int64_t lenVal = 0;
                    ConstExprParser cep(exprStr, &m_enumEnv);
                    if (cep.parse(lenVal) && lenVal > 0) {
                        fd.type.isArray = true;
                        fd.type.arrayLen = static_cast<uint64_t>(lenVal);
                    }
                }
                if (match(CTokKind::Eq)) {
                    while (!atEof() && !check(CTokKind::Comma) && !check(CTokKind::Semi) && !check(CTokKind::RBrace)) {
                        if (check(CTokKind::LBrace)) {
                            skipBalanced(CTokKind::LBrace, CTokKind::RBrace);
                        } else if (check(CTokKind::LParen)) {
                            skipBalanced(CTokKind::LParen, CTokKind::RParen);
                        } else {
                            advance();
                        }
                    }
                }
                if (!isStatic) {
                    if (!isPublic) {
                        rec.hasNonPublicFields = true;
                    }
                    rec.fields.push_back(std::move(fd));
                }
                if (!match(CTokKind::Comma)) {
                    break;
                }
            }
            match(CTokKind::Semi);
            if (m_pos == before && !atEof()) {
                advance();
            }
        }
        match(CTokKind::RBrace);
        return rec;
    }

    void parseEnumDecl(bool fromTypedef)
    {
        advance(); // enum
        bool isScoped = false;
        if (m_lang == CIndexLang::Cpp && (matchWord("class") || matchWord("struct"))) {
            isScoped = true;
        }
        std::string name;
        if (check(CTokKind::Ident)) {
            name = advance().text;
        }
        std::string underlying;
        if (match(CTokKind::Colon)) {
            CTypeRef ut;
            if (parseTypeRef(ut)) {
                underlying = ut.name;
            }
        }
        if (match(CTokKind::Semi)) {
            return;
        }
        if (check(CTokKind::LBrace)) {
            CEnumDecl en = parseEnumBody(name, isScoped, underlying);
            en.isTypedef = fromTypedef;
            match(CTokKind::Semi);
            if (!en.name.empty()) {
                m_out.enums.push_back(std::move(en));
            }
            return;
        }
        skipToSemiOrRBrace();
    }

    CEnumDecl parseEnumBody(const std::string& name, bool isScoped, const std::string& underlying)
    {
        CEnumDecl en;
        en.name = name;
        en.cppNamespace = currentNs();
        en.underlyingType = underlying;
        en.isScopedCpp = isScoped;

        match(CTokKind::LBrace);
        int64_t nextVal = 0;
        while (!atEof() && !check(CTokKind::RBrace)) {
            if (!check(CTokKind::Ident)) {
                advance();
                continue;
            }
            const std::string vName = advance().text;
            int64_t val = nextVal;
            if (match(CTokKind::Eq)) {
                std::string exprStr;
                uint32_t paren = 0;
                while (!atEof()) {
                    if (check(CTokKind::LParen)) {
                        ++paren;
                    } else if (check(CTokKind::RParen) && paren > 0) {
                        --paren;
                    } else if (paren == 0 && (check(CTokKind::Comma) || check(CTokKind::RBrace))) {
                        break;
                    }
                    exprStr += advance().text;
                    exprStr.push_back(' ');
                }
                int64_t parsed = 0;
                ConstExprParser cep(exprStr, &m_enumEnv);
                if (cep.parse(parsed)) {
                    val = parsed;
                }
            }
            en.values.push_back(CEnumValue{vName, val});
            m_enumEnv[vName] = val;
            nextVal = val + 1;
            match(CTokKind::Comma);
        }
        match(CTokKind::RBrace);
        return en;
    }

    void parseFunctionOrVarDecl()
    {
        bool isVirtual = false;
        bool isStatic = false;
        skipAttributesAndQualifiers(isVirtual, isStatic);
        (void)isVirtual;
        (void)isStatic;

        CTypeRef retTy;
        if (!parseTypeRef(retTy)) {
            skipToSemiOrRBrace();
            return;
        }
        if (!check(CTokKind::Ident)) {
            skipToSemiOrRBrace();
            return;
        }
        std::string fnName = advance().text;
        // Skip out-of-line C++ method definitions `Foo::bar(...) { ... }` (already indexed on class).
        if (match(CTokKind::ColonColon)) {
            skipToSemiOrRBrace();
            return;
        }
        if (!check(CTokKind::LParen)) {
            skipToSemiOrRBrace();
            return;
        }

        CFuncDecl fn;
        fn.name = std::move(fnName);
        fn.cppNamespace = currentNs();
        fn.returnType = std::move(retTy);
        parseParamList(fn);
        while (!atEof()) {
            if (matchWord("noexcept")) {
                fn.isNoexcept = true;
                if (check(CTokKind::LParen)) {
                    skipBalanced(CTokKind::LParen, CTokKind::RParen);
                }
            } else if (checkWord("__attribute__")) {
                advance();
                if (check(CTokKind::LParen)) {
                    skipBalanced(CTokKind::LParen, CTokKind::RParen);
                }
            } else {
                break;
            }
        }
        if (check(CTokKind::LBrace)) {
            skipBalanced(CTokKind::LBrace, CTokKind::RBrace);
        } else {
            match(CTokKind::Semi);
        }

        if (!fn.name.starts_with("__") && !fn.name.starts_with("operator")) {
            // Avoid duplicate declarations of the same function symbol.
            bool dup = false;
            for (const auto& existing : m_out.functions) {
                if (existing.name == fn.name && existing.cppNamespace == fn.cppNamespace
                    && existing.params.size() == fn.params.size()) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                m_out.functions.push_back(std::move(fn));
            }
        }
    }

    void parseParamList(CFuncDecl& fn)
    {
        match(CTokKind::LParen);
        if (check(CTokKind::RParen)) {
            advance();
            return;
        }
        if (checkWord("void") && check(CTokKind::RParen, 1)) {
            advance();
            advance();
            return;
        }
        uint32_t anonIdx = 0;
        while (!atEof() && !check(CTokKind::RParen)) {
            if (match(CTokKind::Ellipsis)) {
                fn.isVariadic = true;
                match(CTokKind::Comma);
                break;
            }
            CTypeRef pty;
            if (!parseTypeRef(pty)) {
                while (!atEof() && !check(CTokKind::Comma) && !check(CTokKind::RParen)) {
                    advance();
                }
                match(CTokKind::Comma);
                continue;
            }
            std::string pName;
            if (check(CTokKind::Ident)) {
                pName = advance().text;
            } else {
                pName = "arg" + std::to_string(anonIdx);
            }
            ++anonIdx;
            if (match(CTokKind::LBracket)) {
                // C array parameter decays to pointer.
                while (!atEof() && !check(CTokKind::RBracket)) {
                    advance();
                }
                match(CTokKind::RBracket);
                ++pty.pointerDepth;
            }
            if (match(CTokKind::Eq)) {
                // Default argument value in C++.
                uint32_t paren = 0;
                while (!atEof()) {
                    if (check(CTokKind::LParen)) {
                        ++paren;
                    } else if (check(CTokKind::RParen)) {
                        if (paren == 0) {
                            break;
                        }
                        --paren;
                    } else if (paren == 0 && check(CTokKind::Comma)) {
                        break;
                    }
                    advance();
                }
            }
            fn.params.push_back(CParamDecl{std::move(pName), std::move(pty)});
            if (!match(CTokKind::Comma)) {
                break;
            }
        }
        match(CTokKind::RParen);
    }

    bool parseTypeRef(CTypeRef& out)
    {
        out = CTypeRef{};
        bool isConst = false;
        bool isUnsigned = false;
        bool isSigned = false;
        bool isShort = false;
        int longCount = 0;
        bool sawIntKw = false;
        bool sawBase = false;
        std::string named;

        while (!atEof()) {
            if (matchWord("const")) {
                isConst = true;
            } else if (matchWord("volatile") || matchWord("restrict") || matchWord("__restrict")
                       || matchWord("__restrict__") || matchWord("struct") || matchWord("union") || matchWord("enum")
                       || matchWord("class")) {
                continue;
            } else if (matchWord("unsigned")) {
                isUnsigned = true;
                sawIntKw = true;
                sawBase = true;
            } else if (matchWord("signed")) {
                isSigned = true;
                sawIntKw = true;
                sawBase = true;
            } else if (matchWord("short")) {
                isShort = true;
                sawIntKw = true;
                sawBase = true;
            } else if (matchWord("long")) {
                ++longCount;
                sawIntKw = true;
                sawBase = true;
            } else if (matchWord("int")) {
                sawIntKw = true;
                sawBase = true;
            } else if (matchWord("char")) {
                if (isUnsigned) {
                    out.kind = CTypeRef::Kind::U8;
                } else {
                    out.kind = CTypeRef::Kind::I8;
                    out.isPlainChar = !isSigned;
                }
                sawBase = true;
                break;
            } else if (matchWord("void")) {
                out.kind = CTypeRef::Kind::Void;
                sawBase = true;
                break;
            } else if (matchWord("bool") || matchWord("_Bool")) {
                out.kind = CTypeRef::Kind::Bool;
                sawBase = true;
                break;
            } else if (matchWord("float")) {
                out.kind = CTypeRef::Kind::F32;
                sawBase = true;
                break;
            } else if (matchWord("double")) {
                out.kind = CTypeRef::Kind::F64;
                sawBase = true;
                break;
            } else if (!sawBase && check(CTokKind::Ident)) {
                // Qualified or simple type identifier (e.g. `int32_t`, `std::size_t`, `std::span<const float>`,
                // `MyVec2`).
                named = advance().text;
                while (match(CTokKind::ColonColon)) {
                    named += "::";
                    if (check(CTokKind::Ident)) {
                        named += advance().text;
                    }
                }
                if (check(CTokKind::LAngle)) {
                    // Template arguments (handle `std::span<T>` and `std::vector<T>`).
                    if (named == "std::span" || named == "span") {
                        advance(); // '<'
                        CTypeRef elemTy;
                        if (parseTypeRef(elemTy)) {
                            out = elemTy;
                            out.isStdSpan = true;
                            out.isSpanConst = elemTy.isConst;
                        }
                        while (!atEof() && !check(CTokKind::RAngle)) {
                            advance();
                        }
                        match(CTokKind::RAngle);
                        sawBase = true;
                        break;
                    }
                    // Other templates (e.g. `std::vector<int>`) -> keep as opaque Named so class is non-trivial!
                    std::string tmpl = named + "<";
                    advance();
                    uint32_t depth = 1;
                    while (!atEof() && depth > 0) {
                        if (check(CTokKind::LAngle)) {
                            ++depth;
                        } else if (check(CTokKind::RAngle)) {
                            --depth;
                        }
                        tmpl += advance().text;
                    }
                    out.kind = CTypeRef::Kind::Named;
                    out.name = std::move(tmpl);
                    sawBase = true;
                    break;
                }
                sawBase = true;
                break;
            } else {
                break;
            }
        }

        if (!sawBase) {
            return false;
        }

        if (!out.isStdSpan && named.empty()) {
            if (out.kind == CTypeRef::Kind::Void && sawIntKw) {
                // Plain integer combination (`int`, `unsigned int`, `long`, `long long`, `short`, etc.)
                if (isShort) {
                    out.kind = isUnsigned ? CTypeRef::Kind::U16 : CTypeRef::Kind::I16;
                } else if (longCount >= 1) {
                    out.kind = isUnsigned ? CTypeRef::Kind::U64 : CTypeRef::Kind::I64;
                } else {
                    out.kind = isUnsigned ? CTypeRef::Kind::U32 : CTypeRef::Kind::I32;
                }
            }
        } else if (!named.empty()) {
            std::string_view base = named;
            if (base.starts_with("std::")) {
                base.remove_prefix(5);
            }
            if (base == "int8_t") {
                out.kind = CTypeRef::Kind::I8;
            } else if (base == "int16_t") {
                out.kind = CTypeRef::Kind::I16;
            } else if (base == "int32_t") {
                out.kind = CTypeRef::Kind::I32;
            } else if (base == "int64_t") {
                out.kind = CTypeRef::Kind::I64;
            } else if (base == "ptrdiff_t" || base == "ssize_t" || base == "intptr_t") {
                out.kind = CTypeRef::Kind::ISize;
            } else if (base == "uint8_t") {
                out.kind = CTypeRef::Kind::U8;
            } else if (base == "uint16_t") {
                out.kind = CTypeRef::Kind::U16;
            } else if (base == "uint32_t") {
                out.kind = CTypeRef::Kind::U32;
            } else if (base == "uint64_t") {
                out.kind = CTypeRef::Kind::U64;
            } else if (base == "size_t" || base == "uintptr_t") {
                out.kind = CTypeRef::Kind::USize;
            } else if (base == "string_view") {
                out.kind = CTypeRef::Kind::U8;
                out.isStdStringView = true;
            } else {
                out.kind = CTypeRef::Kind::Named;
                out.name = std::move(named);
            }
        }

        // Trailing qualifiers and pointer/reference stars (`const`, `*`, `&`).
        while (!atEof()) {
            if (matchWord("const")) {
                if (out.pointerDepth == 0) {
                    isConst = true;
                }
            } else if (matchWord("volatile") || matchWord("restrict") || matchWord("__restrict")
                       || matchWord("__restrict__")) {
                continue;
            } else if (match(CTokKind::Star)) {
                ++out.pointerDepth;
            } else if (m_lang == CIndexLang::Cpp && match(CTokKind::Amp)) {
                out.isRef = true;
            } else {
                break;
            }
        }

        out.isConst = isConst;
        return true;
    }

    bool isTrivialFieldType(const CTypeRef& t, const std::unordered_set<std::string>& trivialRecords) const
    {
        if (t.pointerDepth > 0 || t.isRef || t.isStdStringView || t.isStdSpan) {
            return false;
        }
        if (t.kind != CTypeRef::Kind::Named) {
            return t.kind != CTypeRef::Kind::Void;
        }
        if (trivialRecords.contains(t.name)) {
            return true;
        }
        for (const auto& e : m_out.enums) {
            if (e.name == t.name) {
                return true;
            }
        }
        return false;
    }

    void finalizeTriviality()
    {
        if (m_lang != CIndexLang::Cpp) {
            for (auto& r : m_out.records) {
                r.isTrivialByValue = !r.isOpaque;
            }
            return;
        }
        // Fixpoint compute trivially-copyable/standard-layout by-value C++ structs.
        std::unordered_set<std::string> trivialSet;
        bool changed = true;
        while (changed) {
            changed = false;
            for (auto& r : m_out.records) {
                if (r.isTrivialByValue) {
                    continue;
                }
                if (r.isOpaque || r.isClass || r.hasExplicitDtor || r.hasVirtualOrBase || r.hasNonPublicFields
                    || !r.ctors.empty() || !r.methods.empty() || r.fields.empty()) {
                    continue;
                }
                bool allOk = true;
                for (const auto& f : r.fields) {
                    if (!f.isPublic || !isTrivialFieldType(f.type, trivialSet)) {
                        allOk = false;
                        break;
                    }
                }
                if (allOk) {
                    r.isTrivialByValue = true;
                    trivialSet.insert(r.name);
                    changed = true;
                }
            }
        }
    }
};

} // namespace

bool resolvePkgConfigFlags(const std::vector<std::string>& packages, PkgConfigFlags& out, std::string& errOut)
{
    out = PkgConfigFlags{};
    if (packages.empty()) {
        return true;
    }
    std::vector<std::string> args = {"pkg-config", "--cflags", "--libs"};
    for (const auto& pkg : packages) {
        if (!isSafeFfiIdentifier(pkg)) {
            errOut = "unsafe pkg-config package name '" + pkg + "'";
            return false;
        }
        args.push_back(pkg);
    }

    const SpawnResult sr = runProcess(args);
    if (sr.exitCode != 0) {
        errOut = "pkg-config failed: " + (sr.stderrText.empty() ? "unknown error" : sr.stderrText);
        return false;
    }

    std::istringstream iss(sr.stdoutText);
    std::string tok;
    while (iss >> tok) {
        if (tok.starts_with("-I") && tok.size() > 2) {
            const std::string dir = tok.substr(2);
            if (isSafeSystemPath(dir)) {
                out.includeDirs.push_back(dir);
            }
        } else if (tok.starts_with("-D") && tok.size() > 2) {
            const std::string def = tok.substr(2);
            if (isSafeDefineString(def)) {
                out.defines.push_back(def);
            }
        } else if (tok.starts_with("-l") && tok.size() > 2) {
            const std::string lib = tok.substr(2);
            if (isSafeFfiIdentifier(lib)) {
                out.linkLibs.push_back(lib);
            }
        } else if (tok.starts_with("-L") && tok.size() > 2) {
            const std::string ldir = tok.substr(2);
            if (isSafeSystemPath(ldir)) {
                out.libDirs.push_back(ldir);
            }
        } else if (tok == "-pthread") {
            out.extraCflags.push_back(tok);
        }
    }
    return true;
}

bool indexHeader(const CIndexRequest& req, CIndex& out, std::string& errOut)
{
    out = CIndex{};
    if (req.headerName.empty() || !isSafeRelativePath(req.headerName) || !isSafeHeaderIncludePath(req.headerName)) {
        errOut = "invalid header path '" + req.headerName + "'";
        return false;
    }

    std::vector<std::filesystem::path> allIncludeDirs = req.includeDirs;
    std::vector<std::string> allDefines = req.defines;

    if (!req.pkgConfig.empty()) {
        PkgConfigFlags pkgFlags;
        if (!resolvePkgConfigFlags(req.pkgConfig, pkgFlags, errOut)) {
            return false;
        }
        for (const auto& d : pkgFlags.includeDirs) {
            allIncludeDirs.emplace_back(d);
        }
        for (const auto& def : pkgFlags.defines) {
            allDefines.push_back(def);
        }
    }

    const std::filesystem::path resolved = resolveHeaderOnDisk(req.headerName, allIncludeDirs);
    if (!resolved.empty() && !isSafeHeaderIncludePath(resolved.string())) {
        errOut = "unsafe resolved header path '" + resolved.string() + "'";
        return false;
    }
    std::string headerBytes;
    if (!resolved.empty()) {
        (void)readFileBytes(resolved, headerBytes);
    }

    const std::string compiler = !req.compiler.empty() ? req.compiler : (req.lang == CIndexLang::Cpp ? "c++" : "cc");

    // Compute deterministic FNV-1a64 cache key preserving `-I` and `-D` order and compiler choice.
    uint64_t keyHash = fnv1aInit();
    fnv1aMixStr(keyHash, kCidxMagic);
    fnv1aMixU64(keyHash, static_cast<uint64_t>(req.lang));
    fnv1aMixStr(keyHash, compiler);
    fnv1aMixStr(keyHash, req.cppStd);
    fnv1aMixStr(keyHash, req.headerName);
    fnv1aMixStr(keyHash, resolved.string());
    fnv1aMixBytes(keyHash, headerBytes);

    fnv1aMixU64(keyHash, static_cast<uint64_t>(allIncludeDirs.size()));
    for (const auto& d : allIncludeDirs) {
        fnv1aMixStr(keyHash, d.string());
    }
    fnv1aMixU64(keyHash, static_cast<uint64_t>(allDefines.size()));
    for (const auto& d : allDefines) {
        fnv1aMixStr(keyHash, d);
    }

    auto stripTrailingSep = [](const std::filesystem::path& p) -> std::filesystem::path {
        std::string s = p.lexically_normal().string();
        while (s.size() > 1U && s.back() == '/') {
            s.pop_back();
        }
        return std::filesystem::path(std::move(s));
    };

    const std::filesystem::path procCache = processCacheDirOverride();
    const std::filesystem::path normReqCache =
        req.cacheDir.empty() ? std::filesystem::path{} : stripTrailingSep(req.cacheDir);
    const bool isLegacyCacheDir = (!normReqCache.empty() && normReqCache.filename() == ".stria-cache");

    std::filesystem::path cacheDir;
    if (!procCache.empty()) {
        cacheDir = procCache / "cidx";
    } else if (!normReqCache.empty() && !isLegacyCacheDir) {
        cacheDir = normReqCache;
    } else if (const char* envCache = std::getenv("STRIA_CACHE_DIR"); envCache != nullptr && envCache[0] != '\0') {
        cacheDir = std::filesystem::path(envCache) / "cidx";
    } else {
        std::filesystem::path projectRoot;
        if (isLegacyCacheDir) {
            projectRoot = normReqCache.parent_path();
        } else if (!resolved.empty()) {
            projectRoot = resolved.parent_path();
        }
        cacheDir = resolveProjectCacheDir(projectRoot) / "cidx";
    }
    const std::filesystem::path cachePath =
        cacheDir.empty() ? std::filesystem::path{} : (cacheDir / (hexU64(keyHash) + ".cidx"));

    if (!cachePath.empty() && readCidxCache(cachePath, keyHash, out)) {
        return true;
    }

    // Create a tiny temporary wrapper TU `#include "<header>"` for preprocessing via posix_spawnp.
    std::error_code ec;
    const auto tmpBase = std::filesystem::temp_directory_path(ec);
    if (ec || tmpBase.empty()) {
        errOut = "failed to resolve temporary directory for header indexing";
        return false;
    }
    const std::string tmplStr = (tmpBase / "stria_cidx_XXXXXX").string();
    std::vector<char> tmpl(tmplStr.begin(), tmplStr.end());
    tmpl.push_back('\0');
    char* tmpCreated = mkdtemp(tmpl.data());
    if (!tmpCreated) {
        errOut = "failed to create temporary directory for header indexing";
        return false;
    }
    const std::filesystem::path tmpDir(tmpCreated);
    struct DirCleanup
    {
        std::filesystem::path p;
        ~DirCleanup()
        {
            std::error_code cleanEc;
            std::filesystem::remove_all(p, cleanEc);
        }
    } cleanup{tmpDir};

    const std::filesystem::path probePath = tmpDir / (req.lang == CIndexLang::Cpp ? "probe.cpp" : "probe.c");
    {
        std::ofstream probeOut(probePath, std::ios::binary);
        if (!resolved.empty()) {
            probeOut << "#include \"" << resolved.string() << "\"\n";
        } else {
            probeOut << "#include <" << req.headerName << ">\n";
        }
        if (!probeOut.good()) {
            errOut = "failed to write header probe file";
            return false;
        }
    }

    std::vector<std::string> baseArgs = {compiler};
    if (req.lang == CIndexLang::Cpp) {
        baseArgs.push_back("-std=" + (isSafeCppStd(req.cppStd) ? req.cppStd : std::string("c++23")));
    } else {
        baseArgs.emplace_back("-std=c11");
    }
    for (const auto& dir : allIncludeDirs) {
        baseArgs.push_back("-I" + dir.string());
    }
    for (const auto& def : allDefines) {
        if (isSafeDefineString(def)) {
            baseArgs.push_back("-D" + def);
        }
    }

    // 1. Run preprocessor (`-E`) with line markers so we can filter out unrelated system headers.
    std::vector<std::string> ppArgs = baseArgs;
    ppArgs.emplace_back("-E");
    ppArgs.push_back(probePath.string());
    const SpawnResult ppRes = runProcess(ppArgs);
    if (ppRes.exitCode != 0) {
        errOut = "failed to preprocess header '" + req.headerName + "': " + ppRes.stderrText;
        return false;
    }

    std::vector<std::filesystem::path> keptFiles;
    const std::string filtered =
        filterPreprocessedOutput(ppRes.stdoutText, req.headerName, resolved, allIncludeDirs, keptFiles);

    out.lang = req.lang;
    out.headerName = req.headerName;
    out.resolvedHeaderPath = resolved.string();
    out.contentHash = keyHash;
    out.loadedFromCache = false;
    out.cacheFilePath = cachePath;
    for (const auto& kf : keptFiles) {
        std::string kfBytes;
        if (readFileBytes(kf, kfBytes)) {
            uint64_t depHash = fnv1aInit();
            fnv1aMixBytes(depHash, kfBytes);
            out.deps.push_back(CIndexDep{kf.string(), depHash});
        }
    }

    // 2. Run macro dump (`-dM -E`) and extract object-like integer/string `#define` constants authored in kept headers.
    std::unordered_set<std::string> authoredMacros;
    if (!resolved.empty()) {
        collectAuthoredMacroNames(resolved, authoredMacros);
    }
    for (const auto& kf : keptFiles) {
        collectAuthoredMacroNames(kf, authoredMacros);
    }
    if (!authoredMacros.empty()) {
        std::vector<std::string> dmArgs = baseArgs;
        dmArgs.emplace_back("-dM");
        dmArgs.emplace_back("-E");
        dmArgs.push_back(probePath.string());
        const SpawnResult dmRes = runProcess(dmArgs);
        if (dmRes.exitCode == 0) {
            parseMacrosFromDump(dmRes.stdoutText, authoredMacros, out.macros);
        }
    }

    // 3. Parse declarations from the filtered preprocessed source.
    const auto toks = lexHeaderText(filtered);
    HeaderParser parser(toks, req.lang, out);
    parser.parseAll();

    // 4. Write `.cidx` cache atomically (best effort; non-fatal if cache dir is read-only).
    if (!cachePath.empty()) {
        (void)writeCidxCache(cachePath, out);
    }
    return true;
}

} // namespace Stria
