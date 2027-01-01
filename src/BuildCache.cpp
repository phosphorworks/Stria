// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "BuildCache.h"

#include "Lockfile.h"

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#elif defined(__FreeBSD__)
#include <sys/types.h>
#include <sys/sysctl.h>
#elif defined(_WIN32)
#include <process.h>
#include <windows.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <random>
#include <set>
#include <system_error>
#include <utility>
#include <vector>

namespace Stria {

namespace BuildCacheDetail {

constexpr std::string_view kBuildSchema = "stria-build-cache-v1";
constexpr std::string_view kCheckSchema = "stria-check-cache-v1";
constexpr std::string_view kFpSchema = "stria-fp-v1";
constexpr uintmax_t kMaxHashFileBytes = 1024ULL * 1024ULL * 1024ULL;
constexpr uintmax_t kMaxEmbedHashBytes = 64ULL * 1024ULL * 1024ULL;
constexpr uintmax_t kMaxMetaFileBytes = 4096ULL;

bool isHex64Lower(std::string_view sv)
{
    if (sv.size() != 64U) {
        return false;
    }
    for (char c : sv) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool decodeBuildCacheStringLit(std::string_view raw, std::string& out)
{
    out.clear();
    if (raw.size() < 2U || raw.front() != '"' || raw.back() != '"') {
        return false;
    }
    const std::string_view body = raw.substr(1U, raw.size() - 2U);
    out.reserve(body.size());
    for (size_t i = 0; i < body.size(); ++i) {
        if (body[i] != '\\') {
            out.push_back(body[i]);
            continue;
        }
        if (i + 1U >= body.size()) {
            return false;
        }
        ++i;
        switch (body[i]) {
        case 'n':
            out.push_back('\n');
            break;
        case 'r':
            out.push_back('\r');
            break;
        case 't':
            out.push_back('\t');
            break;
        case '0':
            out.push_back('\0');
            break;
        case '\\':
            out.push_back('\\');
            break;
        case '"':
            out.push_back('"');
            break;
        case '\'':
            out.push_back('\'');
            break;
        case 'x': {
            if (i + 2U >= body.size()) {
                return false;
            }
            auto hexVal = [](char ch) -> int {
                if (ch >= '0' && ch <= '9') {
                    return ch - '0';
                }
                if (ch >= 'a' && ch <= 'f') {
                    return 10 + (ch - 'a');
                }
                if (ch >= 'A' && ch <= 'F') {
                    return 10 + (ch - 'A');
                }
                return -1;
            };
            const int hi = hexVal(body[i + 1U]);
            const int lo = hexVal(body[i + 2U]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2U;
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

bool isSafeRelativeEmbedPath(std::string_view rel)
{
    if (rel.empty() || rel.find('\0') != std::string_view::npos) {
        return false;
    }
    if (rel.front() == '/' || rel.front() == '\\') {
        return false;
    }
    if (rel.size() >= 2U && std::isalpha(static_cast<unsigned char>(rel[0])) != 0 && rel[1] == ':') {
        return false;
    }
    size_t pos = 0;
    while (pos < rel.size()) {
        size_t end = pos;
        while (end < rel.size() && rel[end] != '/' && rel[end] != '\\') {
            ++end;
        }
        if (rel.substr(pos, end - pos) == "..") {
            return false;
        }
        pos = (end < rel.size()) ? (end + 1U) : end;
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

std::vector<std::string_view> splitLinesTrimCr(std::string_view text)
{
    std::vector<std::string_view> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1U);
        }
        lines.push_back(line);
        pos = (nl < text.size()) ? (nl + 1U) : text.size();
    }
    return lines;
}

void appendField(std::string& dst, std::string_view tag, std::string_view value)
{
    dst.append(tag);
    dst.push_back('\0');
    dst.append(std::to_string(value.size()));
    dst.push_back('\0');
    dst.append(value);
    dst.push_back('\0');
}

std::string envValue(const char* name)
{
    if (const char* v = std::getenv(name); v != nullptr) {
        return std::string(v);
    }
    return {};
}

uint64_t randomNonce()
{
    static std::atomic<uint64_t> s_seq{0};
    uint64_t r = s_seq.fetch_add(1U, std::memory_order_relaxed);
    try {
        std::random_device rd;
        r ^= (static_cast<uint64_t>(rd()) << 32U) ^ static_cast<uint64_t>(rd());
    } catch (...) {
    }
    return r;
}

long currentPid()
{
#if defined(_WIN32)
    return static_cast<long>(::_getpid());
#else
    return static_cast<long>(::getpid());
#endif
}

std::filesystem::path normalizeAbsolutePath(const std::filesystem::path& path)
{
    if (path.empty()) {
        return {};
    }
    std::error_code ec;
    const auto abs = std::filesystem::absolute(path, ec);
    const std::filesystem::path base = ec ? path : abs;
    const auto canon = std::filesystem::weakly_canonical(base, ec);
    std::string norm = (ec ? base.lexically_normal() : canon.lexically_normal()).string();
    while (norm.size() > 1U && norm.back() == '/') {
        norm.pop_back();
    }
    return std::filesystem::path(std::move(norm));
}

bool isFileExecutable(const std::filesystem::path& path)
{
#if defined(__unix__) || defined(__APPLE__)
    return ::access(path.c_str(), X_OK) == 0;
#else
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec);
#endif
}

bool readRegularFileBytes(const std::filesystem::path& path, std::string& outBytes, uintmax_t maxBytes,
                          bool noFollow = false)
{
    outBytes.clear();
#if defined(__unix__) || defined(__APPLE__)
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (noFollow) {
        flags |= O_NOFOLLOW;
    }
    int fd = -1;
    do {
        fd = ::open(path.c_str(), flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0
        || static_cast<uintmax_t>(st.st_size) > maxBytes) {
        ::close(fd);
        return false;
    }
    if (st.st_size > 0) {
        outBytes.reserve(static_cast<size_t>(st.st_size));
    }
    char buf[16384];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            outBytes.clear();
            return false;
        }
        if (n == 0) {
            break;
        }
        if (static_cast<uintmax_t>(outBytes.size()) + static_cast<uintmax_t>(n) > maxBytes) {
            ::close(fd);
            outBytes.clear();
            return false;
        }
        outBytes.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return true;
#else
    (void)noFollow;
    std::error_code ec;
    const auto st = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::is_regular_file(st)) {
        return false;
    }
    const auto sz = std::filesystem::file_size(path, ec);
    if (!ec && sz > maxBytes) {
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.good()) {
        return false;
    }
    if (!ec && sz > 0U) {
        outBytes.reserve(static_cast<size_t>(sz));
    }
    char buf[16384];
    while (in.good()) {
        in.read(buf, sizeof(buf));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            if (static_cast<uintmax_t>(outBytes.size()) + static_cast<uintmax_t>(got) > maxBytes) {
                outBytes.clear();
                return false;
            }
            outBytes.append(buf, static_cast<size_t>(got));
        }
    }
    if (in.bad()) {
        outBytes.clear();
        return false;
    }
    return true;
#endif
}

bool writeFileAtomicRaw(const std::filesystem::path& path, std::string_view content, bool executable)
{
    if (path.empty()) {
        return false;
    }
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return false;
        }
    }

#if defined(__unix__) || defined(__APPLE__)
    const mode_t mode = executable ? static_cast<mode_t>(0755) : static_cast<mode_t>(0644);
    const long pid = currentPid();
    int fd = -1;
    std::filesystem::path tmpPath;
    for (int attempt = 0; attempt < 32; ++attempt) {
        const std::filesystem::path cand(path.string() + ".tmp." + std::to_string(pid) + "." + std::to_string(attempt)
                                         + "." + std::to_string(randomNonce()));
        const int opened = ::open(cand.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (opened >= 0) {
            fd = opened;
            tmpPath = cand;
            break;
        }
        if (errno != EEXIST) {
            return false;
        }
    }
    if (fd < 0) {
        return false;
    }

    auto cleanup = [&]() {
        ::unlink(tmpPath.c_str());
    };

    size_t written = 0;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            cleanup();
            return false;
        }
        if (n == 0) {
            ::close(fd);
            cleanup();
            return false;
        }
        written += static_cast<size_t>(n);
    }

    if (::close(fd) != 0) {
        cleanup();
        return false;
    }
    if (::rename(tmpPath.c_str(), path.c_str()) != 0) {
        cleanup();
        return false;
    }
    return true;
#else
    (void)executable;
    const std::filesystem::path tmpPath(path.string() + ".tmp." + std::to_string(currentPid()) + "."
                                        + std::to_string(randomNonce()));
    auto cleanup = [&]() {
        std::error_code rmEc;
        std::filesystem::remove(tmpPath, rmEc);
    };
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            return false;
        }
        if (!content.empty()) {
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
        out.flush();
        if (!out.good()) {
            out.close();
            cleanup();
            return false;
        }
        out.close();
        if (out.fail()) {
            cleanup();
            return false;
        }
    }
    std::error_code renEc;
    std::filesystem::rename(tmpPath, path, renEc);
    if (renEc) {
        cleanup();
        return false;
    }
    return true;
#endif
}

std::optional<std::filesystem::path> currentExecutablePath()
{
#if defined(__linux__)
    std::error_code ec;
    const auto exePath = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec || exePath.empty()) {
        return std::nullopt;
    }
    return exePath;
#elif defined(__APPLE__)
    uint32_t size = 0;
    (void)_NSGetExecutablePath(nullptr, &size);
    if (size == 0U) {
        return std::nullopt;
    }
    std::string buf(size, '\0');
    if (_NSGetExecutablePath(buf.data(), &size) != 0) {
        return std::nullopt;
    }
    const std::filesystem::path exePath(buf.c_str());
    if (exePath.empty()) {
        return std::nullopt;
    }
    return exePath;
#elif defined(__FreeBSD__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1};
    size_t len = 0;
    if (::sysctl(mib, 4, nullptr, &len, nullptr, 0) != 0 || len == 0U) {
        return std::nullopt;
    }
    std::string buf(len, '\0');
    if (::sysctl(mib, 4, buf.data(), &len, nullptr, 0) != 0) {
        return std::nullopt;
    }
    const std::filesystem::path exePath(buf.c_str());
    if (exePath.empty()) {
        return std::nullopt;
    }
    return exePath;
#elif defined(_WIN32)
    std::wstring buf(32768U, L'\0');
    const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0U || len >= buf.size()) {
        return std::nullopt;
    }
    buf.resize(len);
    const std::filesystem::path exePath(buf);
    if (exePath.empty()) {
        return std::nullopt;
    }
    return exePath;
#else
    return std::nullopt;
#endif
}

std::optional<std::filesystem::path> resolveExecutableInPath(std::string_view prog)
{
    if (prog.empty()) {
        return std::nullopt;
    }
    auto isExecRegular = [](const std::filesystem::path& p) -> bool {
        std::error_code ec;
        const auto st = std::filesystem::status(p, ec);
        return !ec && std::filesystem::is_regular_file(st) && isFileExecutable(p);
    };
#if defined(_WIN32)
    const bool hasSep = (prog.find('/') != std::string_view::npos || prog.find('\\') != std::string_view::npos);
    constexpr char kPathSep = ';';
#else
    const bool hasSep = (prog.find('/') != std::string_view::npos);
    constexpr char kPathSep = ':';
#endif
    if (hasSep) {
        const std::filesystem::path p(prog);
        if (isExecRegular(p)) {
            return normalizeAbsolutePath(p);
        }
        return std::nullopt;
    }
    const char* pathEnv = std::getenv("PATH");
    if (pathEnv == nullptr || pathEnv[0] == '\0') {
        return std::nullopt;
    }
    const std::string_view pathSv(pathEnv);
    size_t start = 0;
    while (start <= pathSv.size()) {
        const size_t sep = pathSv.find(kPathSep, start);
        const std::string_view dir =
            (sep == std::string_view::npos) ? pathSv.substr(start) : pathSv.substr(start, sep - start);
        if (!dir.empty()) {
            const std::filesystem::path cand = std::filesystem::path(dir) / std::string(prog);
            if (isExecRegular(cand)) {
                return normalizeAbsolutePath(cand);
            }
        }
        if (sep == std::string_view::npos) {
            break;
        }
        start = sep + 1U;
    }
    return std::nullopt;
}

bool declHasExternAttr(const AstPool& ast, const StringPool& strings, NodeId decl)
{
    if (decl == kInvalidNode || decl >= ast.kinds.size()) {
        return false;
    }
    const uint32_t start = ast.a[decl];
    const uint32_t count = ast.b[decl];
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
        if (idx >= ast.listPool.size()) {
            break;
        }
        const NodeId item = ast.listPool[static_cast<size_t>(idx)];
        if (item != kInvalidNode && item < ast.kinds.size() && ast.kinds[item] == NodeKind::Attr
            && ast.names[item] != kInvalidSym && strings.view(ast.names[item]) == "extern") {
            return true;
        }
    }
    return false;
}

#if defined(__unix__) || defined(__APPLE__)
std::optional<std::string> sha256FdHex(int fd, uintmax_t maxBytes, bool requireNonEmpty)
{
    Sha256 hasher;
    uint8_t buf[16384];
    uintmax_t totalRead = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        const uintmax_t got = static_cast<uintmax_t>(n);
        if (got > maxBytes - totalRead) {
            return std::nullopt;
        }
        totalRead += got;
        hasher.update(buf, static_cast<size_t>(n));
    }
    if (requireNonEmpty && totalRead == 0U) {
        return std::nullopt;
    }
    return hasher.finalHex();
}
#endif

std::optional<std::string> sha256FileStreamHex(const std::filesystem::path& filePath, uintmax_t maxBytes,
                                               bool requireNonEmpty, bool noFollow = false)
{
#if defined(__unix__) || defined(__APPLE__)
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (noFollow) {
        flags |= O_NOFOLLOW;
    }
    int fd = -1;
    do {
        fd = ::open(filePath.c_str(), flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return std::nullopt;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (requireNonEmpty && st.st_size == 0)
        || static_cast<uintmax_t>(st.st_size) > maxBytes) {
        ::close(fd);
        return std::nullopt;
    }
    const auto digest = sha256FdHex(fd, maxBytes, requireNonEmpty);
    ::close(fd);
    return digest;
#else
    (void)noFollow;
    std::error_code ec;
    const auto st = std::filesystem::status(filePath, ec);
    if (ec || !std::filesystem::is_regular_file(st)) {
        return std::nullopt;
    }
    const auto sz = std::filesystem::file_size(filePath, ec);
    if (!ec && (sz > maxBytes || (requireNonEmpty && sz == 0U))) {
        return std::nullopt;
    }
    std::ifstream in(filePath, std::ios::binary);
    if (!in.good()) {
        return std::nullopt;
    }
    Sha256 hasher;
    char buf[16384];
    uintmax_t totalRead = 0;
    while (in.good()) {
        in.read(buf, sizeof(buf));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            const uintmax_t gotU = static_cast<uintmax_t>(got);
            if (gotU > maxBytes - totalRead) {
                return std::nullopt;
            }
            totalRead += gotU;
            hasher.update(reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(got));
        }
    }
    if (in.bad() || (requireNonEmpty && totalRead == 0U)) {
        return std::nullopt;
    }
    return hasher.finalHex();
#endif
}

std::optional<std::string> sha256BinaryMemoized(const std::filesystem::path& filePath,
                                                const std::filesystem::path& cacheDir, std::string_view slotName)
{
#if defined(__unix__) || defined(__APPLE__)
    const int fd = ::open(filePath.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return std::nullopt;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || static_cast<uintmax_t>(st.st_size) > kMaxHashFileBytes) {
        ::close(fd);
        return std::nullopt;
    }
#if defined(__APPLE__)
    const int64_t mtimeSec = static_cast<int64_t>(st.st_mtimespec.tv_sec);
    const int64_t mtimeNsec = static_cast<int64_t>(st.st_mtimespec.tv_nsec);
    const int64_t ctimeSec = static_cast<int64_t>(st.st_ctimespec.tv_sec);
    const int64_t ctimeNsec = static_cast<int64_t>(st.st_ctimespec.tv_nsec);
#else
    const int64_t mtimeSec = static_cast<int64_t>(st.st_mtim.tv_sec);
    const int64_t mtimeNsec = static_cast<int64_t>(st.st_mtim.tv_nsec);
    const int64_t ctimeSec = static_cast<int64_t>(st.st_ctim.tv_sec);
    const int64_t ctimeNsec = static_cast<int64_t>(st.st_ctim.tv_nsec);
#endif
    const std::string identity = std::to_string(static_cast<uint64_t>(st.st_dev)) + ":"
        + std::to_string(static_cast<uint64_t>(st.st_ino)) + ":" + std::to_string(static_cast<uint64_t>(st.st_size))
        + ":" + std::to_string(mtimeSec) + ":" + std::to_string(mtimeNsec) + ":" + std::to_string(ctimeSec) + ":"
        + std::to_string(ctimeNsec);

    const std::filesystem::path fpPath =
        cacheDir.empty() ? std::filesystem::path{} : (cacheDir / "fp" / (std::string(slotName) + ".fp"));
    if (!fpPath.empty()) {
        std::string cachedText;
        if (readRegularFileBytes(fpPath, cachedText, kMaxMetaFileBytes, /*noFollow=*/true)) {
            const auto lines = splitLinesTrimCr(cachedText);
            if (lines.size() == 3U && lines[0] == kFpSchema && lines[1] == identity && isHex64Lower(lines[2])) {
                ::close(fd);
                return std::string(lines[2]);
            }
        }
    }

    const auto digest = sha256FdHex(fd, kMaxHashFileBytes, /*requireNonEmpty=*/true);
    ::close(fd);
    if (!digest) {
        return std::nullopt;
    }

    if (!fpPath.empty()) {
        const std::string out = std::string(kFpSchema) + "\n" + identity + "\n" + *digest + "\n";
        (void)writeFileAtomicRaw(fpPath, out, /*executable=*/false);
    }
    return digest;
#else
    (void)cacheDir;
    (void)slotName;
    return sha256FileStreamHex(filePath, kMaxHashFileBytes, /*requireNonEmpty=*/true);
#endif
}

} // namespace BuildCacheDetail

bool isBuildCacheDisabled(bool cliNoCache)
{
    if (cliNoCache) {
        return true;
    }
    const char* envVal = std::getenv("STRIA_NO_CACHE");
    return envVal != nullptr && std::string_view(envVal) == "1";
}

bool programHasExternalFfi(const Program& program, const AstPool& ast, const StringPool& strings)
{
    if (program.manifest) {
        if (!program.manifest->cHeaders.empty() || !program.manifest->cSources.empty()
            || !program.manifest->cppHeaders.empty()) {
            return true;
        }
    }
    for (const auto& lm : program.modules) {
        if (lm.isStd && (program.target.os == TargetOs::Linux || program.target.os == TargetOs::FreeBSD)) {
            continue;
        }
        if (!lm.cHeaders.empty() || !lm.cSources.empty() || !lm.cppHeaders.empty()) {
            return true;
        }
        if (lm.fileRoot == kInvalidNode || lm.fileRoot >= ast.kinds.size()) {
            continue;
        }
        const uint32_t start = ast.a[lm.fileRoot];
        const uint32_t count = ast.b[lm.fileRoot];
        for (uint32_t di = 0; di < count; ++di) {
            const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(di);
            if (idx >= ast.listPool.size()) {
                break;
            }
            const NodeId decl = ast.listPool[static_cast<size_t>(idx)];
            if (decl == kInvalidNode || decl >= ast.kinds.size()) {
                continue;
            }
            if (!evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                continue;
            }
            const NodeKind kind = ast.kinds[decl];
            if (kind == NodeKind::CImportDecl || kind == NodeKind::CppImportDecl || kind == NodeKind::OverlayDecl) {
                return true;
            }
            if ((kind == NodeKind::FnDecl || kind == NodeKind::StructDecl)
                && BuildCacheDetail::declHasExternAttr(ast, strings, decl)) {
                return true;
            }
        }
    }
    return false;
}

std::optional<std::string> sha256RegularFileHex(const std::filesystem::path& path)
{
    return BuildCacheDetail::sha256FileStreamHex(path, BuildCacheDetail::kMaxHashFileBytes, /*requireNonEmpty=*/false);
}

std::optional<std::string> sha256RegularFileHexNoFollow(const std::filesystem::path& path)
{
    return BuildCacheDetail::sha256FileStreamHex(path, BuildCacheDetail::kMaxHashFileBytes, /*requireNonEmpty=*/false,
                                                 /*noFollow=*/true);
}

std::optional<std::string> sha256EmbedFileHex(const std::filesystem::path& path)
{
    return BuildCacheDetail::sha256FileStreamHex(path, BuildCacheDetail::kMaxEmbedHashBytes, /*requireNonEmpty=*/false,
                                                 /*noFollow=*/true);
}

std::optional<std::filesystem::path> currentExecutablePath()
{
    return BuildCacheDetail::currentExecutablePath();
}

std::optional<std::string> runningCompilerFingerprint(const std::filesystem::path& cacheDir)
{
    static std::mutex s_fpMutex;
    static std::optional<std::string> s_cached;
    std::lock_guard<std::mutex> lock(s_fpMutex);
    if (!s_cached.has_value()) {
#if defined(__linux__)
        // Open /proc/self/exe directly on Linux so unlinked binaries still hash their inode.
        const std::optional<std::filesystem::path> exePath = std::filesystem::path("/proc/self/exe");
#else
        const auto exePath = currentExecutablePath();
#endif
        if (!exePath) {
            return std::nullopt;
        }
        s_cached = BuildCacheDetail::sha256BinaryMemoized(*exePath, cacheDir, "compiler_exe");
    }
    return s_cached;
}

namespace BuildCacheDetail {

bool collectEmbedAssetPathsRange(const Program& program, size_t startMod, size_t endMod, const AstPool& ast,
                                 const StringPool& strings, bool stopOnInvalid, std::vector<std::string>& outPaths,
                                 bool includeSymlinkPaths)
{
    outPaths.clear();
    std::set<std::string> uniquePaths;
    std::vector<NodeId> stack;
    auto pushNode = [&](NodeId n) {
        if (n != kInvalidNode && n < ast.kinds.size()) {
            stack.push_back(n);
        }
    };
    auto pushList = [&](uint32_t start, uint32_t count) {
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
            if (pos >= ast.listPool.size()) {
                break;
            }
            pushNode(ast.listPool[static_cast<size_t>(pos)]);
        }
    };

    const size_t limit = std::min(endMod, program.modules.size());
    for (size_t mi = startMod; mi < limit; ++mi) {
        const auto& lm = program.modules[mi];
        if (lm.fileRoot == kInvalidNode || lm.fileRoot >= ast.kinds.size()) {
            continue;
        }
        const uint32_t dStart = ast.a[lm.fileRoot];
        const uint32_t dCount = ast.b[lm.fileRoot];
        for (uint32_t di = 0; di < dCount; ++di) {
            const uint64_t dPos = static_cast<uint64_t>(dStart) + static_cast<uint64_t>(di);
            if (dPos >= ast.listPool.size()) {
                break;
            }
            const NodeId decl = ast.listPool[static_cast<size_t>(dPos)];
            if (decl == kInvalidNode || decl >= ast.kinds.size()) {
                continue;
            }
            if (!evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                continue;
            }
            stack.clear();
            pushNode(decl);
            while (!stack.empty()) {
                const NodeId nid = stack.back();
                stack.pop_back();
                const NodeKind nk = ast.kinds[nid];
                if (nk == NodeKind::EmbedExpr) {
                    auto handleInvalid = [&]() -> bool {
                        return !stopOnInvalid;
                    };
                    if (ast.b[nid] != 1U || ast.a[nid] >= ast.listPool.size()) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    const NodeId arg = ast.listPool[ast.a[nid]];
                    if (arg == kInvalidNode || arg >= ast.kinds.size() || ast.kinds[arg] != NodeKind::LiteralExpr
                        || static_cast<TokenKind>(ast.c[arg]) != TokenKind::StringLit) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    std::string relPath;
                    if (!BuildCacheDetail::decodeBuildCacheStringLit(strings.view(ast.names[arg]), relPath)
                        || !BuildCacheDetail::isSafeRelativeEmbedPath(relPath)) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    std::filesystem::path pkgRoot = lm.packageRoot;
                    if (pkgRoot.empty() && !lm.filePath.empty()) {
                        pkgRoot = lm.filePath.parent_path();
                        if (pkgRoot.empty()) {
                            pkgRoot = std::filesystem::path(".");
                        }
                    }
                    if (pkgRoot.empty()) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    std::error_code ecRoot;
                    const auto canonRoot = std::filesystem::canonical(pkgRoot, ecRoot);
                    if (ecRoot || !std::filesystem::is_directory(canonRoot, ecRoot)) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    std::error_code ecFile;
                    const auto lexicalFile = (canonRoot / std::filesystem::path(relPath)).lexically_normal();
                    const auto canonFile = std::filesystem::canonical(lexicalFile, ecFile);
                    if (ecFile || !std::filesystem::is_regular_file(canonFile, ecFile)) {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    const auto relCheck = canonFile.lexically_relative(canonRoot);
                    if (relCheck.empty() || relCheck.is_absolute() || *relCheck.begin() == ".."
                        || *relCheck.begin() == ".") {
                        if (!handleInvalid()) {
                            return false;
                        }
                        continue;
                    }
                    uniquePaths.insert(canonFile.string());
                    if (includeSymlinkPaths && lexicalFile != canonFile) {
                        uniquePaths.insert(lexicalFile.string());
                    }
                    continue;
                }
                switch (nk) {
                case NodeKind::File:
                case NodeKind::Block:
                case NodeKind::TupleExpr:
                case NodeKind::ArrayExpr:
                case NodeKind::RaceExpr:
                case NodeKind::StructDecl:
                case NodeKind::TableDecl:
                case NodeKind::EnumDecl:
                case NodeKind::TraitDecl:
                case NodeKind::TypeTuple:
                case NodeKind::TypeErrorUnion:
                case NodeKind::Attr:
                    pushList(ast.a[nid], ast.b[nid]);
                    break;
                case NodeKind::Variant:
                    pushList(ast.a[nid], ast.b[nid]);
                    pushList(ast.c[nid], ast.d[nid]);
                    break;
                case NodeKind::ImplDecl:
                case NodeKind::CapHandlerDecl: {
                    const uint32_t start = ast.a[nid];
                    const uint32_t count = ast.b[nid];
                    for (uint32_t i = 0; i < count; ++i) {
                        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
                        if (pos >= ast.listPool.size()) {
                            break;
                        }
                        const NodeId child = ast.listPool[static_cast<size_t>(pos)];
                        if (child == kInvalidNode || child >= ast.kinds.size()) {
                            continue;
                        }
                        if (ast.kinds[child] == NodeKind::FnDecl
                            && !evalDeclTargetAttrs(ast, strings, child, program.target, nullptr)) {
                            continue;
                        }
                        pushNode(child);
                    }
                    pushNode(ast.c[nid]);
                    if (ast.kinds[nid] == NodeKind::ImplDecl) {
                        pushNode(ast.d[nid]);
                    }
                    break;
                }
                case NodeKind::FnDecl:
                case NodeKind::LambdaExpr:
                    pushList(ast.a[nid], ast.b[nid]);
                    pushNode(ast.c[nid]);
                    pushNode(ast.d[nid]);
                    break;
                case NodeKind::ConstDecl:
                    pushNode(ast.a[nid]);
                    pushNode(ast.b[nid]);
                    break;
                case NodeKind::TestDecl:
                case NodeKind::StaticAssertDecl:
                    pushNode(ast.a[nid]);
                    break;
                case NodeKind::WithStmt:
                case NodeKind::CallExpr:
                case NodeKind::StructLitExpr:
                case NodeKind::GenericApplyExpr:
                case NodeKind::MatchExpr:
                case NodeKind::TypePath:
                case NodeKind::TypeFn:
                case NodeKind::TypeDecl:
                    pushList(ast.a[nid], ast.b[nid]);
                    pushNode(ast.c[nid]);
                    break;
                case NodeKind::MatchArm:
                case NodeKind::IfExpr:
                case NodeKind::ForStmt:
                case NodeKind::WeakStmt:
                case NodeKind::LetStmt:
                    pushNode(ast.a[nid]);
                    pushNode(ast.b[nid]);
                    pushNode(ast.c[nid]);
                    break;
                case NodeKind::VarStmt:
                    pushNode(ast.a[nid]);
                    pushNode(ast.b[nid]);
                    pushList(ast.c[nid], ast.d[nid]);
                    break;
                case NodeKind::CatchExpr:
                case NodeKind::BinaryExpr:
                case NodeKind::RangeExpr:
                case NodeKind::AssignStmt:
                case NodeKind::CoalesceExpr:
                case NodeKind::IndexExpr:
                case NodeKind::TypeArray:
                    pushNode(ast.a[nid]);
                    pushNode(ast.b[nid]);
                    break;
                case NodeKind::UnaryExpr:
                case NodeKind::MoveExpr:
                case NodeKind::FailExpr:
                case NodeKind::TryExpr:
                case NodeKind::DeferStmt:
                case NodeKind::ErrDeferStmt:
                case NodeKind::ReturnStmt:
                case NodeKind::BreakStmt:
                case NodeKind::ExprStmt:
                case NodeKind::LoopExpr:
                case NodeKind::TrustExpr:
                case NodeKind::ScopeStmt:
                case NodeKind::CallArg:
                case NodeKind::FieldExpr:
                case NodeKind::TupleIndexExpr:
                case NodeKind::FieldInit:
                case NodeKind::Contract:
                case NodeKind::TypeView:
                case NodeKind::AttrArg:
                    pushNode(ast.a[nid]);
                    break;
                case NodeKind::CapBind:
                case NodeKind::FieldDecl:
                    pushNode(ast.a[nid]);
                    pushList(ast.b[nid], ast.c[nid]);
                    pushNode(ast.d[nid]);
                    break;
                case NodeKind::ColDecl:
                case NodeKind::Param:
                    pushNode(ast.a[nid]);
                    pushList(ast.b[nid], ast.c[nid]);
                    break;
                default:
                    break;
                }
            }
        }
    }

    outPaths.assign(uniquePaths.begin(), uniquePaths.end());
    return true;
}

} // namespace BuildCacheDetail

bool collectEmbedAssetPaths(const Program& program, const AstPool& ast, const StringPool& strings, bool stopOnInvalid,
                            std::vector<std::string>& outPaths, bool includeSymlinkPaths)
{
    return BuildCacheDetail::collectEmbedAssetPathsRange(program, 0U, program.modules.size(), ast, strings,
                                                         stopOnInvalid, outPaths, includeSymlinkPaths);
}

bool collectModuleEmbedAssetPaths(const Program& program, size_t moduleIndex, const AstPool& ast,
                                  const StringPool& strings, bool stopOnInvalid, std::vector<std::string>& outPaths)
{
    if (moduleIndex >= program.modules.size()) {
        outPaths.clear();
        return true;
    }
    return BuildCacheDetail::collectEmbedAssetPathsRange(program, moduleIndex, moduleIndex + 1U, ast, strings,
                                                         stopOnInvalid, outPaths, /*includeSymlinkPaths=*/false);
}

std::optional<std::string> resolveAndHashCompilerBinary(std::string_view ccArg, const std::filesystem::path& cacheDir)
{
    const auto resolvedCc = BuildCacheDetail::resolveExecutableInPath(ccArg);
    if (!resolvedCc) {
        return std::nullopt;
    }
    const std::string ccSlot = "cc_" + sha256Hex(resolvedCc->string()).substr(0U, 16U);
    const auto ccHash = BuildCacheDetail::sha256BinaryMemoized(*resolvedCc, cacheDir, ccSlot);
    if (!ccHash) {
        return std::nullopt;
    }
    return resolvedCc->string() + "\n" + *ccHash;
}

bool readBoundedRegularFile(const std::filesystem::path& path, std::string& outBytes, uintmax_t maxBytes)
{
    return BuildCacheDetail::readRegularFileBytes(path, outBytes, maxBytes, /*noFollow=*/false);
}

bool readBoundedRegularFileNoFollow(const std::filesystem::path& path, std::string& outBytes, uintmax_t maxBytes)
{
    return BuildCacheDetail::readRegularFileBytes(path, outBytes, maxBytes, /*noFollow=*/true);
}

bool writeTextFileAtomic(const std::filesystem::path& dstPath, std::string_view content)
{
    return BuildCacheDetail::writeFileAtomicRaw(dstPath, content, /*executable=*/false);
}

bool copyFileAtomic(const std::filesystem::path& srcPath, const std::filesystem::path& dstPath, bool executable)
{
    std::string bytes;
    if (!BuildCacheDetail::readRegularFileBytes(srcPath, bytes, BuildCacheDetail::kMaxHashFileBytes)) {
        return false;
    }
    return BuildCacheDetail::writeFileAtomicRaw(dstPath, bytes, executable);
}

std::optional<std::string> computeBuildCacheKey(const Program& program, const AstPool& ast,
                                                const SourceManager& sources, const StringPool& strings,
                                                const BuildCacheRequest& req, bool cliNoCache,
                                                const std::filesystem::path& cacheDir)
{
    if (isBuildCacheDisabled(cliNoCache) || req.keepC) {
        return std::nullopt;
    }
    if (programHasExternalFfi(program, ast, strings)) {
        return std::nullopt;
    }
    const auto exeHash = runningCompilerFingerprint(cacheDir);
    if (!exeHash) {
        return std::nullopt;
    }

    std::string payload;
    payload.reserve(4096U);

    const std::string_view schema =
        (req.command == "check") ? BuildCacheDetail::kCheckSchema : BuildCacheDetail::kBuildSchema;
    BuildCacheDetail::appendField(payload, "schema", schema);
    BuildCacheDetail::appendField(payload, "compiler_exe", *exeHash);
    BuildCacheDetail::appendField(payload, "command", req.command);
    BuildCacheDetail::appendField(payload, "backend", req.backend);
    BuildCacheDetail::appendField(payload, "target", req.targetTriple);
    BuildCacheDetail::appendField(payload, "emit_kind", req.emitKind);
    BuildCacheDetail::appendField(payload, "emit_obj", req.emitObj ? "1" : "0");
    BuildCacheDetail::appendField(payload, "release", req.releaseMode ? "1" : "0");
    BuildCacheDetail::appendField(payload, "symbols", req.debugSymbols ? "1" : "0");
    BuildCacheDetail::appendField(payload, "debug_info", req.debugInfo ? "1" : "0");
    BuildCacheDetail::appendField(payload, "has_header", req.hasHeader ? "1" : "0");
    if (req.hasHeader) {
        BuildCacheDetail::appendField(payload, "header_path",
                                      BuildCacheDetail::normalizeAbsolutePath(req.headerPath).string());
    }
    if (req.hasCppHeader) {
        BuildCacheDetail::appendField(payload, "has_cpp_header", "1");
        BuildCacheDetail::appendField(payload, "cpp_header_path",
                                      BuildCacheDetail::normalizeAbsolutePath(req.cppHeaderPath).string());
    }
    BuildCacheDetail::appendField(payload, "export_prefix", req.exportPrefix);
    BuildCacheDetail::appendField(payload, "offline", req.offline ? "1" : "0");
    BuildCacheDetail::appendField(payload, "env_std", BuildCacheDetail::envValue("STRIA_STD_DIR"));

    if (req.backend == "c") {
        BuildCacheDetail::appendField(payload, "cc_arg", req.ccArg);
        BuildCacheDetail::appendField(payload, "env_path", BuildCacheDetail::envValue("PATH"));
        BuildCacheDetail::appendField(payload, "env_cc", BuildCacheDetail::envValue("CC"));
        BuildCacheDetail::appendField(payload, "env_cxx", BuildCacheDetail::envValue("CXX"));
        BuildCacheDetail::appendField(payload, "env_cflags", BuildCacheDetail::envValue("CFLAGS"));
        BuildCacheDetail::appendField(payload, "env_cxxflags", BuildCacheDetail::envValue("CXXFLAGS"));
        BuildCacheDetail::appendField(payload, "env_ldflags", BuildCacheDetail::envValue("LDFLAGS"));

        const auto resolvedCc = BuildCacheDetail::resolveExecutableInPath(req.ccArg);
        if (!resolvedCc) {
            return std::nullopt;
        }
        const std::string ccSlot = "cc_" + sha256Hex(resolvedCc->string()).substr(0U, 16U);
        const auto ccHash = BuildCacheDetail::sha256BinaryMemoized(*resolvedCc, cacheDir, ccSlot);
        if (!ccHash) {
            return std::nullopt;
        }
        BuildCacheDetail::appendField(payload, "cc_resolved", resolvedCc->string());
        BuildCacheDetail::appendField(payload, "cc_sha256", *ccHash);

        if (req.emitKind == "staticlib") {
            const auto resolvedAr = BuildCacheDetail::resolveExecutableInPath("ar");
            if (!resolvedAr) {
                return std::nullopt;
            }
            const std::string arSlot = "ar_" + sha256Hex(resolvedAr->string()).substr(0U, 16U);
            const auto arHash = BuildCacheDetail::sha256BinaryMemoized(*resolvedAr, cacheDir, arSlot);
            if (!arHash) {
                return std::nullopt;
            }
            BuildCacheDetail::appendField(payload, "ar_resolved", resolvedAr->string());
            BuildCacheDetail::appendField(payload, "ar_sha256", *arHash);
        }
    }

    if (!req.depOverrides.empty()) {
        std::vector<std::pair<std::string, std::string>> sortedOverrides;
        sortedOverrides.reserve(req.depOverrides.size());
        for (const auto& [name, depPath] : req.depOverrides) {
            sortedOverrides.emplace_back(name, BuildCacheDetail::normalizeAbsolutePath(depPath).string());
        }
        std::sort(sortedOverrides.begin(), sortedOverrides.end());
        for (const auto& [name, normPath] : sortedOverrides) {
            BuildCacheDetail::appendField(payload, "override_name", name);
            BuildCacheDetail::appendField(payload, "override_path", normPath);
        }
    }

    // Collect and hash root manifest and any path-dependency manifests in sorted order.
    std::set<std::string> manifestPaths;
    if (program.manifest && !program.manifest->manifestPath.empty()) {
        const auto normMf = BuildCacheDetail::normalizeAbsolutePath(program.manifest->manifestPath);
        manifestPaths.insert(normMf.string());
        for (const auto& dep : program.manifest->pathDeps) {
            const auto depMf = dep.path / "stria.toml";
            std::error_code ec;
            if (std::filesystem::is_regular_file(depMf, ec)) {
                manifestPaths.insert(BuildCacheDetail::normalizeAbsolutePath(depMf).string());
            }
        }
    }
    for (const auto& lm : program.modules) {
        if (!lm.packageRoot.empty()) {
            const auto pkgMf = lm.packageRoot / "stria.toml";
            std::error_code ec;
            if (std::filesystem::is_regular_file(pkgMf, ec)) {
                manifestPaths.insert(BuildCacheDetail::normalizeAbsolutePath(pkgMf).string());
            }
        }
    }
    for (const auto& mfPath : manifestPaths) {
        const auto mfHash = sha256RegularFileHex(mfPath);
        if (!mfHash) {
            return std::nullopt;
        }
        BuildCacheDetail::appendField(payload, "manifest_path", mfPath);
        BuildCacheDetail::appendField(payload, "manifest_sha256", *mfHash);
    }

    // Hash entry module key and every loaded module sorted by logical key.
    auto moduleLogicalKey = [](const LoadedModule& lm) -> std::string {
        return lm.pathStr + "\t" + BuildCacheDetail::normalizeAbsolutePath(lm.filePath).string();
    };
    if (program.entryModuleId < program.modules.size()) {
        BuildCacheDetail::appendField(payload, "entry_mod", moduleLogicalKey(program.modules[program.entryModuleId]));
    } else {
        return std::nullopt;
    }

    struct ModuleEntry
    {
        std::string key;
        std::string meta;
        std::string contentHash;
    };
    std::vector<ModuleEntry> entries;
    entries.reserve(program.modules.size());

    for (const auto& lm : program.modules) {
        if (lm.fileId == kInvalidFile) {
            return std::nullopt;
        }
        ModuleEntry entry;
        entry.key = moduleLogicalKey(lm);
        entry.contentHash = sha256Hex(sources.file(lm.fileId).content);

        std::string meta;
        meta += lm.packageLocalPath;
        meta.push_back('\t');
        meta += lm.depAlias;
        meta.push_back('\t');
        meta.push_back(lm.isStd ? '1' : '0');
        meta.push_back(lm.fromPathDep ? '1' : '0');
        meta.push_back(lm.packageFfiAllowed ? '1' : '0');
        meta.push_back(lm.depFfiAllowed ? '1' : '0');
        meta.push_back(lm.depHasFfiManifest ? '1' : '0');

        std::vector<std::string> impEdges;
        impEdges.reserve(lm.imports.size());
        for (const auto& imp : lm.imports) {
            std::string edge;
            if (imp.alias != kInvalidSym) {
                edge.append(strings.view(imp.alias));
            }
            edge.push_back('=');
            if (imp.targetModuleId < program.modules.size()) {
                edge.append(moduleLogicalKey(program.modules[imp.targetModuleId]));
            }
            impEdges.push_back(std::move(edge));
        }
        std::sort(impEdges.begin(), impEdges.end());
        for (const auto& edge : impEdges) {
            meta.push_back('\n');
            meta.append(edge);
        }
        entry.meta = std::move(meta);
        entries.push_back(std::move(entry));
    }

    std::sort(entries.begin(), entries.end(), [](const ModuleEntry& a, const ModuleEntry& b) {
        if (a.key != b.key) {
            return a.key < b.key;
        }
        return a.contentHash < b.contentHash;
    });

    for (const auto& entry : entries) {
        BuildCacheDetail::appendField(payload, "mod_key", entry.key);
        BuildCacheDetail::appendField(payload, "mod_meta", entry.meta);
        BuildCacheDetail::appendField(payload, "mod_sha256", entry.contentHash);
    }

    // Hash every embedded asset referenced by active declarations so asset edits invalidate cached builds.
    std::vector<std::string> embedPaths;
    if (!collectEmbedAssetPaths(program, ast, strings, /*stopOnInvalid=*/true, embedPaths)) {
        return std::nullopt;
    }
    for (const auto& ep : embedPaths) {
        const auto eh = BuildCacheDetail::sha256FileStreamHex(ep, BuildCacheDetail::kMaxEmbedHashBytes, false, true);
        if (!eh) {
            return std::nullopt;
        }
        BuildCacheDetail::appendField(payload, "embed_path", ep);
        BuildCacheDetail::appendField(payload, "embed_sha256", *eh);
    }

    return sha256Hex(payload);
}

std::filesystem::path buildStampPath(const std::filesystem::path& cacheDir, const std::filesystem::path& outputPath)
{
    const std::string key = sha256Hex(BuildCacheDetail::normalizeAbsolutePath(outputPath).string());
    return cacheDir / "build" / (key + ".stamp");
}

std::filesystem::path runCachedBinPath(const std::filesystem::path& cacheDir, std::string_view inputHash)
{
    if (!BuildCacheDetail::isHex64Lower(inputHash)) {
        return {};
    }
    return cacheDir / "run" / (std::string(inputHash) + ".bin");
}

std::filesystem::path runCachedStampPath(const std::filesystem::path& cacheDir, std::string_view inputHash)
{
    if (!BuildCacheDetail::isHex64Lower(inputHash)) {
        return {};
    }
    return cacheDir / "run" / (std::string(inputHash) + ".stamp");
}

std::filesystem::path checkStampPath(const std::filesystem::path& cacheDir, const std::filesystem::path& inputPath)
{
    const std::string key = sha256Hex(BuildCacheDetail::normalizeAbsolutePath(inputPath).string());
    return cacheDir / "check" / (key + ".stamp");
}

std::string formatBuildStamp(const BuildCacheStamp& stamp)
{
    std::string out;
    out.reserve(256U);
    out.append(BuildCacheDetail::kBuildSchema);
    out.push_back('\n');
    out.append("input_hash=");
    out.append(stamp.inputHash);
    out.push_back('\n');
    out.append("output_hash=");
    out.append(stamp.outputHash);
    out.push_back('\n');
    out.append("header_hash=");
    out.append(stamp.headerHash);
    out.push_back('\n');
    if (!stamp.cppHeaderHash.empty()) {
        out.append("cpp_header_hash=");
        out.append(stamp.cppHeaderHash);
        out.push_back('\n');
    }
    return out;
}

std::optional<BuildCacheStamp> parseBuildStamp(std::string_view text)
{
    const auto lines = BuildCacheDetail::splitLinesTrimCr(text);
    if ((lines.size() != 4U && lines.size() != 5U) || lines[0] != BuildCacheDetail::kBuildSchema) {
        return std::nullopt;
    }
    if (!lines[1].starts_with("input_hash=") || !lines[2].starts_with("output_hash=")
        || !lines[3].starts_with("header_hash=")) {
        return std::nullopt;
    }
    BuildCacheStamp stamp;
    stamp.inputHash = std::string(lines[1].substr(11U));
    stamp.outputHash = std::string(lines[2].substr(12U));
    stamp.headerHash = std::string(lines[3].substr(12U));
    if (lines.size() == 5U) {
        if (!lines[4].starts_with("cpp_header_hash=")) {
            return std::nullopt;
        }
        stamp.cppHeaderHash = std::string(lines[4].substr(16U));
    }
    if (!BuildCacheDetail::isHex64Lower(stamp.inputHash) || !BuildCacheDetail::isHex64Lower(stamp.outputHash)) {
        return std::nullopt;
    }
    if (!stamp.headerHash.empty() && !BuildCacheDetail::isHex64Lower(stamp.headerHash)) {
        return std::nullopt;
    }
    if (!stamp.cppHeaderHash.empty() && !BuildCacheDetail::isHex64Lower(stamp.cppHeaderHash)) {
        return std::nullopt;
    }
    return stamp;
}

bool verifyBuildCacheHit(const std::filesystem::path& stampPath, std::string_view expectedInputHash,
                         const std::filesystem::path& outputPath, bool requireExecutable,
                         const std::filesystem::path& headerPath, bool noFollowOutput,
                         const std::filesystem::path& cppHeaderPath)
{
    if (stampPath.empty() || outputPath.empty() || !BuildCacheDetail::isHex64Lower(expectedInputHash)) {
        return false;
    }
    std::string stampText;
    if (!BuildCacheDetail::readRegularFileBytes(stampPath, stampText, BuildCacheDetail::kMaxMetaFileBytes,
                                                /*noFollow=*/true)) {
        return false;
    }
    const auto stamp = parseBuildStamp(stampText);
    if (!stamp || stamp->inputHash != expectedInputHash) {
        return false;
    }
    if (requireExecutable && !BuildCacheDetail::isFileExecutable(outputPath)) {
        return false;
    }
    const auto actualOutHash =
        noFollowOutput ? sha256RegularFileHexNoFollow(outputPath) : sha256RegularFileHex(outputPath);
    if (!actualOutHash || *actualOutHash != stamp->outputHash) {
        return false;
    }
    if (!headerPath.empty()) {
        if (stamp->headerHash.empty()) {
            return false;
        }
        const auto actualHdrHash = sha256RegularFileHex(headerPath);
        if (!actualHdrHash || *actualHdrHash != stamp->headerHash) {
            return false;
        }
    } else if (!stamp->headerHash.empty()) {
        return false;
    }
    if (!cppHeaderPath.empty()) {
        if (stamp->cppHeaderHash.empty()) {
            return false;
        }
        const auto actualCppHdrHash = sha256RegularFileHex(cppHeaderPath);
        if (!actualCppHdrHash || *actualCppHdrHash != stamp->cppHeaderHash) {
            return false;
        }
    } else if (!stamp->cppHeaderHash.empty()) {
        return false;
    }
    return true;
}

bool storeBuildCacheStamp(const std::filesystem::path& stampPath, std::string_view inputHash,
                          const std::filesystem::path& outputPath, const std::filesystem::path& headerPath,
                          const std::filesystem::path& cppHeaderPath)
{
    if (stampPath.empty() || !BuildCacheDetail::isHex64Lower(inputHash)) {
        return false;
    }
    const auto outHash = sha256RegularFileHex(outputPath);
    if (!outHash) {
        return false;
    }
    BuildCacheStamp stamp;
    stamp.inputHash = std::string(inputHash);
    stamp.outputHash = *outHash;
    if (!headerPath.empty()) {
        const auto hdrHash = sha256RegularFileHex(headerPath);
        if (!hdrHash) {
            return false;
        }
        stamp.headerHash = *hdrHash;
    }
    if (!cppHeaderPath.empty()) {
        const auto cppHdrHash = sha256RegularFileHex(cppHeaderPath);
        if (!cppHdrHash) {
            return false;
        }
        stamp.cppHeaderHash = *cppHdrHash;
    }
    const std::string text = formatBuildStamp(stamp);
    return BuildCacheDetail::writeFileAtomicRaw(stampPath, text, /*executable=*/false);
}

bool storeRunCachedArtifact(const std::filesystem::path& cacheDir, std::string_view inputHash,
                            const std::filesystem::path& builtBinPath)
{
    if (!BuildCacheDetail::isHex64Lower(inputHash)) {
        return false;
    }
    std::string binBytes;
    if (!BuildCacheDetail::readRegularFileBytes(builtBinPath, binBytes, BuildCacheDetail::kMaxHashFileBytes)
        || binBytes.empty()) {
        return false;
    }
    const std::filesystem::path cachedBin = runCachedBinPath(cacheDir, inputHash);
    const std::filesystem::path cachedStamp = runCachedStampPath(cacheDir, inputHash);
    if (cachedBin.empty() || cachedStamp.empty()) {
        return false;
    }
    if (!BuildCacheDetail::writeFileAtomicRaw(cachedBin, binBytes, /*executable=*/true)) {
        return false;
    }
    BuildCacheStamp stamp;
    stamp.inputHash = std::string(inputHash);
    stamp.outputHash = sha256Hex(binBytes);
    return BuildCacheDetail::writeFileAtomicRaw(cachedStamp, formatBuildStamp(stamp), /*executable=*/false);
}

std::optional<CheckCacheStamp> verifyCheckCacheHit(const std::filesystem::path& stampPath,
                                                   std::string_view expectedInputHash)
{
    if (stampPath.empty() || !BuildCacheDetail::isHex64Lower(expectedInputHash)) {
        return std::nullopt;
    }
    std::string text;
    if (!BuildCacheDetail::readRegularFileBytes(stampPath, text, BuildCacheDetail::kMaxMetaFileBytes,
                                                /*noFollow=*/true)) {
        return std::nullopt;
    }
    const auto lines = BuildCacheDetail::splitLinesTrimCr(text);
    if (lines.size() != 5U || lines[0] != BuildCacheDetail::kCheckSchema) {
        return std::nullopt;
    }
    if (!lines[1].starts_with("input_hash=") || !lines[2].starts_with("modules=") || !lines[3].starts_with("types=")
        || !lines[4].starts_with("fns=")) {
        return std::nullopt;
    }
    CheckCacheStamp stamp;
    stamp.inputHash = std::string(lines[1].substr(11U));
    if (stamp.inputHash != expectedInputHash) {
        return std::nullopt;
    }
    if (!BuildCacheDetail::parseU64Strict(lines[2].substr(8U), stamp.moduleCount)
        || !BuildCacheDetail::parseU64Strict(lines[3].substr(6U), stamp.typeCount)
        || !BuildCacheDetail::parseU64Strict(lines[4].substr(4U), stamp.fnCount)) {
        return std::nullopt;
    }
    return stamp;
}

bool storeCheckCacheStamp(const std::filesystem::path& stampPath, const CheckCacheStamp& stamp)
{
    if (stampPath.empty() || !BuildCacheDetail::isHex64Lower(stamp.inputHash)) {
        return false;
    }
    std::string out;
    out.reserve(160U);
    out.append(BuildCacheDetail::kCheckSchema);
    out.push_back('\n');
    out.append("input_hash=");
    out.append(stamp.inputHash);
    out.push_back('\n');
    out.append("modules=");
    out.append(std::to_string(stamp.moduleCount));
    out.push_back('\n');
    out.append("types=");
    out.append(std::to_string(stamp.typeCount));
    out.push_back('\n');
    out.append("fns=");
    out.append(std::to_string(stamp.fnCount));
    out.push_back('\n');
    return BuildCacheDetail::writeFileAtomicRaw(stampPath, out, /*executable=*/false);
}

} // namespace Stria
