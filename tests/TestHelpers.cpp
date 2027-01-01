// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

#include "SelfHostTestHelpers.h"

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace StriaTestDetail {

class CacheKeyHasher128
{
public:
    void update(const void* data, size_t len)
    {
        const auto* bytes = static_cast<const uint8_t*>(data);
        size_t i = 0U;
        while (i + 8U <= len) {
            uint64_t word = 0U;
            std::memcpy(&word, bytes + i, sizeof(word));
            mixWord(word);
            i += 8U;
        }
        if (i < len) {
            uint64_t tail = 0U;
            for (size_t shift = 0U; i < len; ++i, shift += 8U) {
                tail |= static_cast<uint64_t>(bytes[i]) << shift;
            }
            mixWord(tail ^ (static_cast<uint64_t>(len & 7U) << 56U));
        }
    }

    void mixWord(uint64_t word)
    {
        m_lo ^= word;
        m_lo *= 0x9e3779b97f4a7c15ULL;
        m_lo ^= (m_lo >> 32U);
        m_hi ^= (word + m_lo);
        m_hi *= 0xbf58476d1ce4e5b9ULL;
        m_hi ^= (m_hi >> 31U);
        m_lo ^= (m_hi >> 29U);
    }

    void updateU64(uint64_t value)
    {
        uint8_t buf[8];
        for (size_t i = 0; i < 8; ++i) {
            buf[i] = static_cast<uint8_t>((value >> (i * 8U)) & 0xFFULL);
        }
        update(buf, sizeof(buf));
    }

    void updateField(std::string_view tag, std::string_view value)
    {
        updateU64(static_cast<uint64_t>(tag.size()));
        update(tag.data(), tag.size());
        updateU64(static_cast<uint64_t>(value.size()));
        update(value.data(), value.size());
    }

    bool updateFile(std::string_view label, const std::filesystem::path& filePath, std::string& errOut)
    {
        std::ifstream in(filePath, std::ios::binary);
        if (!in) {
            errOut = "cannot open file for cache key: " + filePath.string();
            return false;
        }
        std::error_code ec;
        const uint64_t fileSize = std::filesystem::file_size(filePath, ec);
        if (ec) {
            errOut = "cannot stat file for cache key: " + filePath.string() + ": " + ec.message();
            return false;
        }
        updateField("file", label);
        updateU64(fileSize);

        std::array<char, 65536> buf{};
        uint64_t totalRead = 0;
        while (in) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const std::streamsize got = in.gcount();
            if (got > 0) {
                update(buf.data(), static_cast<size_t>(got));
                totalRead += static_cast<uint64_t>(got);
            }
        }
        if (in.bad() || !in.eof() || totalRead != fileSize) {
            errOut = "failed reading file for cache key: " + filePath.string();
            return false;
        }
        return true;
    }

    std::string hexDigest() const
    {
        constexpr char kHex[] = "0123456789abcdef";
        std::string out(32, '0');
        for (size_t i = 0; i < 16; ++i) {
            const unsigned shift = static_cast<unsigned>((15U - i) * 4U);
            out[i] = kHex[(m_hi >> shift) & 0xFULL];
            out[16 + i] = kHex[(m_lo >> shift) & 0xFULL];
        }
        return out;
    }

private:
    uint64_t m_hi = 0x6c62272e07bb0142ULL;
    uint64_t m_lo = 0x62b821756295c58dULL;
};

class FileLockGuard
{
public:
    FileLockGuard() = default;
    ~FileLockGuard()
    {
        unlock();
    }
    FileLockGuard(const FileLockGuard&) = delete;
    FileLockGuard& operator=(const FileLockGuard&) = delete;

    bool lock(const std::filesystem::path& lockPath, std::string& errOut)
    {
        unlock();
        const int fd = ::open(lockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (fd < 0) {
            errOut = "cannot open lock file " + lockPath.string() + ": " + std::strerror(errno);
            return false;
        }
        while (::flock(fd, LOCK_EX) != 0) {
            if (errno != EINTR) {
                errOut = "flock failed on " + lockPath.string() + ": " + std::strerror(errno);
                ::close(fd);
                return false;
            }
        }
        m_fd = fd;
        return true;
    }

    void unlock()
    {
        if (m_fd >= 0) {
            ::flock(m_fd, LOCK_UN);
            ::close(m_fd);
            m_fd = -1;
        }
    }

private:
    int m_fd = -1;
};

class TempFileGuard
{
public:
    explicit TempFileGuard(std::filesystem::path filePath)
        : m_path(std::move(filePath))
    {
    }
    ~TempFileGuard()
    {
        if (!m_path.empty()) {
            std::error_code ec;
            std::filesystem::remove(m_path, ec);
        }
    }
    TempFileGuard(const TempFileGuard&) = delete;
    TempFileGuard& operator=(const TempFileGuard&) = delete;

    void release()
    {
        m_path.clear();
    }

    const std::filesystem::path& path() const
    {
        return m_path;
    }

private:
    std::filesystem::path m_path;
};

std::string makeUniqueTempTag()
{
    static std::atomic<uint64_t> s_counter{0};
    const uint64_t seq = s_counter.fetch_add(1, std::memory_order_relaxed);
    return std::to_string(static_cast<long long>(::getpid())) + "_" + std::to_string(seq);
}

bool isRegularFile(const std::filesystem::path& filePath)
{
    std::error_code ec;
    return std::filesystem::is_regular_file(filePath, ec) && !ec;
}

bool isExecutableFile(const std::filesystem::path& filePath)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(filePath, ec) || ec) {
        return false;
    }
    return ::access(filePath.c_str(), X_OK) == 0;
}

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

bool isStaticElf64X8664(const std::filesystem::path& filePath)
{
    std::string bytes;
    if (!StriaSelfHost::readFileBytes(filePath, bytes) || bytes.size() < 64U) {
        return false;
    }
    // ELF64 little-endian ET_EXEC for x86-64.
    if (static_cast<uint8_t>(bytes[0]) != 0x7FU || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F') {
        return false;
    }
    if (static_cast<uint8_t>(bytes[4]) != 2U || static_cast<uint8_t>(bytes[5]) != 1U) {
        return false;
    }
    const uint16_t eType = readLe16(bytes, 16U);
    const uint16_t eMachine = readLe16(bytes, 18U);
    const uint64_t ePhoff = readLe64(bytes, 32U);
    const uint16_t ePhentsize = readLe16(bytes, 54U);
    const uint16_t ePhnum = readLe16(bytes, 56U);
    if (eType != 2U || eMachine != 62U || ePhoff == 0U || ePhentsize < 56U || ePhnum == 0U) {
        return false;
    }
    const uint64_t phEnd = ePhoff + (static_cast<uint64_t>(ePhentsize) * static_cast<uint64_t>(ePhnum));
    if (phEnd < ePhoff || phEnd > static_cast<uint64_t>(bytes.size())) {
        return false;
    }
    bool sawLoad = false;
    for (uint16_t i = 0; i < ePhnum; ++i) {
        const size_t off = static_cast<size_t>(ePhoff + (static_cast<uint64_t>(i) * static_cast<uint64_t>(ePhentsize)));
        const uint32_t pType = readLe32(bytes, off);
        if (pType == 3U) { // PT_INTERP
            return false;
        }
        if (pType == 1U) { // PT_LOAD
            sawLoad = true;
        }
    }
    return sawLoad;
}

std::string resolveExecutablePath(std::string_view exe)
{
    if (exe.empty()) {
        return {};
    }
    std::error_code ec;
    if (exe.find('/') != std::string_view::npos) {
        const std::filesystem::path p(exe);
        const auto canon = std::filesystem::weakly_canonical(p, ec);
        return ec ? p.string() : canon.string();
    }
    const char* pathEnv = std::getenv("PATH");
    if (pathEnv == nullptr) {
        return std::string(exe);
    }
    std::stringstream ss(pathEnv);
    std::string dir;
    while (std::getline(ss, dir, ':')) {
        if (dir.empty()) {
            continue;
        }
        const auto cand = std::filesystem::path(dir) / std::string(exe);
        if (isExecutableFile(cand)) {
            const auto canon = std::filesystem::weakly_canonical(cand, ec);
            return ec ? cand.string() : canon.string();
        }
    }
    return std::string(exe);
}

std::vector<std::string> selfHostCompileFlags()
{
    std::vector<std::string> flags = {
        "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O0",
    };
    StriaSelfHost::addActiveSanitizerFlags(flags);
    return flags;
}

std::vector<std::string> selfHostLinkFlags()
{
    return {"-lm", "-pthread"};
}

std::expected<std::string, std::string> queryCompilerVersion(const std::string& cc, const std::string& resolvedCc)
{
    static std::mutex s_mu;
    static std::unordered_map<std::string, std::string> s_versions;
    const std::string memoKey = cc + '\0' + resolvedCc;
    {
        std::lock_guard<std::mutex> lk(s_mu);
        if (const auto it = s_versions.find(memoKey); it != s_versions.end()) {
            return it->second;
        }
    }

    const StriaTest::ProcResult res = StriaTest::runCommand({cc, "--version"});
    if (res.exitCode != 0) {
        return std::unexpected("failed to query C compiler version (" + cc + " --version): " + res.stderrText);
    }
    const std::string versionText = res.stdoutText + "\n" + res.stderrText;
    {
        std::lock_guard<std::mutex> lk(s_mu);
        s_versions.emplace(memoKey, versionText);
    }
    return versionText;
}

bool collectSortedStriaFiles(const std::filesystem::path& walkDir, const std::filesystem::path& sourceRoot,
                             std::vector<std::pair<std::string, std::filesystem::path>>& out, std::string& errOut)
{
    std::error_code ec;
    auto it = std::filesystem::recursive_directory_iterator(walkDir, ec);
    if (ec) {
        errOut = "failed to walk " + walkDir.string() + ": " + ec.message();
        return false;
    }
    for (; it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) {
            errOut = "failed to walk " + walkDir.string() + ": " + ec.message();
            return false;
        }
        const bool isDir = it->is_directory(ec);
        if (ec) {
            errOut = "failed to stat " + it->path().string() + ": " + ec.message();
            return false;
        }
        if (isDir && it->path().filename() == ".stria-cache") {
            it.disable_recursion_pending();
            continue;
        }
        const bool isReg = it->is_regular_file(ec);
        if (ec) {
            errOut = "failed to stat " + it->path().string() + ": " + ec.message();
            return false;
        }
        if (isReg && it->path().extension() == ".stria") {
            const auto rel = std::filesystem::relative(it->path(), sourceRoot, ec);
            if (ec) {
                errOut = "failed to resolve relative path under " + walkDir.string() + ": " + ec.message();
                return false;
            }
            out.emplace_back(rel.generic_string(), it->path());
        }
    }
    if (ec) {
        errOut = "failed to walk " + walkDir.string() + ": " + ec.message();
        return false;
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    return true;
}

std::expected<std::string, std::string> computeCacheKey(const std::filesystem::path& sourceRoot, const std::string& cc)
{
    const std::string resolvedCc = resolveExecutablePath(cc);

    static std::mutex s_keyMu;
    static std::unordered_map<std::string, std::string> s_keyMemo;
    const std::string memoKey = sourceRoot.string() + '\0' + cc + '\0' + resolvedCc;
    {
        std::lock_guard<std::mutex> lk(s_keyMu);
        if (const auto it = s_keyMemo.find(memoKey); it != s_keyMemo.end()) {
            return it->second;
        }
    }

    CacheKeyHasher128 hasher;
    hasher.updateField("format", "stria-selfhost-cache-v3");
    hasher.updateField("cc_name", cc);
    hasher.updateField("cc_path", resolvedCc);

    const auto versionRes = queryCompilerVersion(cc, resolvedCc);
    if (!versionRes.has_value()) {
        return std::unexpected(versionRes.error());
    }
    hasher.updateField("cc_version", *versionRes);

    for (const auto& flag : selfHostCompileFlags()) {
        hasher.updateField("cc_flag", flag);
    }
    for (const auto& flag : selfHostLinkFlags()) {
        hasher.updateField("ld_flag", flag);
    }

    std::string err;
    const std::filesystem::path striaBin(STRIA_BIN_PATH);
    if (!hasher.updateFile("stria_bin", striaBin, err)) {
        return std::unexpected(err);
    }

    const auto compilerDir = sourceRoot / "compiler";
    const auto manifestPath = compilerDir / "stria.toml";
    if (!hasher.updateFile("compiler/stria.toml", manifestPath, err)) {
        return std::unexpected(err);
    }

    const auto compilerSrcDir = compilerDir / "src";
    std::vector<std::pair<std::string, std::filesystem::path>> compilerSources;
    if (!collectSortedStriaFiles(compilerSrcDir, sourceRoot, compilerSources, err)) {
        return std::unexpected(err);
    }
    if (compilerSources.empty()) {
        return std::unexpected("no compiler .stria sources found under " + compilerSrcDir.string());
    }
    for (const auto& [relPath, fullPath] : compilerSources) {
        if (!hasher.updateFile(relPath, fullPath, err)) {
            return std::unexpected(err);
        }
    }

    const auto stdDir = sourceRoot / "std";
    std::vector<std::pair<std::string, std::filesystem::path>> stdSources;
    if (!collectSortedStriaFiles(stdDir, sourceRoot, stdSources, err)) {
        return std::unexpected(err);
    }
    if (stdSources.empty()) {
        return std::unexpected("no std .stria sources found under " + stdDir.string());
    }
    for (const auto& [relPath, fullPath] : stdSources) {
        if (!hasher.updateFile(relPath, fullPath, err)) {
            return std::unexpected(err);
        }
    }

    const std::string digest = hasher.hexDigest();
    {
        std::lock_guard<std::mutex> lk(s_keyMu);
        s_keyMemo.emplace(memoKey, digest);
    }
    return digest;
}

bool ensureStdSymlink(const std::filesystem::path& cacheDir, const std::filesystem::path& sourceStdDir,
                      std::string& errOut)
{
    const auto stdLink = cacheDir / "std";
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(stdLink, ec);
    if (!ec && std::filesystem::is_symlink(st)) {
        const auto target = std::filesystem::read_symlink(stdLink, ec);
        if (!ec && target == sourceStdDir) {
            return true;
        }
    } else if (!ec && std::filesystem::is_directory(st)) {
        std::filesystem::remove_all(stdLink, ec);
        if (ec) {
            errOut = "cannot remove stale std directory " + stdLink.string() + ": " + ec.message();
            return false;
        }
    }

    const auto tmpLink = cacheDir / (".std.tmp." + makeUniqueTempTag());
    ec.clear();
    std::filesystem::remove(tmpLink, ec);
    TempFileGuard tmpLinkGuard(tmpLink);

    ec.clear();
    std::filesystem::create_directory_symlink(sourceStdDir, tmpLink, ec);
    if (ec) {
        errOut = "cannot create temp std symlink " + tmpLink.string() + ": " + ec.message();
        return false;
    }

    std::filesystem::rename(tmpLink, stdLink, ec);
    if (ec) {
        errOut = "cannot publish std symlink " + stdLink.string() + ": " + ec.message();
        return false;
    }
    tmpLinkGuard.release();
    return true;
}

bool ensureStdSymlinkLocked(const std::filesystem::path& cacheDir, const std::filesystem::path& sourceStdDir,
                            std::string& errOut)
{
    const auto stdLink = cacheDir / "std";
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(stdLink, ec);
    if (!ec && std::filesystem::is_symlink(st)) {
        const auto target = std::filesystem::read_symlink(stdLink, ec);
        if (!ec && target == sourceStdDir) {
            return true;
        }
    }
    FileLockGuard stdLock;
    if (!stdLock.lock(cacheDir / ".std.lock", errOut)) {
        return false;
    }
    return ensureStdSymlink(cacheDir, sourceStdDir, errOut);
}

bool compileCachedSelfHostC(const std::filesystem::path& cPath, const std::string& cc,
                            const std::filesystem::path& outBin, std::string& errOut)
{
    std::vector<std::string> args = {cc};
    const auto compileFlags = selfHostCompileFlags();
    args.insert(args.end(), compileFlags.begin(), compileFlags.end());
    args.push_back(cPath.string());
    args.emplace_back("-o");
    args.push_back(outBin.string());
    const auto linkFlags = selfHostLinkFlags();
    args.insert(args.end(), linkFlags.begin(), linkFlags.end());

    const StriaTest::ProcResult res = StriaTest::runCommand(args);
    if (res.exitCode != 0 || !res.stderrText.empty()) {
        errOut = "C compile failed (" + cc + " -> " + outBin.filename().string() + "):\n" + res.stderrText;
        return false;
    }
    return true;
}

std::optional<std::filesystem::path> reusableBuiltSelfHostPath(const std::filesystem::path& sourceRoot)
{
#if defined(STRIA_SELFHOST_BIN_PATH) && defined(STRIA_SELFHOST_STAMP_PATH) && defined(STRIA_CMAKE_COMMAND)             \
    && defined(STRIA_BOOTSTRAP_BIN_PATH)
    const std::filesystem::path selfHostBin(STRIA_SELFHOST_BIN_PATH);
    const std::filesystem::path stampPath(STRIA_SELFHOST_STAMP_PATH);
    std::error_code ec;
    if (!isExecutableFile(selfHostBin) || !std::filesystem::is_regular_file(stampPath, ec) || ec) {
        return std::nullopt;
    }
    if (!isStaticElf64X8664(selfHostBin)) {
        return std::nullopt;
    }

    std::string recordedStamp;
    if (!StriaSelfHost::readFileBytes(stampPath, recordedStamp) || recordedStamp.empty()) {
        return std::nullopt;
    }

    std::string err;
    std::vector<std::pair<std::string, std::filesystem::path>> compilerSources;
    if (!collectSortedStriaFiles(sourceRoot / "compiler" / "src", sourceRoot, compilerSources, err)
        || compilerSources.empty()) {
        return std::nullopt;
    }
    std::sort(compilerSources.begin(), compilerSources.end(), [](const auto& a, const auto& b) {
        return a.second.generic_string() < b.second.generic_string();
    });

    std::vector<std::pair<std::string, std::filesystem::path>> stdSources;
    if (!collectSortedStriaFiles(sourceRoot / "std", sourceRoot, stdSources, err) || stdSources.empty()) {
        return std::nullopt;
    }
    std::sort(stdSources.begin(), stdSources.end(), [](const auto& a, const auto& b) {
        return a.second.generic_string() < b.second.generic_string();
    });

    std::vector<std::string> args;
    args.reserve(6U + compilerSources.size() + stdSources.size());
    args.emplace_back(STRIA_CMAKE_COMMAND);
    args.emplace_back("-E");
    args.emplace_back("sha256sum");
    args.emplace_back(STRIA_BOOTSTRAP_BIN_PATH);
    args.emplace_back((sourceRoot / "compiler" / "stria.toml").generic_string());
    for (const auto& [rel, full] : compilerSources) {
        (void)rel;
        args.emplace_back(full.generic_string());
    }
    for (const auto& [rel, full] : stdSources) {
        (void)rel;
        args.emplace_back(full.generic_string());
    }
    args.emplace_back(selfHostBin.generic_string());

    const StriaTest::ProcResult sumRes = StriaTest::runCommand(args);
    if (sumRes.exitCode == 0 && sumRes.stderrText.empty() && sumRes.stdoutText == recordedStamp) {
        return selfHostBin;
    }
    return std::nullopt;
#else
    (void)sourceRoot;
    return std::nullopt;
#endif
}

std::expected<StriaTest::SelfHostBinaries, std::string> ensureSelfHostImpl(const std::string& requestedCc,
                                                                           bool needNative)
{
    std::string cc = requestedCc;
    if (cc.empty()) {
        const auto compilers = StriaTest::detectCCompilers();
        if (compilers.empty()) {
            return std::unexpected("no host C compiler detected");
        }
        cc = compilers[0];
    }

    const std::filesystem::path sourceRoot(STRIA_SOURCE_DIR);
    const std::filesystem::path sourceStdDir = sourceRoot / "std";

    const auto keyRes = computeCacheKey(sourceRoot, cc);
    if (!keyRes.has_value()) {
        return std::unexpected(keyRes.error());
    }

    std::filesystem::path cacheDir = std::filesystem::path(STRIA_TEST_CACHE_DIR) / *keyRes;
    std::error_code ec;
    std::filesystem::create_directories(cacheDir, ec);
    if (ec) {
        return std::unexpected("cannot create test cache directory " + cacheDir.string() + ": " + ec.message());
    }
    {
        std::error_code canonEc;
        const auto canon = std::filesystem::weakly_canonical(cacheDir, canonEc);
        if (!canonEc && !canon.empty()) {
            cacheDir = canon;
        }
    }

    std::string err;
    if (!ensureStdSymlinkLocked(cacheDir, sourceStdDir, err)) {
        return std::unexpected(err);
    }

    const std::filesystem::path stdLink = cacheDir / "std";
    const std::filesystem::path gen1Path = cacheDir / "stria_gen1";
    const std::filesystem::path gen2Path = cacheDir / "stria_gen2";
    const std::filesystem::path gen1CPath = cacheDir / "gen1.c";
    const std::filesystem::path nativePath = cacheDir / "stria_native";

    // Use .native.lock for native reuse so callers never block on a slow gen1/gen2 C11 build.
    if (needNative) {
        FileLockGuard nativeLock;
        if (!nativeLock.lock(cacheDir / ".native.lock", err)) {
            return std::unexpected(err);
        }
        if (isExecutableFile(nativePath)) {
            const bool haveGen2 = isExecutableFile(gen1Path) && isExecutableFile(gen2Path) && isRegularFile(gen1CPath);
            return StriaTest::SelfHostBinaries{
                .cacheDir = cacheDir,
                .stdDir = stdLink,
                .gen1 = haveGen2 ? gen1Path : std::filesystem::path{},
                .gen2 = haveGen2 ? gen2Path : std::filesystem::path{},
                .gen1C = haveGen2 ? gen1CPath : std::filesystem::path{},
                .native = nativePath,
            };
        }
        if (const auto builtSelfHost = reusableBuiltSelfHostPath(sourceRoot); builtSelfHost.has_value()) {
            const std::filesystem::path nativeTmp = cacheDir / ("stria_native.tmp." + makeUniqueTempTag());
            std::filesystem::remove(nativeTmp, ec);
            ec.clear();
            TempFileGuard nativeTmpGuard(nativeTmp);
            std::filesystem::copy_file(*builtSelfHost, nativeTmpGuard.path(),
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (!ec) {
                std::filesystem::permissions(
                    nativeTmpGuard.path(),
                    std::filesystem::perms::owner_read | std::filesystem::perms::owner_write
                        | std::filesystem::perms::owner_exec | std::filesystem::perms::group_read
                        | std::filesystem::perms::group_exec | std::filesystem::perms::others_read
                        | std::filesystem::perms::others_exec,
                    std::filesystem::perm_options::replace, ec);
            }
            if (!ec && isExecutableFile(nativeTmpGuard.path())) {
                std::filesystem::rename(nativeTmpGuard.path(), nativePath, ec);
                if (!ec && isExecutableFile(nativePath)) {
                    nativeTmpGuard.release();
                    const bool haveGen2 =
                        isExecutableFile(gen1Path) && isExecutableFile(gen2Path) && isRegularFile(gen1CPath);
                    return StriaTest::SelfHostBinaries{
                        .cacheDir = cacheDir,
                        .stdDir = stdLink,
                        .gen1 = haveGen2 ? gen1Path : std::filesystem::path{},
                        .gen2 = haveGen2 ? gen2Path : std::filesystem::path{},
                        .gen1C = haveGen2 ? gen1CPath : std::filesystem::path{},
                        .native = nativePath,
                    };
                }
            }
        }
        // Release .native.lock before taking .build.lock to keep a strict lock order (.build.lock -> .native.lock).
        nativeLock.unlock();
    }

    FileLockGuard lockGuard;
    if (!lockGuard.lock(cacheDir / ".build.lock", err)) {
        return std::unexpected(err);
    }

    const bool haveGen2 = isExecutableFile(gen1Path) && isExecutableFile(gen2Path) && isRegularFile(gen1CPath);
    const bool haveNative = isExecutableFile(nativePath);
    if (needNative && haveNative) {
        return StriaTest::SelfHostBinaries{
            .cacheDir = cacheDir,
            .stdDir = stdLink,
            .gen1 = haveGen2 ? gen1Path : std::filesystem::path{},
            .gen2 = haveGen2 ? gen2Path : std::filesystem::path{},
            .gen1C = haveGen2 ? gen1CPath : std::filesystem::path{},
            .native = nativePath,
        };
    }
    if (!needNative && haveGen2) {
        return StriaTest::SelfHostBinaries{
            .cacheDir = cacheDir,
            .stdDir = stdLink,
            .gen1 = gen1Path,
            .gen2 = gen2Path,
            .gen1C = gen1CPath,
            .native = haveNative ? nativePath : std::filesystem::path{},
        };
    }

    const std::string tempTag = makeUniqueTempTag();
    const std::filesystem::path workDir = cacheDir / (".work_" + tempTag);
    std::filesystem::remove_all(workDir, ec);
    ec.clear();
    std::filesystem::create_directories(workDir, ec);
    if (ec) {
        return std::unexpected("cannot create cache work directory " + workDir.string() + ": " + ec.message());
    }
    const StriaTest::TempDirGuard workGuard(workDir);

    const std::filesystem::path projDir = workDir / "compiler";
    if (!StriaSelfHost::copyDirExcludingCache(sourceRoot / "compiler", projDir, err)) {
        return std::unexpected("cannot copy compiler sources: " + err);
    }

    const std::vector<StriaTest::EnvOverride> stdEnv = {
        {"STRIA_STD_DIR", sourceStdDir.string()},
    };

    if (!haveGen2) {
        std::filesystem::remove(gen1CPath, ec);
        ec.clear();

        const std::filesystem::path bootC = workDir / "bootstrap.c";
        const StriaTest::ProcResult bootEmit =
            StriaTest::runCommandWithEnv({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", bootC.string()}, stdEnv);
        if (bootEmit.exitCode != 0 || !bootEmit.stderrText.empty()) {
            return std::unexpected("bootstrap emit-c failed (exit " + std::to_string(bootEmit.exitCode) + "):\n"
                                   + bootEmit.stderrText);
        }

        const std::filesystem::path gen1Tmp = cacheDir / ("stria_gen1.tmp." + makeUniqueTempTag());
        std::filesystem::remove(gen1Tmp, ec);
        TempFileGuard gen1TmpGuard(gen1Tmp);
        if (!compileCachedSelfHostC(bootC, cc, gen1TmpGuard.path(), err)) {
            return std::unexpected(err);
        }
        if (!isExecutableFile(gen1TmpGuard.path())) {
            return std::unexpected("stria_gen1 build did not produce an executable file: "
                                   + gen1TmpGuard.path().string());
        }

        const std::filesystem::path gen1CTmp = cacheDir / (".gen1." + makeUniqueTempTag() + ".c");
        std::filesystem::remove(gen1CTmp, ec);
        TempFileGuard gen1CTmpGuard(gen1CTmp);
        const StriaTest::ProcResult gen1Emit = StriaTest::runCommandWithEnv(
            {gen1TmpGuard.path().string(), "emit-c", projDir.string(), "-o", gen1CTmpGuard.path().string()}, stdEnv);
        if (gen1Emit.exitCode != 0 || !gen1Emit.stderrText.empty()) {
            return std::unexpected("gen1 emit-c failed (exit " + std::to_string(gen1Emit.exitCode) + "):\n"
                                   + gen1Emit.stderrText);
        }

        const std::filesystem::path gen2Tmp = cacheDir / ("stria_gen2.tmp." + makeUniqueTempTag());
        std::filesystem::remove(gen2Tmp, ec);
        TempFileGuard gen2TmpGuard(gen2Tmp);
        if (!compileCachedSelfHostC(gen1CTmpGuard.path(), cc, gen2TmpGuard.path(), err)) {
            return std::unexpected(err);
        }
        if (!isExecutableFile(gen2TmpGuard.path())) {
            return std::unexpected("stria_gen2 build did not produce an executable file: "
                                   + gen2TmpGuard.path().string());
        }

        ec.clear();
        std::filesystem::rename(gen1TmpGuard.path(), gen1Path, ec);
        if (ec) {
            return std::unexpected("cannot publish stria_gen1: " + ec.message());
        }
        gen1TmpGuard.release();

        std::filesystem::rename(gen2TmpGuard.path(), gen2Path, ec);
        if (ec) {
            return std::unexpected("cannot publish stria_gen2: " + ec.message());
        }
        gen2TmpGuard.release();

        std::filesystem::rename(gen1CTmpGuard.path(), gen1CPath, ec);
        if (ec) {
            return std::unexpected("cannot publish gen1.c: " + ec.message());
        }
        gen1CTmpGuard.release();
    }

    if (needNative) {
        FileLockGuard nativeLock;
        if (!nativeLock.lock(cacheDir / ".native.lock", err)) {
            return std::unexpected(err);
        }
        if (!isExecutableFile(nativePath)) {
            const std::filesystem::path native1Path = workDir / "stria_native1";
            const std::filesystem::path nativeTmp = cacheDir / ("stria_native.tmp." + makeUniqueTempTag());
            std::filesystem::remove(nativeTmp, ec);
            TempFileGuard nativeTmpGuard(nativeTmp);
            {
                const std::vector<StriaTest::EnvOverride> nativeEnv = {
                    {"STRIA_STD_DIR", sourceStdDir.string()},
                    {"PATH", std::string{}},
                };
                const StriaTest::ProcResult r1 = StriaTest::runCommandWithEnv(
                    {gen2Path.string(), "build-native", projDir.string(), "-o", native1Path.string()}, nativeEnv);
                if (r1.exitCode != 0 || !r1.stderrText.empty()) {
                    return std::unexpected("stria_native1 build-native failed (exit " + std::to_string(r1.exitCode)
                                           + "):\n" + r1.stderrText);
                }

                const StriaTest::ProcResult r2 = StriaTest::runCommandWithEnv(
                    {native1Path.string(), "build-native", projDir.string(), "-o", nativeTmpGuard.path().string()},
                    nativeEnv);
                if (r2.exitCode != 0 || !r2.stderrText.empty()) {
                    return std::unexpected("stria_native2 build-native failed (exit " + std::to_string(r2.exitCode)
                                           + "):\n" + r2.stderrText);
                }
            }
            if (!isExecutableFile(nativeTmpGuard.path())) {
                return std::unexpected("stria_native build did not produce an executable file: "
                                       + nativeTmpGuard.path().string());
            }
            std::string native1Bytes;
            std::string native2Bytes;
            if (!StriaSelfHost::readFileBytes(native1Path, native1Bytes)
                || !StriaSelfHost::readFileBytes(nativeTmpGuard.path(), native2Bytes)) {
                return std::unexpected("failed reading stria_native1 or stria_native2 for fixed-point check");
            }
            if (native1Bytes != native2Bytes) {
                return std::unexpected("stria_native1 and stria_native2 differ on C11-to-native fixed point");
            }

            ec.clear();
            std::filesystem::rename(nativeTmpGuard.path(), nativePath, ec);
            if (ec) {
                return std::unexpected("cannot publish stria_native: " + ec.message());
            }
            nativeTmpGuard.release();
        }
    }

    const bool finalHasNative = isExecutableFile(nativePath);
    if (needNative && !finalHasNative) {
        return std::unexpected("stria_native missing or not executable after publish: " + nativePath.string());
    }
    return StriaTest::SelfHostBinaries{
        .cacheDir = cacheDir,
        .stdDir = stdLink,
        .gen1 = gen1Path,
        .gen2 = gen2Path,
        .gen1C = gen1CPath,
        .native = finalHasNative ? nativePath : std::filesystem::path{},
    };
}

} // namespace StriaTestDetail

namespace StriaTest {

std::expected<SelfHostBinaries, std::string> ensureSelfHostGen2(const std::string& cc)
{
    return StriaTestDetail::ensureSelfHostImpl(cc, false);
}

std::expected<SelfHostBinaries, std::string> ensureSelfHostNative(const std::string& cc)
{
    return StriaTestDetail::ensureSelfHostImpl(cc, true);
}

} // namespace StriaTest

#endif
