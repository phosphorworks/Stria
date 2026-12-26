// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "CacheDir.h"

#include "Manifest.h"

#include <unistd.h>

#include <cstdlib>
#include <system_error>

namespace Stria {

namespace CacheDirDetail {

constexpr uint64_t kFnv1aOffset = 14695981039346656037ULL;
constexpr uint64_t kFnv1aPrime = 1099511628211ULL;

std::filesystem::path& mutableProcessOverride()
{
    static thread_local std::filesystem::path s_override;
    return s_override;
}

std::filesystem::path stripTrailingSeparators(std::filesystem::path p)
{
    std::string s = p.lexically_normal().string();
    while (s.size() > 1U && s.back() == '/') {
        s.pop_back();
    }
    return std::filesystem::path(std::move(s));
}

std::filesystem::path cacheCanonicalOrSelf(const std::filesystem::path& p)
{
    if (p.empty()) {
        return {};
    }
    std::error_code ec;
    const auto canon = std::filesystem::weakly_canonical(p, ec);
    return stripTrailingSeparators(ec ? p : canon);
}

} // namespace CacheDirDetail

uint64_t hashFnv1a64(std::string_view data)
{
    uint64_t h = CacheDirDetail::kFnv1aOffset;
    mixFnv1a64(h, data);
    return h;
}

void mixFnv1a64(uint64_t& state, std::string_view data)
{
    for (unsigned char c : data) {
        state ^= static_cast<uint64_t>(c);
        state *= CacheDirDetail::kFnv1aPrime;
    }
}

std::string formatHexU64(uint64_t value)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<size_t>(i)] = kHex[value & 0xFULL];
        value >>= 4U;
    }
    return out;
}

std::filesystem::path resolveProjectRoot(const std::filesystem::path& inputPath)
{
    std::error_code ec;
    if (inputPath.empty()) {
        const auto cwd = std::filesystem::current_path(ec);
        return ec ? std::filesystem::path(".") : CacheDirDetail::cacheCanonicalOrSelf(cwd);
    }

    const std::filesystem::path resolved = CacheDirDetail::cacheCanonicalOrSelf(inputPath);
    if (std::filesystem::is_directory(resolved, ec)) {
        return resolved;
    }

    const std::filesystem::path parent =
        resolved.has_parent_path() ? resolved.parent_path() : std::filesystem::path(".");
    if (resolved.filename() == "stria.toml") {
        return CacheDirDetail::cacheCanonicalOrSelf(parent);
    }

    if (const auto manifestPath = findManifestUpward(parent); manifestPath.has_value()) {
        return CacheDirDetail::cacheCanonicalOrSelf(manifestPath->parent_path());
    }
    return CacheDirDetail::cacheCanonicalOrSelf(parent);
}

std::filesystem::path resolveProjectCacheDir(const std::filesystem::path& projectRoot,
                                             std::string_view explicitOverride)
{
    if (!explicitOverride.empty()) {
        return std::filesystem::path(explicitOverride);
    }
    const auto& procOverride = CacheDirDetail::mutableProcessOverride();
    if (!procOverride.empty()) {
        return procOverride;
    }
    if (const char* envDir = std::getenv("STRIA_CACHE_DIR"); envDir != nullptr && envDir[0] != '\0') {
        return std::filesystem::path(envDir);
    }

    std::filesystem::path keyPath = CacheDirDetail::cacheCanonicalOrSelf(projectRoot);
    if (keyPath.empty()) {
        std::error_code ec;
        keyPath = CacheDirDetail::cacheCanonicalOrSelf(std::filesystem::current_path(ec));
    }
    const std::string projectHash = formatHexU64(hashFnv1a64(keyPath.string()));

    if (const char* xdg = std::getenv("XDG_CACHE_HOME"); xdg != nullptr && xdg[0] != '\0') {
        const std::filesystem::path xdgPath(xdg);
        if (xdgPath.is_absolute()) {
            return xdgPath / "stria" / projectHash;
        }
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        const std::filesystem::path homePath(home);
        if (homePath.is_absolute()) {
            return homePath / ".cache" / "stria" / projectHash;
        }
    }

    std::error_code ec;
    const auto tmp = std::filesystem::temp_directory_path(ec);
    const std::filesystem::path base = (!ec && !tmp.empty()) ? tmp : std::filesystem::path("/tmp");
    return base / ("stria-cache-" + std::to_string(static_cast<unsigned long>(::getuid()))) / projectHash;
}

void setProcessCacheDirOverride(const std::filesystem::path& dir)
{
    CacheDirDetail::mutableProcessOverride() = dir;
}

std::filesystem::path processCacheDirOverride()
{
    return CacheDirDetail::mutableProcessOverride();
}

ScopedCacheDirOverride::ScopedCacheDirOverride(const std::filesystem::path& dir)
{
    if (!dir.empty()) {
        m_prev = CacheDirDetail::mutableProcessOverride();
        CacheDirDetail::mutableProcessOverride() = dir;
        m_active = true;
    }
}

ScopedCacheDirOverride::~ScopedCacheDirOverride()
{
    if (m_active) {
        CacheDirDetail::mutableProcessOverride() = m_prev;
    }
}

} // namespace Stria
