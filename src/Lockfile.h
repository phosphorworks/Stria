// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Manifest.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Stria {

struct LockPackage
{
    std::string name;
    std::string source;
    std::string digest;
    std::string subdir = {};
};

struct Lockfile
{
    uint32_t version = 1;
    std::vector<LockPackage> packages;
};

struct LockError
{
    std::string code;
    std::string message;
};

// Streaming FIPS 180-4 SHA-256 hasher with O(1) memory footprint.
class Sha256
{
public:
    Sha256();

    void reset();
    void update(const uint8_t* data, size_t len);
    void update(std::string_view sv);
    void updateU64(uint64_t v);
    std::string finalHex();

private:
    static constexpr uint32_t rotr(uint32_t x, unsigned n)
    {
        return (x >> n) | (x << (32U - n));
    }

    void transform(const uint8_t block[64]);

    std::array<uint32_t, 8> m_state{};
    std::array<uint8_t, 64> m_buf{};
    uint64_t m_bitCount = 0;
    size_t m_bufLen = 0;
};

// Compute a FIPS 180-4 SHA-256 digest encoded as 64 lowercase hexadecimal characters.
std::string sha256Hex(std::string_view data);

// Compute the deterministic shared clone cache key for a `(gitUrl, rev)` pair.
std::string gitRepoCacheKey(std::string_view gitUrl, std::string_view rev);

// Compute a deterministic SHA-256 digest ("sha256:<hex>") over a dependency's stria.toml and sorted .stria files.
std::expected<std::string, LockError> computeDependencyDigest(const std::filesystem::path& depDir);

// Resolve the root directory for cached verified packages
// (${STRIA_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/stria}/pkg).
std::filesystem::path resolvePackageCacheRoot();

// Resolve the lockfile path for a manifest (workspace root stria.lock if inside a workspace, else manifest.rootDir /
// "stria.lock").
std::filesystem::path resolveLockfilePath(const Manifest& manifest);

// Build a deterministic lockfile from a loaded project or workspace manifest and its dependencies.
std::expected<Lockfile, LockError> buildLockfile(const Manifest& manifest);

// Serialize a lockfile to its deterministic TOML representation.
std::string formatLockfile(const Lockfile& lockfile);

// Parse a stria.lock file from text or from a filesystem path.
std::expected<Lockfile, LockError> parseLockfile(std::string_view text, std::string_view displayPath = "stria.lock");
std::expected<Lockfile, LockError> loadLockfile(const std::filesystem::path& path);

// Write stria.lock atomically using a temporary file in the same directory and rename.
std::expected<void, LockError> writeLockfileAtomic(const std::filesystem::path& path, const Lockfile& lockfile);

// Verify that stria.lock exists and matches every declared dependency (across the workspace if applicable).
// Dependencies present in depOverrides must exist as local directories and skip lockfile digest comparison.
std::expected<void, LockError>
verifyLockfileOffline(const Manifest& manifest,
                      const std::unordered_map<std::string, std::filesystem::path>& depOverrides = {});

// Resolve non-path dependencies (vendored or cached) and CLI overrides into `manifest.pathDeps`.
std::expected<void, LockError>
resolveManifestDependencies(Manifest& manifest,
                            const std::unordered_map<std::string, std::filesystem::path>& depOverrides = {},
                            bool offline = false, const Manifest* rootContext = nullptr);

// Parse and validate a CLI `--override <name>=<path>` argument.
std::expected<std::pair<std::string, std::filesystem::path>, LockError> parseDepOverrideArg(std::string_view arg);

} // namespace Stria
