// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace Stria {

// Compute a 64-bit FNV-1a hash over raw bytes.
uint64_t hashFnv1a64(std::string_view data);

// Mix additional bytes into an existing 64-bit FNV-1a hash state.
void mixFnv1a64(uint64_t& state, std::string_view data);

// Format a 64-bit value as 16 lowercase hexadecimal characters.
std::string formatHexU64(uint64_t value);

// Resolve the root directory for an input file, manifest, or project directory.
std::filesystem::path resolveProjectRoot(const std::filesystem::path& inputPath);

// Resolve the out-of-tree cache directory for a project root.
// Precedence: explicitOverride, active process override, STRIA_CACHE_DIR,
// $XDG_CACHE_HOME/stria/<hash>, $HOME/.cache/stria/<hash>,
// or <temp_directory_path>/stria-cache-<uid>/<hash>.
std::filesystem::path resolveProjectCacheDir(const std::filesystem::path& projectRoot,
                                             std::string_view explicitOverride = {});

// Set or query a thread-local cache directory override used by CLI commands.
void setProcessCacheDirOverride(const std::filesystem::path& dir);
std::filesystem::path processCacheDirOverride();

class ScopedCacheDirOverride
{
public:
    explicit ScopedCacheDirOverride(const std::filesystem::path& dir);
    ~ScopedCacheDirOverride();

    ScopedCacheDirOverride(const ScopedCacheDirOverride&) = delete;
    ScopedCacheDirOverride& operator=(const ScopedCacheDirOverride&) = delete;

private:
    std::filesystem::path m_prev;
    bool m_active = false;
};

} // namespace Stria
