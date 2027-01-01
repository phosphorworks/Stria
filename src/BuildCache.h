// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "ModuleGraph.h"
#include "Source.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace Stria {

// Inputs that determine a single cached build, run, or check invocation.
struct BuildCacheRequest
{
    std::string command;
    std::string backend;
    std::string targetTriple;
    std::string emitKind;
    bool emitObj = false;
    bool releaseMode = false;
    bool debugSymbols = false;
    bool debugInfo = false;
    bool keepC = false;
    bool hasHeader = false;
    std::string headerPath;
    bool hasCppHeader = false;
    std::string cppHeaderPath;
    std::string exportPrefix;
    std::string ccArg;
    bool offline = false;
    std::unordered_map<std::string, std::filesystem::path> depOverrides;
};

// Parsed fields of a build or run cache stamp file.
struct BuildCacheStamp
{
    std::string inputHash;
    std::string outputHash;
    std::string headerHash;
    std::string cppHeaderHash;
};

// Parsed fields of a check cache stamp file.
struct CheckCacheStamp
{
    std::string inputHash;
    uint64_t moduleCount = 0;
    uint64_t typeCount = 0;
    uint64_t fnCount = 0;
};

// Return true when CLI flags or STRIA_NO_CACHE=1 disable the build cache.
bool isBuildCacheDisabled(bool cliNoCache);

// Return true when the program uses external C or C++ FFI.
// Projects with c_headers, c_sources, cpp_headers, cimport, cppimport, overlay, or @extern
// bypass the build cache conservatively because C and C++ headers can include arbitrary files.
bool programHasExternalFfi(const Program& program, const AstPool& ast, const StringPool& strings);

// Compute the lowercase SHA-256 hex digest of a regular file, or nullopt on error.
std::optional<std::string> sha256RegularFileHex(const std::filesystem::path& path);

// Compute the lowercase SHA-256 hex digest of an internal cache file without following symlinks.
std::optional<std::string> sha256RegularFileHexNoFollow(const std::filesystem::path& path);

// Compute the lowercase SHA-256 hex digest of a regular embedded asset file (bounded to 64 MiB, no symlink follow).
std::optional<std::string> sha256EmbedFileHex(const std::filesystem::path& path);

// Return the path to the running executable on Linux, macOS, FreeBSD, and Windows.
std::optional<std::filesystem::path> currentExecutablePath();

// Compute the lowercase SHA-256 hex digest of the running compiler executable.
// Uses /proc/self/exe on Linux, _NSGetExecutablePath on macOS, sysctl on FreeBSD, and
// GetModuleFileNameW on Windows. Returns nullopt if unreadable so callers fail closed.
std::optional<std::string> runningCompilerFingerprint(const std::filesystem::path& cacheDir = {});

// Collect canonical paths of embedded assets referenced in active declarations.
// When stopOnInvalid is true, returns false on any invalid, escaping, or missing asset.
// When includeSymlinkPaths is true, also includes the lexical in-package path when it resolves through a symlink.
bool collectEmbedAssetPaths(const Program& program, const AstPool& ast, const StringPool& strings, bool stopOnInvalid,
                            std::vector<std::string>& outPaths, bool includeSymlinkPaths = false);

// Collect canonical paths of embedded assets referenced in active declarations of one module.
bool collectModuleEmbedAssetPaths(const Program& program, size_t moduleIndex, const AstPool& ast,
                                  const StringPool& strings, bool stopOnInvalid, std::vector<std::string>& outPaths);

// Resolve a C compiler binary and return its memoized SHA-256 fingerprint, or nullopt on failure.
std::optional<std::string> resolveAndHashCompilerBinary(std::string_view ccArg,
                                                        const std::filesystem::path& cacheDir = {});

// Read a regular file bounded by maxBytes into outBytes.
bool readBoundedRegularFile(const std::filesystem::path& path, std::string& outBytes, uintmax_t maxBytes);

// Read an internal cache file bounded by maxBytes without following symlinks.
bool readBoundedRegularFileNoFollow(const std::filesystem::path& path, std::string& outBytes, uintmax_t maxBytes);

// Write text to dstPath atomically through a temporary sibling file.
bool writeTextFileAtomic(const std::filesystem::path& dstPath, std::string_view content);

// Copy srcPath to dstPath atomically through a temporary sibling file.
bool copyFileAtomic(const std::filesystem::path& srcPath, const std::filesystem::path& dstPath,
                    bool executable = false);

// Compute the content-hashed build cache key for a loaded program and request.
// Returns nullopt when the caller must bypass the cache.
std::optional<std::string> computeBuildCacheKey(const Program& program, const AstPool& ast,
                                                const SourceManager& sources, const StringPool& strings,
                                                const BuildCacheRequest& req, bool cliNoCache,
                                                const std::filesystem::path& cacheDir = {});

// Return the cache stamp path for a persistent build output file inside cacheDir.
std::filesystem::path buildStampPath(const std::filesystem::path& cacheDir, const std::filesystem::path& outputPath);

// Return the cached executable and stamp paths for `stria run` inside cacheDir.
// Returns an empty path when inputHash is not a 64-character lowercase hexadecimal digest.
std::filesystem::path runCachedBinPath(const std::filesystem::path& cacheDir, std::string_view inputHash);
std::filesystem::path runCachedStampPath(const std::filesystem::path& cacheDir, std::string_view inputHash);

// Return the cache stamp path for `stria check` inside cacheDir.
std::filesystem::path checkStampPath(const std::filesystem::path& cacheDir, const std::filesystem::path& inputPath);

// Verify a build cache stamp against expectedInputHash and the on-disk output artifact.
bool verifyBuildCacheHit(const std::filesystem::path& stampPath, std::string_view expectedInputHash,
                         const std::filesystem::path& outputPath, bool requireExecutable,
                         const std::filesystem::path& headerPath = {}, bool noFollowOutput = false,
                         const std::filesystem::path& cppHeaderPath = {});

// Write a build cache stamp atomically. Ignores I/O errors and returns false on failure.
bool storeBuildCacheStamp(const std::filesystem::path& stampPath, std::string_view inputHash,
                          const std::filesystem::path& outputPath, const std::filesystem::path& headerPath = {},
                          const std::filesystem::path& cppHeaderPath = {});

// Copy a compiled `stria run` executable into cacheDir atomically and write its stamp.
bool storeRunCachedArtifact(const std::filesystem::path& cacheDir, std::string_view inputHash,
                            const std::filesystem::path& builtBinPath);

// Verify and store check cache stamps.
std::optional<CheckCacheStamp> verifyCheckCacheHit(const std::filesystem::path& stampPath,
                                                   std::string_view expectedInputHash);
bool storeCheckCacheStamp(const std::filesystem::path& stampPath, const CheckCacheStamp& stamp);

// Format and parse build cache stamp text.
std::string formatBuildStamp(const BuildCacheStamp& stamp);
std::optional<BuildCacheStamp> parseBuildStamp(std::string_view text);

} // namespace Stria
