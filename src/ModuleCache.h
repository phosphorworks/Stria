// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "ModuleGraph.h"
#include "Rvsdg.h"
#include "Sema.h"
#include "Source.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

// Content fingerprints for one loaded module in a program graph.
struct ModuleFingerprint
{
    uint32_t moduleId = 0;
    std::string logicalKey;
    std::string interfaceHash;
    std::string bodyHash;
    std::string depsInterfaceHash;
    std::string moduleCacheKey;
};

// Persisted checked summary stored under <cache_dir>/modules/<key>.smod.
struct ModuleSummaryArtifact
{
    std::string moduleKey;
    std::string interfaceHash;
    std::string bodyHash;
    std::string depsInterfaceHash;
    uint64_t fnCount = 0;
    uint64_t typeCount = 0;
    uint64_t constCount = 0;
    uint64_t rvsdgFnCount = 0;
    uint64_t rvsdgNodeCount = 0;
    uint64_t rvsdgRegionCount = 0;
    uint64_t rvsdgBceEliminated = 0;
    std::string rvsdgDigest;
};

// Persisted RVSDG IR summary stored under <cache_dir>/ir/<key>.sir.
struct ModuleIrArtifact
{
    std::string moduleKey;
    std::string interfaceHash;
    std::string bodyHash;
    std::string depsInterfaceHash;
    uint64_t fnCount = 0;
    uint64_t nodeCount = 0;
    uint64_t regionCount = 0;
    uint64_t bceEliminated = 0;
    uint64_t constFolded = 0;
    std::string irDigest;
};

// Compute early-cutoff interface, body, dependency, and cache keys for every module.
// Return nullopt when caching is disabled or the program uses external FFI.
std::optional<std::vector<ModuleFingerprint>>
computeProgramModuleFingerprints(const Program& program, const AstPool& ast, const SourceManager& sources,
                                 const StringPool& strings, std::string_view modeFlags, bool cliNoCache,
                                 const std::filesystem::path& cacheDir = {});

// Return cache file paths for per-module checked summaries and IR artifacts.
std::filesystem::path moduleSummaryPath(const std::filesystem::path& cacheDir, std::string_view moduleCacheKey);
std::filesystem::path moduleIrPath(const std::filesystem::path& cacheDir, std::string_view moduleCacheKey);

// Read and verify a persisted .smod summary with fail-closed SHA-256 validation.
std::optional<ModuleSummaryArtifact> verifyModuleSummaryHit(const std::filesystem::path& cacheDir,
                                                            const ModuleFingerprint& fp);

// Atomically write a versioned .smod summary with an embedded SHA-256 integrity digest.
bool storeModuleSummary(const std::filesystem::path& cacheDir, const ModuleSummaryArtifact& artifact);

// Read and verify a persisted .sir IR artifact with fail-closed SHA-256 validation.
std::optional<ModuleIrArtifact> verifyModuleIrHit(const std::filesystem::path& cacheDir, const ModuleFingerprint& fp);

// Atomically write a versioned .sir IR artifact with an embedded SHA-256 integrity digest.
bool storeModuleIr(const std::filesystem::path& cacheDir, const ModuleIrArtifact& artifact);

// Build summary and IR artifacts for one module from semantic and RVSDG results.
ModuleSummaryArtifact buildModuleSummaryArtifact(const ModuleFingerprint& fp, const SemaResult& sema,
                                                 const RvsdgModule* rvsdg = nullptr);
ModuleIrArtifact buildModuleIrArtifact(const ModuleFingerprint& fp, const SemaResult& sema, const RvsdgModule& rvsdg);

// Compute the content-addressed cache key for one split C11 object file.
std::string computeCObjectCacheKey(std::string_view compilerFp, std::string_view ccFingerprint,
                                   std::string_view optFlags, std::string_view declsHeaderHash,
                                   std::string_view unitSourceHash);

// Return cache file and stamp paths for cached C11 and native object artifacts.
std::filesystem::path cObjectCachePath(const std::filesystem::path& cacheDir, std::string_view objKey);
std::filesystem::path cObjectStampPath(const std::filesystem::path& cacheDir, std::string_view objKey);
std::filesystem::path nativeObjectCachePath(const std::filesystem::path& cacheDir, std::string_view objKey);
std::filesystem::path nativeObjectStampPath(const std::filesystem::path& cacheDir, std::string_view objKey);

// Verify and atomically store cached object files with SHA-256 stamp verification.
bool verifyCachedObjectHit(const std::filesystem::path& objPath, const std::filesystem::path& stampPath,
                           std::string_view expectedKey);
bool storeCachedObject(const std::filesystem::path& objPath, const std::filesystem::path& stampPath,
                       std::string_view objKey, const std::filesystem::path& builtObjPath);

} // namespace Stria
