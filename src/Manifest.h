// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Diag.h"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

struct DepRule
{
    std::vector<std::string> from;
    std::vector<std::string> forbidTransitive;
};

struct PathDependency
{
    std::string alias;
    std::filesystem::path path;
    std::filesystem::path gitRepoRoot = {};
    std::string gitUrl = {};
    std::string gitRev = {};
    std::string gitSubdir = {};
    bool fromGitRepo = false;
    bool gitVendored = false;
};

enum class DepKind : uint8_t {
    Path,
    Git,
    Url,
    Registry,
};

struct DependencySpec
{
    std::string alias;
    DepKind kind = DepKind::Path;
    std::filesystem::path path;
    std::string rawPath;
    std::string gitUrl;
    std::string rev;
    std::string subdir;
    std::string url;
    std::string sha256;
    std::string registry;
    std::string version;
    std::string package;
};

struct RegistrySpec
{
    std::string name;
    std::string indexUrl;
    std::filesystem::path localPath;
    bool isLocalPath = false;
};

struct CHeaderEntry
{
    std::string module;
    std::string header;
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
    std::vector<std::string> pkgConfig;
    std::vector<std::string> linkLibs;
};

struct CSourceEntry
{
    std::string module;
    std::vector<std::string> files;
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
};

struct CppHeaderEntry
{
    std::string module;
    std::string header;
    std::string std = "c++23";
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
    std::vector<std::string> linkLibs;
};

struct CodegenEntry
{
    std::string tool;
    std::vector<std::string> inputs;
    std::vector<std::string> outputs;
    std::vector<std::string> args;
};

struct Manifest
{
    std::string packageName;
    std::string packageVersion;
    std::string edition;
    std::string srcDir = "src";
    std::string entry;
    std::vector<std::string> ffiModules;
    std::vector<std::string> allowFfiDeps;
    std::vector<PathDependency> pathDeps;
    std::vector<DependencySpec> deps;
    std::vector<RegistrySpec> registries;
    bool hasWorkspace = false;
    std::vector<std::string> workspaceMembers;
    std::string vendorDir;
    bool hasVendorDir = false;
    std::vector<DepRule> depRules;
    std::vector<CHeaderEntry> cHeaders;
    std::vector<CSourceEntry> cSources;
    std::vector<CppHeaderEntry> cppHeaders;
    std::vector<CodegenEntry> codegen;
    std::string noTests; // "", "error", "ok", or "warn"
    uint32_t truncateDiff = 4096;
    std::filesystem::path rootDir;
    std::filesystem::path manifestPath;
    std::filesystem::path gitRepoRoot;
    std::string gitUrl;
    std::string gitRev;
    std::string gitSubdir;
    bool fromGitRepo = false;
    bool gitVendored = false;

    [[nodiscard]] bool isVirtualWorkspace() const
    {
        return hasWorkspace && packageName.empty();
    }
};

// Parse a `stria.toml` project manifest file.
bool loadManifest(const std::filesystem::path& path, Manifest& out, DiagSink& diags);

// Search upward from `startDir` for the nearest `stria.toml`.
std::optional<std::filesystem::path> findManifestUpward(const std::filesystem::path& startDir);

// Search upward from `startDir` for an enclosing `[workspace]` manifest that lists `startDir` as a member
// (or is itself the workspace root).
std::optional<std::filesystem::path> findWorkspaceRoot(const std::filesystem::path& startDir);

// Match a slash-separated module path (e.g. `core/math/vec2`) against a glob pattern (`core/**`, `sys/*`, `ui/view`).
bool matchModuleGlob(std::string_view pattern, std::string_view modPath);

// Run declarative `[[codegen]]` build hooks with incremental mtime skipping.
bool runManifestCodegen(const Manifest& manifest, DiagSink& diags);

// Validate safe FFI identifiers, preprocessor defines, C++ standards, package names, URLs and paths.
bool isSafeCodegenTool(std::string_view value);
bool isSafeCodegenGlob(std::string_view value);
bool isValidPackageName(std::string_view value);
bool isValidHexString(std::string_view value, size_t expectedLen);
bool isSafeGitUrl(std::string_view value);
bool isSafeArchiveUrl(std::string_view value);
bool isValidSemver(std::string_view value);
bool isSafeFfiIdentifier(std::string_view value);
bool isSafeDefineString(std::string_view value);
bool isSafeCppStd(std::string_view value);
bool isSafeRelativePath(std::string_view value);
bool isValidGitSubdir(std::string_view value);
bool isSafeSystemPath(std::string_view value);
bool isSafeHeaderIncludePath(std::string_view value);

} // namespace Stria
