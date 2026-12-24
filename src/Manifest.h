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
    std::vector<DepRule> depRules;
    std::vector<CHeaderEntry> cHeaders;
    std::vector<CSourceEntry> cSources;
    std::vector<CppHeaderEntry> cppHeaders;
    std::string noTests; // "", "error", "ok", or "warn"
    uint32_t truncateDiff = 4096;
    std::filesystem::path rootDir;
    std::filesystem::path manifestPath;
};

// Parse a `stria.toml` project manifest file.
bool loadManifest(const std::filesystem::path& path, Manifest& out, DiagSink& diags);

// Search upward from `startDir` for the nearest `stria.toml`.
std::optional<std::filesystem::path> findManifestUpward(const std::filesystem::path& startDir);

// Match a slash-separated module path (e.g. `core/math/vec2`) against a glob pattern (`core/**`, `sys/*`, `ui/view`).
bool matchModuleGlob(std::string_view pattern, std::string_view modPath);

// Validate safe FFI identifiers, preprocessor defines, C++ standards and paths.
bool isSafeFfiIdentifier(std::string_view value);
bool isSafeDefineString(std::string_view value);
bool isSafeCppStd(std::string_view value);
bool isSafeRelativePath(std::string_view value);
bool isSafeSystemPath(std::string_view value);
bool isSafeHeaderIncludePath(std::string_view value);

} // namespace Stria
