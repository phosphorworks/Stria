// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Manifest.h"
#include "Source.h"
#include "TargetInfo.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace Stria {

struct LoadOptions
{
    std::unordered_map<std::string, std::filesystem::path> depOverrides;
    bool offline = false;
    bool noCodegen = false;
    std::unordered_map<std::string, std::string> fileOverlays;
    TargetInfo target = hostTargetInfo();
};

struct ModuleImport
{
    SymId alias = kInvalidSym;
    uint32_t targetModuleId = 0;
    Span span{};
};

struct LoadedModule
{
    uint32_t id = 0;
    std::string pathStr;
    std::string packageLocalPath;
    SymId pathSym = kInvalidSym;
    std::filesystem::path filePath;
    std::filesystem::path packageRoot;
    FileId fileId = kInvalidFile;
    NodeId fileRoot = kInvalidNode;
    bool isStd = false;
    bool fromPathDep = false;
    std::string depAlias;
    Span depImportSpan{};
    bool depHasFfiManifest = false;
    bool depFfiAllowed = true;
    bool packageFfiAllowed = true;
    std::vector<CHeaderEntry> cHeaders;
    std::vector<CSourceEntry> cSources;
    std::vector<CppHeaderEntry> cppHeaders;
    std::vector<ModuleImport> imports;
};

struct Program
{
    std::optional<Manifest> manifest;
    // Topologically ordered: imported dependencies appear before their importers.
    std::vector<LoadedModule> modules;
    uint32_t entryModuleId = 0;
    TargetInfo target = hostTargetInfo();
};

// Load an entry `.stria` file (or project directory containing `stria.toml`) and recursively load all
// transitive `import` dependencies into one shared `AstPool`, checking for import cycles and `[[dep_rules]]`.
bool loadProgram(const std::filesystem::path& entryInput, SourceManager& sources, StringPool& strings, AstPool& ast,
                 DiagSink& diags, Program& out, const LoadOptions& opts = {});

} // namespace Stria
