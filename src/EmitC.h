// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Sema.h"
#include "Source.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Stria {

struct EmitOptions
{
    bool testRunner = false;
    std::vector<uint32_t> selectedTestIndices;
    bool libraryMode = false;
    std::string exportPrefix;
    bool emitLineDirectives = false;
};

// One C11 translation unit produced by split per-module emission.
struct SplitCModuleUnit
{
    uint32_t moduleId = 0;
    bool isShared = false;
    std::string unitName;
    std::string cSource;
};

// Shared declarations header and per-module translation units for incremental C11 builds.
struct SplitCProgram
{
    std::string declsHeader;
    std::vector<SplitCModuleUnit> units;
};

// Emit standalone ISO C11 source for a single semantically checked Stria module.
std::string emitC11(const AstPool& ast, NodeId fileRoot, const StringPool& strings, const SemaResult& sema,
                    DiagSink& diags, const SourceManager* sources = nullptr);

// Emit standalone ISO C11 source for a semantically checked multi-module Stria program.
std::string emitProgramC11(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
                           const SourceManager* sources = nullptr, const EmitOptions& opts = {});

// Emit a shared declarations header and per-module ISO C11 translation units for incremental builds.
SplitCProgram emitProgramC11Split(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                                  DiagSink& diags, const SourceManager* sources = nullptr,
                                  const EmitOptions& opts = {});

// Emit a self-contained C11 and C++23 header for the public C-ABI items of the entry module.
std::string emitProgramCHeader(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                               const std::string& exportPrefix);

// Emit a self-contained C++23 RAII header wrapping the public C-ABI items of the entry module.
std::string emitProgramCppHeader(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                                 const std::string& exportPrefix);

} // namespace Stria
