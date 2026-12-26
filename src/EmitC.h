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

// Emit standalone ISO C11 source for a single semantically checked Stria module.
std::string emitC11(const AstPool& ast, NodeId fileRoot, const StringPool& strings, const SemaResult& sema,
                    DiagSink& diags, const SourceManager* sources = nullptr);

// Emit standalone ISO C11 source for a semantically checked multi-module Stria program.
std::string emitProgramC11(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
                           const SourceManager* sources = nullptr, const EmitOptions& opts = {});

// Emit a self-contained C11 and C++23 header for the public C-ABI items of the entry module.
std::string emitProgramCHeader(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                               const std::string& exportPrefix);

} // namespace Stria
