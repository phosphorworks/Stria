// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Sema.h"

#include <string>

namespace Stria {

// Emit standalone ISO C11 source for a semantically checked Stria module.
std::string emitC11(const AstPool& ast, NodeId fileRoot, const StringPool& strings, const SemaResult& sema,
                    DiagSink& diags);

} // namespace Stria
