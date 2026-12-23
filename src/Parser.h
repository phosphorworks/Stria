// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Source.h"

namespace Stria {

NodeId parseFile(const TokenPool& tokens, const SourceManager& sources, StringPool& strings, AstPool& ast,
                 DiagSink& diags);

} // namespace Stria
