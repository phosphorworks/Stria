// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Sema.h"

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace Stria {

std::expected<std::vector<uint8_t>, std::string> emitProgramWasm32(const AstPool& ast, const StringPool& strings,
                                                                   const SemaResult& sema, DiagSink& diags,
                                                                   bool isMemory64 = false);

} // namespace Stria
