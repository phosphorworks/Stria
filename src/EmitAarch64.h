// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "ObjectFormats.h"
#include "Sema.h"

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace Stria {

struct Aarch64EmitOptions
{
    bool emitLinuxStart = true;
    bool emitObjectOnly = false;
};

std::expected<MachineCodePayload, std::string> emitProgramAarch64Payload(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags,
                                                                         const Aarch64EmitOptions& opts = {});

std::expected<std::vector<uint8_t>, std::string> emitProgramAarch64Elf64(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags);

} // namespace Stria
