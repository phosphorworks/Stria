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

enum class Aarch64TargetOs : uint8_t {
    Linux = 0,
    FreeBsd,
    MacOs,
};

struct Aarch64EmitOptions
{
    Aarch64TargetOs targetOs = Aarch64TargetOs::Linux;
    bool emitObjectOnly = false;
    bool allowExternCalls = false;
    std::vector<std::string> extraLinkLibs;
    std::vector<std::string> rpaths;
    std::string dynamicLinker;
};

std::expected<MachineCodePayload, std::string> emitProgramAarch64Payload(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags,
                                                                         const Aarch64EmitOptions& opts = {});

std::expected<ObjectPayload, std::string> emitProgramAarch64ObjectPayload(const AstPool& ast, const StringPool& strings,
                                                                          const SemaResult& sema,
                                                                          Aarch64TargetOs targetOs, DiagSink& diags);

std::expected<std::vector<uint8_t>, std::string> emitProgramAarch64Elf64(const AstPool& ast, const StringPool& strings,
                                                                         const SemaResult& sema, DiagSink& diags,
                                                                         const Aarch64EmitOptions& opts = {});

std::expected<std::vector<uint8_t>, std::string> emitProgramAarch64FreeBsdElf64(const AstPool& ast,
                                                                                const StringPool& strings,
                                                                                const SemaResult& sema, DiagSink& diags,
                                                                                const Aarch64EmitOptions& opts = {});

} // namespace Stria
