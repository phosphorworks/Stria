// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Sema.h"
#include "Source.h"

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

enum class NativeTarget : uint8_t {
    X86_64LinuxElf = 0,
    Aarch64LinuxElf,
    X86_64FreeBsdElf,
    Aarch64FreeBsdElf,
    Wasm32,
    Wasm64,
    X86_64WindowsPe,
    X86_64WindowsCoff,
    Aarch64MacosMacho,
    X86_64MacosMacho,
};

struct NativeEmitOptions
{
    NativeTarget target = NativeTarget::X86_64LinuxElf;
    bool emitObj = false;
    bool emitStaticLib = false;
    bool emitSharedLib = false;
    bool emitDebugInfo = false;
    bool emitSymbols = false;
    std::string archiveMemberName;
    const SourceManager* sources = nullptr;
    std::vector<std::string> extraLinkLibs;
    std::vector<std::string> rpaths;
    std::string dynamicLinker;
};

std::expected<NativeTarget, std::string> parseNativeTarget(std::string_view name);
std::string_view nativeTargetName(NativeTarget target);
TargetInfo nativeTargetInfo(NativeTarget target);
bool targetSupportsEmitObj(NativeTarget target);
bool targetSupportsEmitStaticLib(NativeTarget target);
bool targetSupportsEmitSharedLib(NativeTarget target);
bool isExecutableOutput(NativeTarget target, bool emitObj, bool emitStaticLib = false, bool emitSharedLib = false);

std::expected<std::vector<uint8_t>, std::string> emitProgramNative(const AstPool& ast, const StringPool& strings,
                                                                   const SemaResult& sema, DiagSink& diags,
                                                                   const NativeEmitOptions& opts = {});

} // namespace Stria
