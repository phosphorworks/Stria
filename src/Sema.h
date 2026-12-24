// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "ModuleGraph.h"
#include "Types.h"

#include <cstdint>
#include <limits>
#include <unordered_map>
#include <vector>

namespace Stria {

enum class TargetKind : uint8_t {
    None = 0,
    Local,
    Const,
    Fn,
    TypeName,
    EnumVariant,
    OptionSome,
    OptionNone,
    BuiltinPrintln,
    BuiltinPrint,
    BuiltinAssert,
    BuiltinCastFrom,
    BuiltinCastTrunc,
    BuiltinCastSat,
    TableNew,
    TablePush,
    TableLen,
    TableColAccess,
    TableColField,
    ModuleAlias,
    DistinctNew,
    DistinctRaw,
    EndianFrom,
    EndianToNative,
    BuiltinBitcast,
    BuiltinSizeOf,
    BuiltinAlignOf,
    ConstParam,
};

struct FnParamInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    ParamMode mode = ParamMode::In;
    uint32_t localId = 0;
};

struct FnDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    bool isPub = false;
    bool hasBody = false;
    bool isGenericInst = false;
};

struct ConstDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    TypeId type = kErrorType;
    bool isPub = false;
};

struct LocalInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    Span span{};
    bool isMut = false;
    bool isInoutParam = false;
    bool isParam = false;
};

struct SemaResult
{
    TypePool types;

    // Flat SoA annotations indexed by NodeId (size == ast.kinds.size()).
    std::vector<TypeId> nodeTypes;
    std::vector<TargetKind> nodeTargetKinds;
    std::vector<uint32_t> nodeTargets;

    std::vector<FnDeclInfo> fns;
    std::vector<ConstDeclInfo> consts;
    std::vector<LocalInfo> locals; // 1-indexed (0 = sentinel)
    std::vector<uint64_t> constParamValues; // Indexed by nodeTargets when TargetKind::ConstParam.

    std::unordered_map<SymId, uint32_t> fnByName;
    std::unordered_map<SymId, TypeId> typeByName;
    std::unordered_map<SymId, uint32_t> constByName;

    // Ordered top-level declarations for deterministic code generation.
    std::vector<NodeId> topDecls;

    // Entry module id and index into `fns` of the entry module's `main` function (if present).
    uint32_t entryModuleId = 0;
    uint32_t entryMainFnIdx = std::numeric_limits<uint32_t>::max();
};

SemaResult checkModule(AstPool& ast, NodeId fileRoot, const StringPool& strings, DiagSink& diags);
SemaResult checkProgram(AstPool& ast, const Program& program, const StringPool& strings, DiagSink& diags);

} // namespace Stria
