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
    ErrorUnionVariant,
    CapCall,
    CapHandlerLit,
    BuiltinErrorTraceLen,
    BuiltinErrorTracePrint,
    LinearUnpack,
    Lambda,
    ClosureCall,
    FnValue,
    SliceLen,
    SliceAsView,
    SliceAsMut,
    SliceSub,
    BuiltinOffsetOf,
    BuiltinAbiHash,
    BuiltinStaticAssert,
    SimdNew,
    SimdSplat,
    SimdLane,
    SimdMin,
    SimdMax,
    SimdAbs,
    SimdDot,
    SimdFma,
    SimdSum,
    SimdBitmask,
    SimdSelect,
};

using CapId = uint32_t;
inline constexpr CapId kCapAlloc = 0;
inline constexpr CapId kCapScratch = 1;
inline constexpr CapId kCapTasks = 2;
inline constexpr CapId kCapThreads = 3;
inline constexpr CapId kCapBlocking = 4;
inline constexpr CapId kCapClock = 5;
inline constexpr CapId kCapRng = 6;
inline constexpr CapId kCapFfi = 7;
inline constexpr CapId kFirstUserCap = 8;

struct FnParamInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    ParamMode mode = ParamMode::In;
    uint32_t localId = 0;
};

struct CapMethodInfo
{
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    bool isMut = false;
};

struct CapInfo
{
    CapId id = 0;
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isPar = false;
    bool isBuiltin = false;
    bool hasMutMethod = false;
    TypeId handlerType = kErrorType;
    std::vector<CapMethodInfo> methods;
};

struct CapCallInfo
{
    CapId capId = 0;
    uint32_t methodIdx = 0;
};

struct CatchInfo
{
    uint32_t errLocalId = 0;
    uint32_t traceLocalId = 0;
    TypeId errType = kErrorType;
    TypeId okType = kUnitType;
};

enum class CaptureMode : uint8_t {
    In = 0,
    Inout,
    Move,
};

struct LambdaCapture
{
    uint32_t localId = 0;
    CaptureMode mode = CaptureMode::In;
};

struct LambdaInfo
{
    uint32_t id = 0;
    NodeId exprNode = kInvalidNode;
    TypeId fnType = kErrorType;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<CapId> needsCaps;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    std::vector<LambdaCapture> captures;
    std::vector<CapId> capturedCaps;
};

struct TestDeclInfo
{
    std::string name;
    std::string modulePath;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isStd = false;
};

struct FnDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<CapId> needsCaps;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    bool isPub = false;
    bool hasBody = false;
    bool isGenericInst = false;
    bool isExternC = false;
    std::string externSymbol;
    std::string externLinkLib;
};

struct ConstValue
{
    enum class Kind : uint8_t {
        Invalid = 0,
        Bool,
        Signed,
        Unsigned
    };
    Kind kind = Kind::Invalid;
    bool boolVal = false;
    int64_t signedVal = 0;
    uint64_t unsignedVal = 0;
};

struct ConstDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    TypeId type = kErrorType;
    bool isPub = false;
    ConstValue foldedValue;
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
    std::vector<uint64_t> constBuiltinValues; // Indexed by nodeTargets for offset_of / abi_hash.
    std::vector<CapInfo> caps; // Built-in caps 0..7 followed by user-defined caps.
    std::vector<CapCallInfo> capCalls; // Indexed by nodeTargets when TargetKind::CapCall.
    std::vector<CatchInfo> catches; // Indexed by nodeTargets on CatchExpr nodes.
    std::vector<LambdaInfo> lambdas; // Indexed by nodeTargets when TargetKind::Lambda.
    std::vector<TestDeclInfo> tests;
    std::vector<std::string> externLinkLibs;
    std::vector<uint32_t> coercedFnValues; // Unique fnIdx values coerced to FnType.
    std::unordered_map<NodeId, TypeId> fallibleErrTypes; // Error type produced by a fallible CallExpr.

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
