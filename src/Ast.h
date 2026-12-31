// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Lexer.h"
#include "Source.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Stria {

using NodeId = uint32_t;
inline constexpr NodeId kInvalidNode = 0;

struct NodeList
{
    uint32_t start = 0;
    uint32_t count = 0;
};
static_assert(sizeof(NodeList) == 8, "NodeList must stay compact with zero padding");

enum class NodeKind : uint8_t {
    Invalid = 0,
    ErrorNode,

    // Top-level
    File,
    ImportDecl,
    CImportDecl,
    CppImportDecl,
    Attr,
    AttrArg,
    FnDecl,
    GenParam,
    Bound,
    Param,
    NeedsItem,
    FailsItem,
    Contract,
    StructDecl,
    FieldDecl,
    TableDecl,
    ColDecl,
    EnumDecl,
    Variant,
    TypeDecl,
    CapDecl,
    CapsetDecl,
    TraitDecl,
    ImplDecl,
    CapHandlerDecl,
    ConstDecl,
    TestDecl,
    OverlayDecl,
    OverlayItem,
    StaticAssertDecl,

    // Types
    TypePath,
    TypeView,
    TypeArray,
    TypeTuple,
    TypeErrorUnion,
    TypeFn,

    // Statements
    Block,
    LetStmt,
    VarStmt,
    DeferStmt,
    ErrDeferStmt,
    WithStmt,
    CapBind,
    ScopeStmt,
    WeakStmt,
    ForStmt,
    ReturnStmt,
    BreakStmt,
    ContinueStmt,
    AssignStmt,
    ExprStmt,

    // Expressions
    BinaryExpr,
    RangeExpr,
    UnaryExpr,
    MoveExpr,
    CoalesceExpr,
    CatchExpr,
    FailExpr,
    LambdaExpr,
    IfExpr,
    MatchExpr,
    MatchArm,
    LoopExpr,
    TrustExpr,
    RaceExpr,
    LiteralExpr,
    IdentExpr,
    DotVariantExpr,
    TupleExpr,
    ArrayExpr,
    CallExpr,
    CallArg,
    IndexExpr,
    FieldExpr,
    TupleIndexExpr,
    GenericApplyExpr,
    StructLitExpr,
    FieldInit,
    TryExpr,
    EmbedExpr,

    // Patterns
    PatternWild,
    PatternLit,
    PatternDotVariant,
    PatternPath,
    PatternTuple,
    PatternStruct,
    PatternField,
    PatternOr,
};
static_assert(sizeof(NodeKind) == 1, "NodeKind must fit in uint8_t");

// Node flag bits (context-specific per NodeKind).
inline constexpr uint32_t kFlagPub = 1U << 0U;
inline constexpr uint32_t kFlagView = 1U << 1U;
inline constexpr uint32_t kFlagLinear = 1U << 2U;
inline constexpr uint32_t kFlagCold = 1U << 3U;
inline constexpr uint32_t kFlagDistinct = 1U << 4U;
inline constexpr uint32_t kFlagIn = 1U << 5U;
inline constexpr uint32_t kFlagInout = 1U << 6U;
inline constexpr uint32_t kFlagMove = 1U << 7U;
inline constexpr uint32_t kFlagMut = 1U << 8U;
inline constexpr uint32_t kFlagPar = 1U << 9U;
inline constexpr uint32_t kFlagOwn = 1U << 10U;
inline constexpr uint32_t kFlagOnce = 1U << 11U;
inline constexpr uint32_t kFlagErr = 1U << 12U;
inline constexpr uint32_t kFlagConst = 1U << 13U;
inline constexpr uint32_t kFlagIndependent = 1U << 14U;
inline constexpr uint32_t kFlagZeroed = 1U << 15U;
inline constexpr uint32_t kFlagInclusive = 1U << 16U;
inline constexpr uint32_t kFlagCpp = 1U << 17U;
inline constexpr uint32_t kFlagSlice = 1U << 18U;
inline constexpr uint32_t kFlagNeg = 1U << 19U;
inline constexpr uint32_t kFlagTypeArgMut = 1U << 20U;
inline constexpr uint32_t kFlagRest = 1U << 21U;
inline constexpr uint32_t kFlagNamedHandler = 1U << 22U;
inline constexpr uint32_t kFlagHasParens = 1U << 23U;

// Flat Structure-of-Arrays AST pool (NodeId 0 = invalid sentinel).
struct AstPool
{
    std::vector<NodeKind> kinds;
    std::vector<Span> spans;
    std::vector<SymId> names;
    std::vector<uint32_t> flags;
    std::vector<uint32_t> a;
    std::vector<uint32_t> b;
    std::vector<uint32_t> c;
    std::vector<uint32_t> d;
    std::vector<NodeId> listPool;

    AstPool();

    void reserveAdditional(size_t extraNodes, size_t extraListItems);
    NodeId add(NodeKind kind, Span span, SymId name = kInvalidSym, uint32_t flagBits = 0, uint32_t fa = 0,
               uint32_t fb = 0, uint32_t fc = 0, uint32_t fd = 0);
    NodeList addList(std::span<const NodeId> items);
    NodeList addList(const std::vector<NodeId>& items);
    uint32_t nodeCount() const;
};

const char* nodeKindName(NodeKind kind);
std::string dumpAst(const AstPool& ast, NodeId root, const StringPool& strings);
NodeId cloneSubtree(AstPool& ast, NodeId root);

} // namespace Stria
