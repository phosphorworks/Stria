// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Lexer.h"
#include "Sema.h"
#include "Types.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <unordered_map>
#include <vector>

namespace Stria {

inline constexpr uint64_t kStackPromoBufBytes = 256U;
inline constexpr uint64_t kStackPromoMaxElemSize = 64U;
inline constexpr uint64_t kStackPromoMaxElemAlign = 16U;
inline constexpr uint64_t kStackPromoFnBudgetBytes = 1024U;

struct PromotedLocalInfo
{
    uint32_t localId = 0;
    TypeId type = kErrorType;
    TypeId elemType = kErrorType;
    uint64_t initCap = 0;
    bool isString = false;
};

struct EscapeAnalysisResult
{
    std::unordered_map<uint32_t, PromotedLocalInfo> promoted;
};

namespace EscapeDetail {

inline constexpr uint8_t kStateNone = 0U;
inline constexpr uint8_t kStateCandidate = 1U;
inline constexpr uint8_t kStateEscaped = 2U;

inline NodeId listItem(const AstPool& ast, uint32_t start, uint32_t idx)
{
    const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(idx);
    if (pos >= ast.listPool.size()) {
        return kInvalidNode;
    }
    return ast.listPool[static_cast<size_t>(pos)];
}

inline TargetKind nodeTargetKind(const SemaResult& sema, NodeId n)
{
    if (n == kInvalidNode || n >= sema.nodeTargetKinds.size()) {
        return TargetKind::None;
    }
    return sema.nodeTargetKinds[n];
}

inline uint32_t nodeTarget(const SemaResult& sema, NodeId n)
{
    if (n == kInvalidNode || n >= sema.nodeTargets.size()) {
        return 0U;
    }
    return sema.nodeTargets[n];
}

inline TypeId nodeType(const SemaResult& sema, NodeId n)
{
    if (n == kInvalidNode || n >= sema.nodeTypes.size()) {
        return kErrorType;
    }
    return sema.nodeTypes[n];
}

inline bool isStackPromoInit(TargetKind tk)
{
    return tk == TargetKind::VecNew || tk == TargetKind::VecWithCapacity || tk == TargetKind::StringNew
        || tk == TargetKind::StringWithCapacity || tk == TargetKind::StringFromStr;
}

inline bool isSafeReadOnlyContainerCall(TargetKind tk)
{
    return tk == TargetKind::VecLen || tk == TargetKind::VecCapacity || tk == TargetKind::VecIsEmpty
        || tk == TargetKind::VecAsSlice || tk == TargetKind::VecFirst || tk == TargetKind::VecLast
        || tk == TargetKind::VecGet || tk == TargetKind::StringLen || tk == TargetKind::StringCapacity
        || tk == TargetKind::StringIsEmpty || tk == TargetKind::StringAsStr || tk == TargetKind::StringAsBytes;
}

inline bool isSafeMutatingContainerCall(TargetKind tk)
{
    return tk == TargetKind::VecPush || tk == TargetKind::VecPop || tk == TargetKind::VecClear
        || tk == TargetKind::VecReserve || tk == TargetKind::VecResize || tk == TargetKind::VecExtendFromSlice
        || tk == TargetKind::StringPushStr || tk == TargetKind::StringClear;
}

struct Analyzer
{
    const AstPool& ast;
    const SemaResult& sema;
    uint32_t selfFnIdx = std::numeric_limits<uint32_t>::max();
    bool directRecursive = false;
    std::vector<uint8_t> states;
    std::vector<uint32_t> candOrder;
    std::unordered_map<uint32_t, PromotedLocalInfo> candInfos;
    uint32_t inWithAlloc = 0U;

    void markEscaped(uint32_t lid)
    {
        if (lid < states.size() && states[lid] == kStateCandidate) {
            states[lid] = kStateEscaped;
        }
    }

    void escapeAllCandidates()
    {
        for (uint32_t lid : candOrder) {
            if (lid < states.size()) {
                states[lid] = kStateEscaped;
            }
        }
    }

    uint32_t directCandidateLocal(NodeId n) const
    {
        if (n == kInvalidNode || n >= ast.kinds.size() || ast.kinds[n] != NodeKind::IdentExpr) {
            return 0U;
        }
        if (nodeTargetKind(sema, n) != TargetKind::Local) {
            return 0U;
        }
        const uint32_t lid = nodeTarget(sema, n);
        if (lid != 0U && lid < states.size() && states[lid] == kStateCandidate) {
            return lid;
        }
        return 0U;
    }

    void tryAddCandidate(uint32_t lid, NodeId init)
    {
        if (inWithAlloc > 0U || lid == 0U || lid >= sema.locals.size() || sema.locals[lid].isParam) {
            return;
        }
        if (init == kInvalidNode || init >= ast.kinds.size() || ast.kinds[init] != NodeKind::CallExpr) {
            return;
        }
        if (!isStackPromoInit(nodeTargetKind(sema, init))) {
            return;
        }
        const TypeId ty = sema.locals[lid].type;
        const TypeKind tk = sema.types.kindOf(ty);
        PromotedLocalInfo info{};
        info.localId = lid;
        info.type = ty;
        if (tk == TypeKind::String) {
            info.elemType = kU8Type;
            info.initCap = kStackPromoBufBytes;
            info.isString = true;
        } else if (tk == TypeKind::Vec) {
            const TypeId elem = sema.types.vecInfo(ty).elem;
            const TypeLayout lay = sema.types.layoutOf(elem);
            if (!lay.valid || lay.size == 0U || lay.size > kStackPromoMaxElemSize || lay.align == 0U
                || lay.align > kStackPromoMaxElemAlign) {
                return;
            }
            const uint64_t cap = kStackPromoBufBytes / lay.size;
            if (cap == 0U) {
                return;
            }
            info.elemType = elem;
            info.initCap = cap;
            info.isString = false;
        } else {
            return;
        }
        if (states[lid] != kStateNone) {
            states[lid] = kStateEscaped;
            return;
        }
        states[lid] = kStateCandidate;
        candOrder.push_back(lid);
        candInfos[lid] = info;
    }

    void collectCandidates(NodeId n)
    {
        if (n == kInvalidNode || n >= ast.kinds.size() || directRecursive) {
            return;
        }
        switch (ast.kinds[n]) {
        case NodeKind::Block: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                collectCandidates(listItem(ast, s, i));
            }
            return;
        }
        case NodeKind::LetStmt: {
            const NodeId pat = ast.a[n];
            const NodeId init = ast.c[n];
            if (pat != kInvalidNode && pat < ast.kinds.size() && ast.kinds[pat] == NodeKind::PatternPath
                && nodeTargetKind(sema, pat) == TargetKind::Local) {
                tryAddCandidate(nodeTarget(sema, pat), init);
            }
            collectCandidates(init);
            return;
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = nodeTarget(sema, n);
            const NodeId init = ast.b[n];
            tryAddCandidate(lid, init);
            collectCandidates(init);
            return;
        }
        case NodeKind::AssignStmt:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::CatchExpr:
        case NodeKind::IndexExpr:
            collectCandidates(ast.a[n]);
            collectCandidates(ast.b[n]);
            return;
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::TrustExpr:
        case NodeKind::LoopExpr:
        case NodeKind::ScopeStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FailExpr:
        case NodeKind::TryExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            collectCandidates(ast.a[n]);
            return;
        case NodeKind::WithStmt: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            bool hasAllocBind = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId bind = listItem(ast, s, i);
                if (bind != kInvalidNode && bind < ast.a.size()) {
                    if (nodeTargetKind(sema, bind) == TargetKind::WithAllocBind) {
                        hasAllocBind = true;
                    }
                    collectCandidates(ast.d[bind]);
                    collectCandidates(ast.a[bind]);
                }
            }
            if (hasAllocBind) {
                ++inWithAlloc;
            }
            collectCandidates(ast.c[n]);
            if (hasAllocBind) {
                --inWithAlloc;
            }
            return;
        }
        case NodeKind::WeakStmt:
        case NodeKind::IfExpr:
            collectCandidates(ast.a[n]);
            collectCandidates(ast.b[n]);
            collectCandidates(ast.c[n]);
            return;
        case NodeKind::ForStmt:
            collectCandidates(ast.b[n]);
            collectCandidates(ast.c[n]);
            return;
        case NodeKind::MatchExpr: {
            collectCandidates(ast.c[n]);
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(ast, s, i);
                if (arm != kInvalidNode && arm < ast.c.size()) {
                    collectCandidates(ast.b[arm]);
                    collectCandidates(ast.c[arm]);
                }
            }
            return;
        }
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                collectCandidates(listItem(ast, s, i));
            }
            return;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(ast, s, i);
                if (fi != kInvalidNode && fi < ast.a.size()) {
                    collectCandidates(ast.a[fi]);
                }
            }
            if (ast.d[n] != kInvalidNode) {
                collectCandidates(ast.d[n]);
            }
            return;
        }
        case NodeKind::CallExpr: {
            const TargetKind tk = nodeTargetKind(sema, n);
            if (tk == TargetKind::Fn && selfFnIdx != std::numeric_limits<uint32_t>::max()
                && nodeTarget(sema, n) == selfFnIdx) {
                directRecursive = true;
                return;
            }
            if (tk == TargetKind::ClosureCall || tk == TargetKind::None) {
                collectCandidates(ast.c[n]);
            }
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arg = listItem(ast, s, i);
                if (arg != kInvalidNode && arg < ast.a.size()) {
                    collectCandidates(ast.a[arg]);
                }
            }
            return;
        }
        case NodeKind::LambdaExpr:
        case NodeKind::RaceExpr:
        case NodeKind::ContinueStmt:
        case NodeKind::LiteralExpr:
        case NodeKind::EmbedExpr:
        case NodeKind::IdentExpr:
        case NodeKind::DotVariantExpr:
        case NodeKind::GenericApplyExpr:
            return;
        default:
            return;
        }
    }

    void walkEscapeAll(NodeId n)
    {
        if (n == kInvalidNode || n >= ast.kinds.size()) {
            return;
        }
        switch (ast.kinds[n]) {
        case NodeKind::IdentExpr:
            if (nodeTargetKind(sema, n) == TargetKind::Local) {
                markEscaped(nodeTarget(sema, n));
            }
            return;
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                walkEscapeAll(listItem(ast, s, i));
            }
            return;
        }
        case NodeKind::LetStmt:
            walkEscapeAll(ast.c[n]);
            return;
        case NodeKind::VarStmt:
            walkEscapeAll(ast.b[n]);
            return;
        case NodeKind::AssignStmt:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::CatchExpr:
        case NodeKind::IndexExpr:
            walkEscapeAll(ast.a[n]);
            walkEscapeAll(ast.b[n]);
            return;
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::TrustExpr:
        case NodeKind::LoopExpr:
        case NodeKind::ScopeStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FailExpr:
        case NodeKind::TryExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            walkEscapeAll(ast.a[n]);
            return;
        case NodeKind::WithStmt: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId bind = listItem(ast, s, i);
                if (bind != kInvalidNode && bind < ast.a.size()) {
                    walkEscapeAll(ast.d[bind]);
                    walkEscapeAll(ast.a[bind]);
                }
            }
            walkEscapeAll(ast.c[n]);
            return;
        }
        case NodeKind::WeakStmt:
        case NodeKind::IfExpr:
            walkEscapeAll(ast.a[n]);
            walkEscapeAll(ast.b[n]);
            walkEscapeAll(ast.c[n]);
            return;
        case NodeKind::ForStmt:
            walkEscapeAll(ast.b[n]);
            walkEscapeAll(ast.c[n]);
            return;
        case NodeKind::MatchExpr: {
            walkEscapeAll(ast.c[n]);
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(ast, s, i);
                if (arm != kInvalidNode && arm < ast.c.size()) {
                    walkEscapeAll(ast.b[arm]);
                    walkEscapeAll(ast.c[arm]);
                }
            }
            return;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(ast, s, i);
                if (fi != kInvalidNode && fi < ast.a.size()) {
                    walkEscapeAll(ast.a[fi]);
                }
            }
            if (ast.d[n] != kInvalidNode) {
                walkEscapeAll(ast.d[n]);
            }
            return;
        }
        case NodeKind::CallExpr: {
            const TargetKind tk = nodeTargetKind(sema, n);
            if (tk == TargetKind::ClosureCall || tk == TargetKind::None) {
                walkEscapeAll(ast.c[n]);
            }
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arg = listItem(ast, s, i);
                if (arg != kInvalidNode && arg < ast.a.size()) {
                    walkEscapeAll(ast.a[arg]);
                }
            }
            return;
        }
        case NodeKind::LambdaExpr:
            walkEscapeAll(ast.d[n]);
            return;
        case NodeKind::RaceExpr: {
            const uint32_t ridx = nodeTarget(sema, n);
            if (ridx < sema.raceExprs.size()) {
                for (const auto& br : sema.raceExprs[ridx].branches) {
                    if (br.rawLambdaExpr != kInvalidNode && br.rawLambdaExpr < ast.d.size()) {
                        walkEscapeAll(ast.d[br.rawLambdaExpr]);
                    } else {
                        escapeAllCandidates();
                    }
                }
            } else {
                escapeAllCandidates();
            }
            return;
        }
        case NodeKind::ContinueStmt:
        case NodeKind::LiteralExpr:
        case NodeKind::EmbedExpr:
        case NodeKind::DotVariantExpr:
        case NodeKind::GenericApplyExpr:
            return;
        default:
            escapeAllCandidates();
            return;
        }
    }

    void walkCallArgsNormal(NodeId callNode)
    {
        const uint32_t s = ast.a[callNode];
        const uint32_t c = ast.b[callNode];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arg = listItem(ast, s, i);
            if (arg != kInvalidNode && arg < ast.a.size()) {
                walkNormal(ast.a[arg]);
            }
        }
    }

    bool isAllowlistedCallArg(NodeId callNode, uint32_t argIdx, uint32_t argFlags, uint32_t candLid) const
    {
        const TargetKind tk = nodeTargetKind(sema, callNode);
        if (argIdx == 0U && isSafeReadOnlyContainerCall(tk) && (argFlags & (kFlagInout | kFlagMove)) == 0U) {
            return true;
        }
        if (argIdx == 0U && isSafeMutatingContainerCall(tk) && (argFlags & kFlagMove) == 0U) {
            return true;
        }
        if (argIdx == 0U
            && (tk == TargetKind::BuiltinPrint || tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprint
                || tk == TargetKind::BuiltinEprintln)
            && (argFlags & (kFlagInout | kFlagMove)) == 0U) {
            return true;
        }
        if (tk == TargetKind::Fn) {
            const uint32_t fidx = nodeTarget(sema, callNode);
            if (fidx < sema.fns.size()) {
                const auto& fn = sema.fns[fidx];
                const bool isPlainStriaFn =
                    !fn.isExternC && !fn.isFromHeader && !fn.isCppBridge && !fn.isOverlayWrapper && !fn.isKernel;
                if (isPlainStriaFn && argIdx < fn.params.size() && fn.params[argIdx].mode == ParamMode::InBorrow
                    && (argFlags & (kFlagInout | kFlagMove)) == 0U) {
                    return true;
                }
            }
        }
        if ((tk == TargetKind::FmtString || tk == TargetKind::FmtTempStr) && argIdx >= 1U) {
            const auto it = candInfos.find(candLid);
            if (it != candInfos.end() && it->second.isString && (argFlags & (kFlagInout | kFlagMove)) == 0U) {
                return true;
            }
        }
        if (tk == TargetKind::FmtTo && argIdx >= 2U) {
            const auto it = candInfos.find(candLid);
            if (it != candInfos.end() && it->second.isString && (argFlags & (kFlagInout | kFlagMove)) == 0U) {
                return true;
            }
        }
        return false;
    }

    void walkNormal(NodeId n)
    {
        if (n == kInvalidNode || n >= ast.kinds.size()) {
            return;
        }
        switch (ast.kinds[n]) {
        case NodeKind::IdentExpr:
            // Any direct candidate reference reaching here is outside the allowlist.
            if (nodeTargetKind(sema, n) == TargetKind::Local) {
                markEscaped(nodeTarget(sema, n));
            }
            return;
        case NodeKind::Block: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                walkNormal(listItem(ast, s, i));
            }
            return;
        }
        case NodeKind::LetStmt: {
            const NodeId pat = ast.a[n];
            const NodeId init = ast.c[n];
            if (pat != kInvalidNode && pat < ast.kinds.size() && ast.kinds[pat] == NodeKind::PatternPath
                && nodeTargetKind(sema, pat) == TargetKind::Local) {
                const uint32_t lid = nodeTarget(sema, pat);
                if (lid < states.size() && states[lid] == kStateCandidate && init != kInvalidNode
                    && ast.kinds[init] == NodeKind::CallExpr) {
                    walkCallArgsNormal(init);
                    return;
                }
            }
            walkNormal(init);
            return;
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = nodeTarget(sema, n);
            const NodeId init = ast.b[n];
            if (lid < states.size() && states[lid] == kStateCandidate && init != kInvalidNode
                && ast.kinds[init] == NodeKind::CallExpr) {
                walkCallArgsNormal(init);
                return;
            }
            walkNormal(init);
            return;
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = ast.a[n];
            const NodeId rhs = ast.b[n];
            walkNormal(rhs);
            if (lhs != kInvalidNode && lhs < ast.kinds.size() && ast.kinds[lhs] == NodeKind::IdentExpr) {
                walkEscapeAll(lhs);
            } else {
                walkNormal(lhs);
            }
            return;
        }
        case NodeKind::BinaryExpr: {
            const TokenKind op = static_cast<TokenKind>(ast.c[n]);
            const NodeId lhs = ast.a[n];
            const NodeId rhs = ast.b[n];
            if ((op == TokenKind::EqEq || op == TokenKind::BangEq)
                && sema.types.kindOf(nodeType(sema, lhs)) == TypeKind::String) {
                if (directCandidateLocal(lhs) == 0U) {
                    walkNormal(lhs);
                }
                if (directCandidateLocal(rhs) == 0U) {
                    walkNormal(rhs);
                }
                return;
            }
            walkNormal(lhs);
            walkNormal(rhs);
            return;
        }
        case NodeKind::IndexExpr: {
            const NodeId base = ast.a[n];
            const NodeId idx = ast.b[n];
            if (directCandidateLocal(base) == 0U) {
                walkNormal(base);
            }
            walkNormal(idx);
            return;
        }
        case NodeKind::CallExpr: {
            const TargetKind tk = nodeTargetKind(sema, n);
            if (tk == TargetKind::ClosureCall || tk == TargetKind::None) {
                walkNormal(ast.c[n]);
            }
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arg = listItem(ast, s, i);
                if (arg == kInvalidNode || arg >= ast.a.size()) {
                    continue;
                }
                const NodeId ae = ast.a[arg];
                const uint32_t af = ast.flags[arg];
                const uint32_t clid = directCandidateLocal(ae);
                if (clid != 0U && isAllowlistedCallArg(n, i, af, clid)) {
                    continue;
                }
                walkNormal(ae);
            }
            return;
        }
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::TrustExpr:
        case NodeKind::LoopExpr:
        case NodeKind::ScopeStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FailExpr:
        case NodeKind::TryExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            walkNormal(ast.a[n]);
            return;
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::CatchExpr:
            walkNormal(ast.a[n]);
            walkNormal(ast.b[n]);
            return;
        case NodeKind::WithStmt: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId bind = listItem(ast, s, i);
                if (bind != kInvalidNode && bind < ast.a.size()) {
                    walkNormal(ast.d[bind]);
                    walkNormal(ast.a[bind]);
                }
            }
            walkNormal(ast.c[n]);
            return;
        }
        case NodeKind::WeakStmt:
        case NodeKind::IfExpr:
            walkNormal(ast.a[n]);
            walkNormal(ast.b[n]);
            walkNormal(ast.c[n]);
            return;
        case NodeKind::ForStmt:
            walkNormal(ast.b[n]);
            walkNormal(ast.c[n]);
            return;
        case NodeKind::MatchExpr: {
            walkNormal(ast.c[n]);
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId arm = listItem(ast, s, i);
                if (arm != kInvalidNode && arm < ast.c.size()) {
                    walkNormal(ast.b[arm]);
                    walkNormal(ast.c[arm]);
                }
            }
            return;
        }
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                walkNormal(listItem(ast, s, i));
            }
            return;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = ast.a[n];
            const uint32_t c = ast.b[n];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(ast, s, i);
                if (fi != kInvalidNode && fi < ast.a.size()) {
                    walkNormal(ast.a[fi]);
                }
            }
            if (ast.d[n] != kInvalidNode) {
                walkNormal(ast.d[n]);
            }
            return;
        }
        case NodeKind::LambdaExpr:
            walkEscapeAll(ast.d[n]);
            return;
        case NodeKind::RaceExpr: {
            const uint32_t ridx = nodeTarget(sema, n);
            if (ridx < sema.raceExprs.size()) {
                for (const auto& br : sema.raceExprs[ridx].branches) {
                    if (br.rawLambdaExpr != kInvalidNode && br.rawLambdaExpr < ast.d.size()) {
                        walkEscapeAll(ast.d[br.rawLambdaExpr]);
                    } else {
                        escapeAllCandidates();
                    }
                }
            } else {
                escapeAllCandidates();
            }
            return;
        }
        case NodeKind::ContinueStmt:
        case NodeKind::LiteralExpr:
        case NodeKind::EmbedExpr:
        case NodeKind::DotVariantExpr:
        case NodeKind::GenericApplyExpr:
            return;
        default:
            escapeAllCandidates();
            return;
        }
    }
};

} // namespace EscapeDetail

inline EscapeAnalysisResult analyzeFunctionEscape(const AstPool& ast, const SemaResult& sema, NodeId body,
                                                  uint32_t selfFnIdx = std::numeric_limits<uint32_t>::max())
{
    EscapeAnalysisResult res;
    if (body == kInvalidNode || sema.locals.empty()) {
        return res;
    }
    EscapeDetail::Analyzer az{ast, sema, selfFnIdx, false, std::vector<uint8_t>(sema.locals.size(), 0U), {}, {}};
    az.collectCandidates(body);
    if (az.directRecursive || az.candOrder.empty()) {
        return res;
    }
    az.walkNormal(body);
    uint64_t usedBytes = 0U;
    for (uint32_t lid : az.candOrder) {
        if (lid < az.states.size() && az.states[lid] == EscapeDetail::kStateCandidate
            && usedBytes + kStackPromoBufBytes <= kStackPromoFnBudgetBytes) {
            res.promoted.emplace(lid, az.candInfos[lid]);
            usedBytes += kStackPromoBufBytes;
        }
    }
    return res;
}

} // namespace Stria
