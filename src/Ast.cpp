// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"

#include <algorithm>
#include <sstream>

namespace Stria {

namespace {

template<typename T>
void reservePoolVec(std::vector<T>& v, size_t extra, size_t freshThreshold)
{
    if (extra == 0U || extra > v.max_size() - v.size()) {
        return;
    }
    const size_t need = v.size() + extra;
    if (need <= v.capacity()) {
        return;
    }
    // Fresh pools allocate an exact estimate. Multi-file growth doubles capacity to keep amortized O(1).
    if (v.size() <= freshThreshold) {
        v.reserve(need);
    } else {
        const size_t cap = v.capacity();
        const size_t doubled = (cap <= v.max_size() / 2U) ? (cap * 2U) : v.max_size();
        v.reserve(std::max(need, doubled));
    }
}

} // namespace

AstPool::AstPool()
{
    // NodeId 0 = invalid sentinel.
    kinds.push_back(NodeKind::Invalid);
    spans.push_back(Span{});
    names.push_back(kInvalidSym);
    flags.push_back(0);
    a.push_back(0);
    b.push_back(0);
    c.push_back(0);
    d.push_back(0);
}

void AstPool::reserveAdditional(size_t extraNodes, size_t extraListItems)
{
    if (extraNodes > 0U) {
        reservePoolVec(kinds, extraNodes, 1U);
        reservePoolVec(spans, extraNodes, 1U);
        reservePoolVec(names, extraNodes, 1U);
        reservePoolVec(flags, extraNodes, 1U);
        reservePoolVec(a, extraNodes, 1U);
        reservePoolVec(b, extraNodes, 1U);
        reservePoolVec(c, extraNodes, 1U);
        reservePoolVec(d, extraNodes, 1U);
    }
    if (extraListItems > 0U) {
        reservePoolVec(listPool, extraListItems, 0U);
    }
}

NodeId AstPool::add(NodeKind kind, Span span, SymId name, uint32_t flagBits, uint32_t fa, uint32_t fb, uint32_t fc,
                    uint32_t fd)
{
    const auto id = static_cast<NodeId>(kinds.size());
    kinds.push_back(kind);
    spans.push_back(span);
    names.push_back(name);
    flags.push_back(flagBits);
    a.push_back(fa);
    b.push_back(fb);
    c.push_back(fc);
    d.push_back(fd);
    return id;
}

NodeList AstPool::addList(std::span<const NodeId> items)
{
    if (items.empty()) {
        return NodeList{0, 0};
    }
    const auto start = static_cast<uint32_t>(listPool.size());
    listPool.insert(listPool.end(), items.begin(), items.end());
    return NodeList{start, static_cast<uint32_t>(items.size())};
}

NodeList AstPool::addList(const std::vector<NodeId>& items)
{
    return addList(std::span<const NodeId>(items));
}

uint32_t AstPool::nodeCount() const
{
    return static_cast<uint32_t>(kinds.size() - 1);
}

const char* nodeKindName(NodeKind kind)
{
    switch (kind) {
    case NodeKind::Invalid:
        return "Invalid";
    case NodeKind::ErrorNode:
        return "Error";
    case NodeKind::File:
        return "File";
    case NodeKind::ImportDecl:
        return "Import";
    case NodeKind::CImportDecl:
        return "CImport";
    case NodeKind::CppImportDecl:
        return "CppImport";
    case NodeKind::Attr:
        return "Attr";
    case NodeKind::AttrArg:
        return "AttrArg";
    case NodeKind::FnDecl:
        return "FnDecl";
    case NodeKind::GenParam:
        return "GenParam";
    case NodeKind::Bound:
        return "Bound";
    case NodeKind::Param:
        return "Param";
    case NodeKind::NeedsItem:
        return "Needs";
    case NodeKind::FailsItem:
        return "Fails";
    case NodeKind::Contract:
        return "Contract";
    case NodeKind::StructDecl:
        return "StructDecl";
    case NodeKind::FieldDecl:
        return "FieldDecl";
    case NodeKind::TableDecl:
        return "TableDecl";
    case NodeKind::ColDecl:
        return "ColDecl";
    case NodeKind::EnumDecl:
        return "EnumDecl";
    case NodeKind::Variant:
        return "Variant";
    case NodeKind::TypeDecl:
        return "TypeDecl";
    case NodeKind::CapDecl:
        return "CapDecl";
    case NodeKind::CapsetDecl:
        return "CapsetDecl";
    case NodeKind::TraitDecl:
        return "TraitDecl";
    case NodeKind::ImplDecl:
        return "ImplDecl";
    case NodeKind::CapHandlerDecl:
        return "CapHandlerDecl";
    case NodeKind::ConstDecl:
        return "ConstDecl";
    case NodeKind::TestDecl:
        return "TestDecl";
    case NodeKind::OverlayDecl:
        return "OverlayDecl";
    case NodeKind::OverlayItem:
        return "OverlayItem";
    case NodeKind::StaticAssertDecl:
        return "StaticAssertDecl";
    case NodeKind::TypePath:
        return "TypePath";
    case NodeKind::TypeView:
        return "TypeView";
    case NodeKind::TypeArray:
        return "TypeArray";
    case NodeKind::TypeTuple:
        return "TypeTuple";
    case NodeKind::TypeErrorUnion:
        return "TypeErrorUnion";
    case NodeKind::TypeFn:
        return "TypeFn";
    case NodeKind::Block:
        return "Block";
    case NodeKind::LetStmt:
        return "LetStmt";
    case NodeKind::VarStmt:
        return "VarStmt";
    case NodeKind::DeferStmt:
        return "DeferStmt";
    case NodeKind::ErrDeferStmt:
        return "ErrDeferStmt";
    case NodeKind::WithStmt:
        return "WithStmt";
    case NodeKind::CapBind:
        return "CapBind";
    case NodeKind::ScopeStmt:
        return "ScopeStmt";
    case NodeKind::WeakStmt:
        return "WeakStmt";
    case NodeKind::ForStmt:
        return "ForStmt";
    case NodeKind::ReturnStmt:
        return "ReturnStmt";
    case NodeKind::BreakStmt:
        return "BreakStmt";
    case NodeKind::ContinueStmt:
        return "ContinueStmt";
    case NodeKind::AssignStmt:
        return "AssignStmt";
    case NodeKind::ExprStmt:
        return "ExprStmt";
    case NodeKind::BinaryExpr:
        return "BinaryExpr";
    case NodeKind::RangeExpr:
        return "RangeExpr";
    case NodeKind::UnaryExpr:
        return "UnaryExpr";
    case NodeKind::MoveExpr:
        return "MoveExpr";
    case NodeKind::CoalesceExpr:
        return "CoalesceExpr";
    case NodeKind::CatchExpr:
        return "CatchExpr";
    case NodeKind::FailExpr:
        return "FailExpr";
    case NodeKind::LambdaExpr:
        return "LambdaExpr";
    case NodeKind::IfExpr:
        return "IfExpr";
    case NodeKind::MatchExpr:
        return "MatchExpr";
    case NodeKind::MatchArm:
        return "MatchArm";
    case NodeKind::LoopExpr:
        return "LoopExpr";
    case NodeKind::TrustExpr:
        return "TrustExpr";
    case NodeKind::RaceExpr:
        return "RaceExpr";
    case NodeKind::LiteralExpr:
        return "Literal";
    case NodeKind::IdentExpr:
        return "Ident";
    case NodeKind::DotVariantExpr:
        return "DotVariant";
    case NodeKind::TupleExpr:
        return "Tuple";
    case NodeKind::ArrayExpr:
        return "Array";
    case NodeKind::CallExpr:
        return "Call";
    case NodeKind::CallArg:
        return "CallArg";
    case NodeKind::IndexExpr:
        return "Index";
    case NodeKind::FieldExpr:
        return "Field";
    case NodeKind::TupleIndexExpr:
        return "TupleIndex";
    case NodeKind::GenericApplyExpr:
        return "GenericApply";
    case NodeKind::StructLitExpr:
        return "StructLit";
    case NodeKind::FieldInit:
        return "FieldInit";
    case NodeKind::TryExpr:
        return "Try";
    case NodeKind::EmbedExpr:
        return "Embed";
    case NodeKind::PatternWild:
        return "PatWild";
    case NodeKind::PatternLit:
        return "PatLit";
    case NodeKind::PatternDotVariant:
        return "PatDotVariant";
    case NodeKind::PatternPath:
        return "PatPath";
    case NodeKind::PatternTuple:
        return "PatTuple";
    case NodeKind::PatternStruct:
        return "PatStruct";
    case NodeKind::PatternField:
        return "PatField";
    case NodeKind::PatternOr:
        return "PatOr";
    }
    return "Unknown";
}

namespace {

void dumpNode(const AstPool& ast, NodeId id, const StringPool& strings, std::ostringstream& out, uint32_t depth)
{
    if (id == kInvalidNode || id >= ast.kinds.size()) {
        return;
    }
    for (uint32_t i = 0; i < depth; ++i) {
        out << "  ";
    }
    const NodeKind kind = ast.kinds[id];
    out << nodeKindName(kind);
    if (ast.names[id] != kInvalidSym) {
        out << ' ' << strings.view(ast.names[id]);
    }
    if (ast.flags[id] != 0) {
        out << " [";
        bool first = true;
        auto flag = [&](uint32_t bit, const char* label) {
            if ((ast.flags[id] & bit) != 0) {
                if (!first) {
                    out << ' ';
                }
                out << label;
                first = false;
            }
        };
        flag(kFlagPub, "pub");
        flag(kFlagView, "view");
        flag(kFlagLinear, "linear");
        flag(kFlagCold, "cold");
        flag(kFlagDistinct, "distinct");
        flag(kFlagIn, "in");
        flag(kFlagInout, "inout");
        flag(kFlagMove, "move");
        flag(kFlagMut, "mut");
        flag(kFlagPar, "par");
        flag(kFlagOwn, "own");
        flag(kFlagOnce, "once");
        flag(kFlagErr, "err");
        flag(kFlagConst, "const");
        flag(kFlagIndependent, "independent");
        flag(kFlagZeroed, "..zeroed");
        flag(kFlagInclusive, "..=");
        flag(kFlagCpp, "cpp");
        flag(kFlagSlice, "slice");
        flag(kFlagNeg, "neg");
        flag(kFlagRest, "..");
        out << ']';
    }
    out << '\n';

    auto dumpList = [&](uint32_t start, uint32_t count) {
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
            if (idx >= ast.listPool.size()) {
                break;
            }
            dumpNode(ast, ast.listPool[static_cast<size_t>(idx)], strings, out, depth + 1);
        }
    };

    switch (kind) {
    case NodeKind::File:
    case NodeKind::Block:
    case NodeKind::TupleExpr:
    case NodeKind::ArrayExpr:
    case NodeKind::RaceExpr:
    case NodeKind::EmbedExpr:
    case NodeKind::TypeTuple:
    case NodeKind::TypeErrorUnion:
    case NodeKind::PatternTuple:
    case NodeKind::PatternStruct:
    case NodeKind::PatternOr:
    case NodeKind::CapDecl:
    case NodeKind::CapsetDecl:
    case NodeKind::TraitDecl:
    case NodeKind::Attr:
    case NodeKind::StructDecl:
    case NodeKind::TableDecl:
    case NodeKind::EnumDecl:
        dumpList(ast.a[id], ast.b[id]);
        break;
    case NodeKind::Variant:
        dumpList(ast.c[id], ast.d[id]);
        dumpList(ast.a[id], ast.b[id]);
        break;
    case NodeKind::OverlayDecl:
        dumpList(ast.c[id], ast.d[id]);
        dumpList(ast.a[id], ast.b[id]);
        break;
    case NodeKind::ImportDecl:
    case NodeKind::CImportDecl:
    case NodeKind::CppImportDecl:
        dumpList(ast.c[id], ast.d[id]);
        break;
    case NodeKind::FnDecl:
    case NodeKind::ImplDecl:
        dumpList(ast.a[id], ast.b[id]);
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        dumpNode(ast, ast.d[id], strings, out, depth + 1);
        break;
    case NodeKind::GenParam:
        dumpList(ast.a[id], ast.b[id]); // bounds
        dumpNode(ast, ast.c[id], strings, out, depth + 1); // type / default type
        break;
    case NodeKind::TypeDecl:
        dumpList(ast.a[id], ast.b[id]); // attrs + gen params
        dumpNode(ast, ast.c[id], strings, out, depth + 1); // target type
        break;
    case NodeKind::CallExpr:
    case NodeKind::GenericApplyExpr:
    case NodeKind::TypePath:
    case NodeKind::PatternPath:
    case NodeKind::PatternDotVariant:
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        dumpList(ast.a[id], ast.b[id]);
        break;
    case NodeKind::StructLitExpr:
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        dumpList(ast.a[id], ast.b[id]);
        dumpNode(ast, ast.d[id], strings, out, depth + 1);
        break;
    case NodeKind::WithStmt:
    case NodeKind::CapHandlerDecl:
        dumpList(ast.a[id], ast.b[id]);
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        break;
    case NodeKind::MatchExpr:
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        dumpList(ast.a[id], ast.b[id]);
        break;
    case NodeKind::MatchArm:
    case NodeKind::IfExpr:
    case NodeKind::ForStmt:
    case NodeKind::WeakStmt:
    case NodeKind::LetStmt:
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        dumpNode(ast, ast.b[id], strings, out, depth + 1);
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        break;
    case NodeKind::VarStmt:
        dumpList(ast.c[id], ast.d[id]);
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        dumpNode(ast, ast.b[id], strings, out, depth + 1);
        break;
    case NodeKind::CatchExpr:
    case NodeKind::BinaryExpr:
    case NodeKind::RangeExpr:
    case NodeKind::AssignStmt:
    case NodeKind::CoalesceExpr:
    case NodeKind::IndexExpr:
    case NodeKind::TypeArray:
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        dumpNode(ast, ast.b[id], strings, out, depth + 1);
        break;
    case NodeKind::ConstDecl:
        dumpList(ast.c[id], ast.d[id]);
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        dumpNode(ast, ast.b[id], strings, out, depth + 1);
        break;
    case NodeKind::LambdaExpr:
        dumpList(ast.a[id], ast.b[id]);
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        dumpNode(ast, ast.d[id], strings, out, depth + 1);
        break;
    case NodeKind::TypeFn:
        dumpList(ast.a[id], ast.b[id]);
        dumpNode(ast, ast.c[id], strings, out, depth + 1);
        break;
    case NodeKind::UnaryExpr:
    case NodeKind::MoveExpr:
    case NodeKind::FailExpr:
    case NodeKind::TryExpr:
    case NodeKind::DeferStmt:
    case NodeKind::ErrDeferStmt:
    case NodeKind::ReturnStmt:
    case NodeKind::BreakStmt:
    case NodeKind::ExprStmt:
    case NodeKind::LoopExpr:
    case NodeKind::TrustExpr:
    case NodeKind::ScopeStmt:
    case NodeKind::CallArg:
    case NodeKind::TypeView:
    case NodeKind::FieldExpr:
    case NodeKind::TupleIndexExpr:
    case NodeKind::FieldInit:
    case NodeKind::Contract:
    case NodeKind::AttrArg:
    case NodeKind::FailsItem:
    case NodeKind::PatternField:
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        break;
    case NodeKind::CapBind:
    case NodeKind::FieldDecl:
        dumpList(ast.b[id], ast.c[id]);
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        dumpNode(ast, ast.d[id], strings, out, depth + 1);
        break;
    case NodeKind::ColDecl:
    case NodeKind::Param:
        dumpList(ast.b[id], ast.c[id]);
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        break;
    case NodeKind::TestDecl:
    case NodeKind::StaticAssertDecl:
        dumpList(ast.c[id], ast.d[id]);
        dumpNode(ast, ast.a[id], strings, out, depth + 1);
        break;
    default:
        break;
    }
}

} // namespace

std::string dumpAst(const AstPool& ast, NodeId root, const StringPool& strings)
{
    std::ostringstream out;
    dumpNode(ast, root, strings, out, 0);
    return out.str();
}

namespace {

NodeId cloneSubtreeImpl(AstPool& ast, NodeId root, std::vector<NodeId>& scratch)
{
    if (root == kInvalidNode || root >= ast.kinds.size()) {
        return kInvalidNode;
    }

    // Copy all fields before recursing because AstPool vectors reallocate on add().
    const NodeKind kind = ast.kinds[root];
    const Span span = ast.spans[root];
    const SymId name = ast.names[root];
    const uint32_t flagBits = ast.flags[root];
    uint32_t fa = ast.a[root];
    uint32_t fb = ast.b[root];
    uint32_t fc = ast.c[root];
    uint32_t fd = ast.d[root];

    auto cloneList = [&](uint32_t start, uint32_t count) -> NodeList {
        if (count == 0) {
            return NodeList{0, 0};
        }
        const size_t mark = scratch.size();
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
            if (pos >= ast.listPool.size()) {
                break;
            }
            const NodeId orig = ast.listPool[static_cast<size_t>(pos)];
            scratch.push_back(cloneSubtreeImpl(ast, orig, scratch));
        }
        const NodeList nl = ast.addList(std::span<const NodeId>(scratch.data() + mark, scratch.size() - mark));
        scratch.resize(mark);
        return nl;
    };

    switch (kind) {
    case NodeKind::File:
    case NodeKind::Block:
    case NodeKind::TupleExpr:
    case NodeKind::ArrayExpr:
    case NodeKind::RaceExpr:
    case NodeKind::EmbedExpr:
    case NodeKind::TypeTuple:
    case NodeKind::TypeErrorUnion:
    case NodeKind::PatternTuple:
    case NodeKind::PatternStruct:
    case NodeKind::PatternOr:
    case NodeKind::CapDecl:
    case NodeKind::CapsetDecl:
    case NodeKind::TraitDecl:
    case NodeKind::Attr:
    case NodeKind::StructDecl:
    case NodeKind::TableDecl:
    case NodeKind::EnumDecl: {
        // Note: EnumDecl stores reprSym (SymId, not NodeId) in c, so fc stays untouched.
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        break;
    }
    case NodeKind::OverlayDecl:
    case NodeKind::Variant: {
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        const NodeList al = cloneList(fc, fd);
        fc = al.start;
        fd = al.count;
        break;
    }
    case NodeKind::ImportDecl:
    case NodeKind::CImportDecl:
    case NodeKind::CppImportDecl: {
        const NodeList al = cloneList(fc, fd);
        fc = al.start;
        fd = al.count;
        break;
    }
    case NodeKind::FnDecl:
    case NodeKind::ImplDecl:
    case NodeKind::LambdaExpr: {
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        fc = cloneSubtreeImpl(ast, fc, scratch);
        fd = cloneSubtreeImpl(ast, fd, scratch);
        break;
    }
    case NodeKind::GenParam:
    case NodeKind::TypeDecl:
    case NodeKind::WithStmt:
    case NodeKind::CapHandlerDecl:
    case NodeKind::TypeFn: {
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        fc = cloneSubtreeImpl(ast, fc, scratch);
        break;
    }
    case NodeKind::CallExpr:
    case NodeKind::GenericApplyExpr:
    case NodeKind::TypePath:
    case NodeKind::PatternPath:
    case NodeKind::PatternDotVariant:
    case NodeKind::MatchExpr: {
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        fc = cloneSubtreeImpl(ast, fc, scratch);
        break;
    }
    case NodeKind::StructLitExpr: {
        const NodeList nl = cloneList(fa, fb);
        fa = nl.start;
        fb = nl.count;
        fc = cloneSubtreeImpl(ast, fc, scratch);
        fd = cloneSubtreeImpl(ast, fd, scratch);
        break;
    }
    case NodeKind::MatchArm:
    case NodeKind::IfExpr:
    case NodeKind::ForStmt:
    case NodeKind::WeakStmt:
    case NodeKind::LetStmt: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        fb = cloneSubtreeImpl(ast, fb, scratch);
        fc = cloneSubtreeImpl(ast, fc, scratch);
        break;
    }
    case NodeKind::VarStmt: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        fb = cloneSubtreeImpl(ast, fb, scratch);
        const NodeList al = cloneList(fc, fd);
        fc = al.start;
        fd = al.count;
        break;
    }
    case NodeKind::CatchExpr:
    case NodeKind::BinaryExpr:
    case NodeKind::RangeExpr:
    case NodeKind::AssignStmt:
    case NodeKind::CoalesceExpr:
    case NodeKind::IndexExpr:
    case NodeKind::TypeArray: {
        // BinaryExpr stores TokenKind in c; CatchExpr stores SymIds in c/d; leave fc/fd untouched.
        fa = cloneSubtreeImpl(ast, fa, scratch);
        fb = cloneSubtreeImpl(ast, fb, scratch);
        break;
    }
    case NodeKind::ConstDecl: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        fb = cloneSubtreeImpl(ast, fb, scratch);
        const NodeList al = cloneList(fc, fd);
        fc = al.start;
        fd = al.count;
        break;
    }
    case NodeKind::UnaryExpr:
    case NodeKind::MoveExpr:
    case NodeKind::FailExpr:
    case NodeKind::TryExpr:
    case NodeKind::DeferStmt:
    case NodeKind::ErrDeferStmt:
    case NodeKind::ReturnStmt:
    case NodeKind::BreakStmt:
    case NodeKind::ExprStmt:
    case NodeKind::LoopExpr:
    case NodeKind::TrustExpr:
    case NodeKind::ScopeStmt:
    case NodeKind::CallArg:
    case NodeKind::TypeView:
    case NodeKind::FieldExpr:
    case NodeKind::TupleIndexExpr:
    case NodeKind::FieldInit:
    case NodeKind::Contract:
    case NodeKind::AttrArg:
    case NodeKind::FailsItem:
    case NodeKind::PatternField: {
        // UnaryExpr stores TokenKind in c; leave fc untouched.
        fa = cloneSubtreeImpl(ast, fa, scratch);
        break;
    }
    case NodeKind::CapBind:
    case NodeKind::FieldDecl: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        const NodeList al = cloneList(fb, fc);
        fb = al.start;
        fc = al.count;
        fd = cloneSubtreeImpl(ast, fd, scratch);
        break;
    }
    case NodeKind::ColDecl:
    case NodeKind::Param: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        const NodeList al = cloneList(fb, fc);
        fb = al.start;
        fc = al.count;
        break;
    }
    case NodeKind::TestDecl:
    case NodeKind::StaticAssertDecl: {
        fa = cloneSubtreeImpl(ast, fa, scratch);
        const NodeList al = cloneList(fc, fd);
        fc = al.start;
        fd = al.count;
        break;
    }
    default:
        // Leaf nodes (LiteralExpr, IdentExpr, DotVariantExpr, PatternWild, PatternLit,
        // ContinueStmt, ImportDecl, NeedsItem, Bound, etc.) carry no child NodeIds.
        break;
    }

    return ast.add(kind, span, name, flagBits, fa, fb, fc, fd);
}

} // namespace

NodeId cloneSubtree(AstPool& ast, NodeId root)
{
    std::vector<NodeId> scratch;
    scratch.reserve(32U);
    return cloneSubtreeImpl(ast, root, scratch);
}

} // namespace Stria
