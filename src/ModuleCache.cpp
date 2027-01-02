// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ModuleCache.h"

#include "BuildCache.h"
#include "Lockfile.h"
#include "Manifest.h"
#include "TargetInfo.h"

#include <algorithm>
#include <charconv>
#include <set>
#include <system_error>
#include <utility>

namespace Stria {

namespace ModuleCacheDetail {

constexpr std::string_view kIfaceSchema = "stria-mod-iface-v1";
constexpr std::string_view kBodySchema = "stria-mod-body-v1";
constexpr std::string_view kDepsSchema = "stria-mod-deps-v1";
constexpr std::string_view kModKeySchema = "stria-mod-key-v1";
constexpr std::string_view kSmodSchema = "stria-smod-v1";
constexpr std::string_view kSirSchema = "stria-sir-v1";
constexpr std::string_view kCObjSchema = "stria-cobj-v1";
constexpr uintmax_t kMaxArtifactBytes = 65536ULL;
constexpr uint32_t kMaxAstDepth = 512U;

bool isHex64Lower(std::string_view sv)
{
    if (sv.size() != 64U) {
        return false;
    }
    for (char c : sv) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool parseU64Strict(std::string_view text, uint64_t& out)
{
    if (text.empty()) {
        return false;
    }
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), val);
    if (ec != std::errc{} || ptr != text.data() + text.size()) {
        return false;
    }
    out = val;
    return true;
}

std::vector<std::string_view> splitLinesTrimCr(std::string_view text)
{
    std::vector<std::string_view> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1U);
        }
        lines.push_back(line);
        pos = (nl < text.size()) ? (nl + 1U) : text.size();
    }
    return lines;
}

void feedBytes(Sha256& h, std::string_view sv)
{
    if (!sv.empty()) {
        h.update(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
    }
}

void feedU32(Sha256& h, uint32_t v)
{
    uint8_t buf[4];
    buf[0] = static_cast<uint8_t>(v & 0xFFU);
    buf[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    buf[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    buf[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    h.update(buf, sizeof(buf));
}

void feedU64(Sha256& h, uint64_t v)
{
    uint8_t buf[8];
    for (unsigned i = 0; i < 8U; ++i) {
        buf[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFULL);
    }
    h.update(buf, sizeof(buf));
}

void feedField(Sha256& h, std::string_view tag, std::string_view val)
{
    const uint8_t sep = 0U;
    feedBytes(h, tag);
    h.update(&sep, 1U);
    feedU64(h, static_cast<uint64_t>(val.size()));
    feedBytes(h, val);
    h.update(&sep, 1U);
}

void feedSym(Sha256& h, const StringPool& strings, SymId sym)
{
    if (sym == kInvalidSym) {
        feedField(h, "sym", "");
    } else {
        feedField(h, "sym", strings.view(sym));
    }
}

std::filesystem::path normalizeAbsolutePath(const std::filesystem::path& path)
{
    if (path.empty()) {
        return {};
    }
    std::error_code ec;
    const auto abs = std::filesystem::absolute(path, ec);
    const std::filesystem::path base = ec ? path : abs;
    const auto canon = std::filesystem::weakly_canonical(base, ec);
    std::string norm = (ec ? base.lexically_normal() : canon.lexically_normal()).string();
    while (norm.size() > 1U && norm.back() == '/') {
        norm.pop_back();
    }
    return std::filesystem::path(std::move(norm));
}

std::string moduleLogicalKey(const LoadedModule& lm)
{
    return lm.pathStr + "\t" + normalizeAbsolutePath(lm.filePath).string();
}

bool declListHasKind(const AstPool& ast, uint32_t start, uint32_t count, NodeKind targetKind)
{
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
        if (pos >= ast.listPool.size()) {
            break;
        }
        const NodeId item = ast.listPool[static_cast<size_t>(pos)];
        if (item != kInvalidNode && item < ast.kinds.size() && ast.kinds[item] == targetKind) {
            return true;
        }
    }
    return false;
}

bool fnHasBodyAffectingAttr(const AstPool& ast, const StringPool& strings, NodeId fnDecl)
{
    if (fnDecl == kInvalidNode || fnDecl >= ast.kinds.size()) {
        return false;
    }
    if ((ast.flags[fnDecl] & kFlagConst) != 0U) {
        return true;
    }
    const uint32_t start = ast.a[fnDecl];
    const uint32_t count = ast.b[fnDecl];
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
        if (pos >= ast.listPool.size()) {
            break;
        }
        const NodeId item = ast.listPool[static_cast<size_t>(pos)];
        if (item == kInvalidNode || item >= ast.kinds.size() || ast.kinds[item] != NodeKind::Attr) {
            continue;
        }
        if (ast.names[item] == kInvalidSym) {
            continue;
        }
        const std::string_view attrName = strings.view(ast.names[item]);
        if (attrName == "kernel" || attrName == "inline" || attrName == "export" || attrName == "vertex"
            || attrName == "fragment" || attrName == "compute") {
            return true;
        }
    }
    return false;
}

void hashCanonicalNode(Sha256& h, const AstPool& ast, const StringPool& strings, NodeId id, bool skipFnBody,
                       uint32_t depth, bool& sawEmbed, bool& depthOverflow);

void hashCanonicalList(Sha256& h, const AstPool& ast, const StringPool& strings, uint32_t start, uint32_t count,
                       uint32_t depth, bool& sawEmbed, bool& depthOverflow)
{
    feedU32(h, count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
        if (pos >= ast.listPool.size()) {
            break;
        }
        hashCanonicalNode(h, ast, strings, ast.listPool[static_cast<size_t>(pos)], /*skipFnBody=*/false, depth + 1U,
                          sawEmbed, depthOverflow);
        if (depthOverflow) {
            return;
        }
    }
}

void hashCanonicalNode(Sha256& h, const AstPool& ast, const StringPool& strings, NodeId id, bool skipFnBody,
                       uint32_t depth, bool& sawEmbed, bool& depthOverflow)
{
    if (depthOverflow || depth >= kMaxAstDepth) {
        depthOverflow = true;
        return;
    }
    if (id == kInvalidNode || id >= ast.kinds.size()) {
        feedU32(h, 0U);
        return;
    }

    const NodeKind kind = ast.kinds[id];
    if (kind == NodeKind::EmbedExpr) {
        sawEmbed = true;
    }
    feedU32(h, static_cast<uint32_t>(kind) + 1U);
    feedU32(h, ast.flags[id]);
    feedSym(h, strings, ast.names[id]);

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
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        break;
    case NodeKind::EnumDecl:
        feedSym(h, strings, ast.c[id]);
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        break;
    case NodeKind::OverlayDecl:
    case NodeKind::Variant:
        hashCanonicalList(h, ast, strings, ast.c[id], ast.d[id], depth, sawEmbed, depthOverflow);
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        break;
    case NodeKind::OverlayItem:
        feedSym(h, strings, ast.a[id]);
        feedSym(h, strings, ast.b[id]);
        break;
    case NodeKind::ImportDecl:
    case NodeKind::CImportDecl:
    case NodeKind::CppImportDecl:
        feedSym(h, strings, ast.a[id]);
        hashCanonicalList(h, ast, strings, ast.c[id], ast.d[id], depth, sawEmbed, depthOverflow);
        break;
    case NodeKind::FnDecl:
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.c[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        if (!skipFnBody) {
            hashCanonicalNode(h, ast, strings, ast.d[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        }
        break;
    case NodeKind::ImplDecl:
    case NodeKind::LambdaExpr:
    case NodeKind::StructLitExpr:
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.c[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.d[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::GenParam:
    case NodeKind::TypeDecl:
    case NodeKind::WithStmt:
    case NodeKind::CapHandlerDecl:
    case NodeKind::TypeFn:
    case NodeKind::CallExpr:
    case NodeKind::GenericApplyExpr:
    case NodeKind::TypePath:
    case NodeKind::PatternPath:
    case NodeKind::PatternDotVariant:
    case NodeKind::MatchExpr:
        hashCanonicalList(h, ast, strings, ast.a[id], ast.b[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.c[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::MatchArm:
    case NodeKind::IfExpr:
    case NodeKind::ForStmt:
    case NodeKind::WeakStmt:
    case NodeKind::LetStmt:
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.b[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.c[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::BinaryExpr:
    case NodeKind::AssignStmt:
        feedU32(h, ast.c[id]);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.b[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::CatchExpr:
        feedSym(h, strings, ast.c[id]);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.b[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::VarStmt:
    case NodeKind::RangeExpr:
    case NodeKind::CoalesceExpr:
    case NodeKind::IndexExpr:
    case NodeKind::TypeArray:
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.b[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::ConstDecl:
        hashCanonicalList(h, ast, strings, ast.c[id], ast.d[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.b[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::UnaryExpr:
        feedU32(h, ast.c[id]);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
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
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::CapBind:
    case NodeKind::FieldDecl:
        hashCanonicalList(h, ast, strings, ast.b[id], ast.c[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.d[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::ColDecl:
    case NodeKind::Param:
        hashCanonicalList(h, ast, strings, ast.b[id], ast.c[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::TestDecl:
    case NodeKind::StaticAssertDecl:
        hashCanonicalList(h, ast, strings, ast.c[id], ast.d[id], depth, sawEmbed, depthOverflow);
        hashCanonicalNode(h, ast, strings, ast.a[id], /*skipFnBody=*/false, depth + 1U, sawEmbed, depthOverflow);
        break;
    case NodeKind::LiteralExpr:
    case NodeKind::PatternLit:
        feedU32(h, ast.c[id]);
        break;
    default:
        break;
    }
}

bool moduleHasPublicGenerics(const LoadedModule& lm, const Program& program, const AstPool& ast,
                             const StringPool& strings)
{
    if (lm.fileRoot == kInvalidNode || lm.fileRoot >= ast.kinds.size()) {
        return false;
    }
    const uint32_t dStart = ast.a[lm.fileRoot];
    const uint32_t dCount = ast.b[lm.fileRoot];
    for (uint32_t di = 0; di < dCount; ++di) {
        const uint64_t pos = static_cast<uint64_t>(dStart) + static_cast<uint64_t>(di);
        if (pos >= ast.listPool.size()) {
            break;
        }
        const NodeId decl = ast.listPool[static_cast<size_t>(pos)];
        if (decl == kInvalidNode || decl >= ast.kinds.size()) {
            continue;
        }
        if (!evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
            continue;
        }
        const NodeKind kind = ast.kinds[decl];
        const bool isPub = (ast.flags[decl] & kFlagPub) != 0U;
        if (kind == NodeKind::FnDecl || kind == NodeKind::StructDecl || kind == NodeKind::TableDecl
            || kind == NodeKind::EnumDecl || kind == NodeKind::TypeDecl || kind == NodeKind::TraitDecl) {
            if (isPub && declListHasKind(ast, ast.a[decl], ast.b[decl], NodeKind::GenParam)) {
                return true;
            }
        } else if (kind == NodeKind::ImplDecl) {
            if (declListHasKind(ast, ast.a[decl], ast.b[decl], NodeKind::GenParam)) {
                return true;
            }
            const uint32_t mStart = ast.a[decl];
            const uint32_t mCount = ast.b[decl];
            for (uint32_t mi = 0; mi < mCount; ++mi) {
                const uint64_t mPos = static_cast<uint64_t>(mStart) + static_cast<uint64_t>(mi);
                if (mPos >= ast.listPool.size()) {
                    break;
                }
                const NodeId item = ast.listPool[static_cast<size_t>(mPos)];
                if (item != kInvalidNode && item < ast.kinds.size() && ast.kinds[item] == NodeKind::FnDecl
                    && evalDeclTargetAttrs(ast, strings, item, program.target, nullptr)
                    && declListHasKind(ast, ast.a[item], ast.b[item], NodeKind::GenParam)) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::optional<std::string> computeModuleInterfaceHash(const Program& program, size_t modIdx, const AstPool& ast,
                                                      const StringPool& strings, std::string_view compilerFp,
                                                      std::string_view targetKey,
                                                      const std::vector<std::string>& modEmbedDigests)
{
    const auto& lm = program.modules[modIdx];
    Sha256 h;
    feedField(h, "schema", kIfaceSchema);
    feedField(h, "compiler_fp", compilerFp);
    feedField(h, "target", targetKey);
    feedField(h, "path", lm.pathStr);
    feedField(h, "local_path", lm.packageLocalPath);
    const std::string flagsStr = std::string(lm.isStd ? "1" : "0") + (lm.fromPathDep ? "1" : "0")
        + (lm.packageFfiAllowed ? "1" : "0") + (lm.depFfiAllowed ? "1" : "0") + (lm.depHasFfiManifest ? "1" : "0");
    feedField(h, "flags", flagsStr);

    std::vector<std::string> impEdges;
    impEdges.reserve(lm.imports.size());
    for (const auto& imp : lm.imports) {
        std::string edge;
        if (imp.alias != kInvalidSym) {
            edge.append(strings.view(imp.alias));
        }
        edge.push_back('=');
        if (imp.targetModuleId < program.modules.size()) {
            edge.append(moduleLogicalKey(program.modules[imp.targetModuleId]));
        }
        impEdges.push_back(std::move(edge));
    }
    std::sort(impEdges.begin(), impEdges.end());
    for (const auto& edge : impEdges) {
        feedField(h, "import", edge);
    }

    const bool hasPubGenerics = moduleHasPublicGenerics(lm, program, ast, strings);
    bool constHasEmbed = false;
    bool sawEmbed = false;
    bool depthOverflow = false;

    if (lm.fileRoot != kInvalidNode && lm.fileRoot < ast.kinds.size()) {
        const uint32_t dStart = ast.a[lm.fileRoot];
        const uint32_t dCount = ast.b[lm.fileRoot];
        for (uint32_t di = 0; di < dCount && !depthOverflow; ++di) {
            const uint64_t pos = static_cast<uint64_t>(dStart) + static_cast<uint64_t>(di);
            if (pos >= ast.listPool.size()) {
                break;
            }
            const NodeId decl = ast.listPool[static_cast<size_t>(pos)];
            if (decl == kInvalidNode || decl >= ast.kinds.size()) {
                continue;
            }
            if (!evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                continue;
            }
            const NodeKind kind = ast.kinds[decl];
            if (kind == NodeKind::ImportDecl || kind == NodeKind::TestDecl || kind == NodeKind::StaticAssertDecl) {
                continue;
            }
            if (kind == NodeKind::FnDecl) {
                const bool isPub = (ast.flags[decl] & kFlagPub) != 0U;
                const bool isGeneric = declListHasKind(ast, ast.a[decl], ast.b[decl], NodeKind::GenParam);
                const bool bodyAffectsInterface = isGeneric || fnHasBodyAffectingAttr(ast, strings, decl);
                if (bodyAffectsInterface) {
                    feedField(h, "decl", "fn_full");
                    hashCanonicalNode(h, ast, strings, decl, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                } else if (isPub || hasPubGenerics) {
                    feedField(h, "decl", isPub ? "pub_fn_sig" : "priv_fn_sig");
                    hashCanonicalNode(h, ast, strings, decl, /*skipFnBody=*/true, 0U, sawEmbed, depthOverflow);
                }
                continue;
            }
            if (kind == NodeKind::CapHandlerDecl) {
                const bool isPub = (ast.flags[decl] & kFlagPub) != 0U;
                if (!isPub && !hasPubGenerics) {
                    continue;
                }
                feedField(h, "decl", isPub ? "pub_cap_handler_hdr" : "priv_cap_handler_hdr");
                feedU32(h, ast.flags[decl]);
                feedSym(h, strings, ast.names[decl]);
                hashCanonicalNode(h, ast, strings, ast.c[decl], /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                const uint32_t mStart = ast.a[decl];
                const uint32_t mCount = ast.b[decl];
                for (uint32_t mi = 0; mi < mCount && !depthOverflow; ++mi) {
                    const uint64_t mPos = static_cast<uint64_t>(mStart) + static_cast<uint64_t>(mi);
                    if (mPos >= ast.listPool.size()) {
                        break;
                    }
                    const NodeId item = ast.listPool[static_cast<size_t>(mPos)];
                    if (item == kInvalidNode || item >= ast.kinds.size()) {
                        continue;
                    }
                    if (ast.kinds[item] == NodeKind::FnDecl) {
                        if (!evalDeclTargetAttrs(ast, strings, item, program.target, nullptr)) {
                            continue;
                        }
                        hashCanonicalNode(h, ast, strings, item, /*skipFnBody=*/true, 0U, sawEmbed, depthOverflow);
                    } else {
                        hashCanonicalNode(h, ast, strings, item, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                    }
                }
                continue;
            }
            if (kind == NodeKind::ImplDecl) {
                const bool isGenericImpl = declListHasKind(ast, ast.a[decl], ast.b[decl], NodeKind::GenParam);
                if (isGenericImpl) {
                    feedField(h, "decl", "impl_full");
                    hashCanonicalNode(h, ast, strings, decl, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                    continue;
                }
                const bool isTraitImpl = (ast.d[decl] != kInvalidNode);
                feedField(h, "decl", "impl_hdr");
                feedU32(h, ast.flags[decl]);
                hashCanonicalNode(h, ast, strings, ast.c[decl], /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                hashCanonicalNode(h, ast, strings, ast.d[decl], /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                const uint32_t mStart = ast.a[decl];
                const uint32_t mCount = ast.b[decl];
                for (uint32_t mi = 0; mi < mCount && !depthOverflow; ++mi) {
                    const uint64_t mPos = static_cast<uint64_t>(mStart) + static_cast<uint64_t>(mi);
                    if (mPos >= ast.listPool.size()) {
                        break;
                    }
                    const NodeId item = ast.listPool[static_cast<size_t>(mPos)];
                    if (item == kInvalidNode || item >= ast.kinds.size()) {
                        continue;
                    }
                    if (ast.kinds[item] != NodeKind::FnDecl) {
                        hashCanonicalNode(h, ast, strings, item, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                        continue;
                    }
                    if (!evalDeclTargetAttrs(ast, strings, item, program.target, nullptr)) {
                        continue;
                    }
                    const bool mPub = (ast.flags[item] & kFlagPub) != 0U;
                    const bool mGen = declListHasKind(ast, ast.a[item], ast.b[item], NodeKind::GenParam);
                    const bool mFull = mGen || fnHasBodyAffectingAttr(ast, strings, item);
                    if (mFull) {
                        feedField(h, "method", "full");
                        hashCanonicalNode(h, ast, strings, item, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
                    } else if (mPub || isTraitImpl || hasPubGenerics) {
                        feedField(h, "method", "sig");
                        hashCanonicalNode(h, ast, strings, item, /*skipFnBody=*/true, 0U, sawEmbed, depthOverflow);
                    }
                }
                continue;
            }
            if (kind == NodeKind::ConstDecl) {
                constHasEmbed = true;
            }
            feedField(h, "decl", "full");
            hashCanonicalNode(h, ast, strings, decl, /*skipFnBody=*/false, 0U, sawEmbed, depthOverflow);
        }
    }

    if (depthOverflow) {
        return std::nullopt;
    }

    if ((sawEmbed || constHasEmbed || hasPubGenerics) && !modEmbedDigests.empty()) {
        for (const auto& ed : modEmbedDigests) {
            feedField(h, "iface_embed", ed);
        }
    }

    return h.finalHex();
}

std::optional<std::string> computeManifestDigest(const Program& program)
{
    std::set<std::string> manifestFiles;
    auto addIfRegular = [&](const std::filesystem::path& p) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec) && !ec) {
            manifestFiles.insert(normalizeAbsolutePath(p).string());
        }
    };
    auto addEnclosingWorkspace = [&](const std::filesystem::path& startDir) {
        if (startDir.empty()) {
            return;
        }
        const auto wsManifest = findWorkspaceRoot(startDir);
        if (wsManifest) {
            addIfRegular(*wsManifest);
            if (wsManifest->has_parent_path()) {
                addIfRegular(wsManifest->parent_path() / "stria.lock");
            }
        }
    };
    if (program.manifest && !program.manifest->manifestPath.empty()) {
        addIfRegular(program.manifest->manifestPath);
        if (!program.manifest->rootDir.empty()) {
            addIfRegular(program.manifest->rootDir / "stria.lock");
            addEnclosingWorkspace(program.manifest->rootDir);
        }
        for (const auto& dep : program.manifest->pathDeps) {
            addIfRegular(dep.path / "stria.toml");
            addIfRegular(dep.path / "stria.lock");
        }
    }
    for (const auto& lm : program.modules) {
        if (!lm.packageRoot.empty()) {
            addIfRegular(lm.packageRoot / "stria.toml");
            addIfRegular(lm.packageRoot / "stria.lock");
            addEnclosingWorkspace(lm.packageRoot);
        }
    }
    Sha256 h;
    feedField(h, "manifests", "v1");
    for (const auto& p : manifestFiles) {
        const auto dig = sha256RegularFileHex(p);
        if (!dig) {
            return std::nullopt;
        }
        feedField(h, "mf_path", p);
        feedField(h, "mf_sha256", *dig);
    }
    return h.finalHex();
}

std::string formatSmodPayload(const ModuleSummaryArtifact& art)
{
    std::string out;
    out.reserve(512U);
    out.append(kSmodSchema);
    out.push_back('\n');
    out.append("module_key=" + art.moduleKey + "\n");
    out.append("interface_hash=" + art.interfaceHash + "\n");
    out.append("body_hash=" + art.bodyHash + "\n");
    out.append("deps_interface_hash=" + art.depsInterfaceHash + "\n");
    out.append("fn_count=" + std::to_string(art.fnCount) + "\n");
    out.append("type_count=" + std::to_string(art.typeCount) + "\n");
    out.append("const_count=" + std::to_string(art.constCount) + "\n");
    out.append("rvsdg_fn_count=" + std::to_string(art.rvsdgFnCount) + "\n");
    out.append("rvsdg_node_count=" + std::to_string(art.rvsdgNodeCount) + "\n");
    out.append("rvsdg_region_count=" + std::to_string(art.rvsdgRegionCount) + "\n");
    out.append("rvsdg_bce_eliminated=" + std::to_string(art.rvsdgBceEliminated) + "\n");
    out.append("rvsdg_digest=" + art.rvsdgDigest + "\n");
    return out;
}

std::string formatSirPayload(const ModuleIrArtifact& art)
{
    std::string out;
    out.reserve(512U);
    out.append(kSirSchema);
    out.push_back('\n');
    out.append("module_key=" + art.moduleKey + "\n");
    out.append("interface_hash=" + art.interfaceHash + "\n");
    out.append("body_hash=" + art.bodyHash + "\n");
    out.append("deps_interface_hash=" + art.depsInterfaceHash + "\n");
    out.append("fn_count=" + std::to_string(art.fnCount) + "\n");
    out.append("node_count=" + std::to_string(art.nodeCount) + "\n");
    out.append("region_count=" + std::to_string(art.regionCount) + "\n");
    out.append("bce_eliminated=" + std::to_string(art.bceEliminated) + "\n");
    out.append("const_folded=" + std::to_string(art.constFolded) + "\n");
    out.append("ir_digest=" + art.irDigest + "\n");
    return out;
}

std::string computeModuleRvsdgDigest(uint32_t moduleId, const RvsdgModule& rvsdg, uint64_t& outFnCount,
                                     uint64_t& outNodeCount, uint64_t& outRegionCount, uint64_t& outBce,
                                     uint64_t& outConstFolded)
{
    outFnCount = 0;
    outNodeCount = 0;
    outRegionCount = 0;
    outBce = 0;
    outConstFolded = 0;
    Sha256 h;
    feedField(h, "schema", "stria-mod-ir-digest-v1");
    feedU32(h, moduleId);
    for (const auto& fn : rvsdg.functions) {
        if (fn.moduleId != moduleId) {
            continue;
        }
        ++outFnCount;
        outNodeCount += fn.liveNodeCount;
        outRegionCount += fn.regionCount;
        outBce += fn.bceEliminated;
        outConstFolded += fn.constFolded;
        feedU32(h, fn.fnIdx);
        feedU32(h, fn.liveNodeCount);
        feedU32(h, fn.regionCount);
        feedU32(h, fn.bceEliminated);
        feedU32(h, fn.constFolded);
        feedU32(h, fn.cseEliminated);
        feedU32(h, fn.dceEliminated);
    }
    return h.finalHex();
}

} // namespace ModuleCacheDetail

std::optional<std::vector<ModuleFingerprint>>
computeProgramModuleFingerprints(const Program& program, const AstPool& ast, const SourceManager& sources,
                                 const StringPool& strings, std::string_view modeFlags, bool cliNoCache,
                                 const std::filesystem::path& cacheDir)
{
    if (isBuildCacheDisabled(cliNoCache)) {
        return std::nullopt;
    }
    if (programHasExternalFfi(program, ast, strings)) {
        return std::nullopt;
    }
    const auto compilerFp = runningCompilerFingerprint(cacheDir);
    if (!compilerFp) {
        return std::nullopt;
    }
    const auto manifestDigest = ModuleCacheDetail::computeManifestDigest(program);
    if (!manifestDigest) {
        return std::nullopt;
    }

    const std::string targetKey = targetCacheKey(program.target);
    const size_t modCount = program.modules.size();
    std::vector<ModuleFingerprint> out(modCount);

    for (size_t i = 0; i < modCount; ++i) {
        const auto& lm = program.modules[i];
        if (lm.fileId == kInvalidFile) {
            return std::nullopt;
        }

        std::vector<std::string> embedPaths;
        if (!collectModuleEmbedAssetPaths(program, i, ast, strings, /*stopOnInvalid=*/true, embedPaths)) {
            return std::nullopt;
        }
        std::vector<std::string> embedDigests;
        embedDigests.reserve(embedPaths.size());
        for (const auto& ep : embedPaths) {
            const auto eh = sha256EmbedFileHex(ep);
            if (!eh) {
                return std::nullopt;
            }
            embedDigests.push_back(ep + "=" + *eh);
        }

        ModuleFingerprint fp;
        fp.moduleId = lm.id;
        fp.logicalKey = ModuleCacheDetail::moduleLogicalKey(lm);
        const auto ifaceHash = ModuleCacheDetail::computeModuleInterfaceHash(program, i, ast, strings, *compilerFp,
                                                                             targetKey, embedDigests);
        if (!ifaceHash) {
            return std::nullopt;
        }
        fp.interfaceHash = *ifaceHash;

        Sha256 bh;
        ModuleCacheDetail::feedField(bh, "schema", ModuleCacheDetail::kBodySchema);
        ModuleCacheDetail::feedField(bh, "compiler_fp", *compilerFp);
        ModuleCacheDetail::feedField(bh, "target", targetKey);
        ModuleCacheDetail::feedField(bh, "logical_key", fp.logicalKey);
        ModuleCacheDetail::feedField(bh, "source", sources.file(lm.fileId).content);
        for (const auto& ed : embedDigests) {
            ModuleCacheDetail::feedField(bh, "embed", ed);
        }
        fp.bodyHash = bh.finalHex();
        out[i] = std::move(fp);
    }

    // Compute transitive dependency interface hashes so editing a non-generic body keeps callers unchanged.
    for (size_t i = 0; i < modCount; ++i) {
        std::vector<uint8_t> visited(modCount, 0U);
        std::vector<size_t> worklist;
        for (const auto& imp : program.modules[i].imports) {
            if (imp.targetModuleId < modCount && imp.targetModuleId != i && visited[imp.targetModuleId] == 0U) {
                visited[imp.targetModuleId] = 1U;
                worklist.push_back(imp.targetModuleId);
            }
        }
        std::vector<std::pair<std::string, std::string>> depIfaces;
        while (!worklist.empty()) {
            const size_t cur = worklist.back();
            worklist.pop_back();
            depIfaces.emplace_back(out[cur].logicalKey, out[cur].interfaceHash);
            for (const auto& imp : program.modules[cur].imports) {
                if (imp.targetModuleId < modCount && imp.targetModuleId != i && visited[imp.targetModuleId] == 0U) {
                    visited[imp.targetModuleId] = 1U;
                    worklist.push_back(imp.targetModuleId);
                }
            }
        }
        std::sort(depIfaces.begin(), depIfaces.end());

        Sha256 dh;
        ModuleCacheDetail::feedField(dh, "schema", ModuleCacheDetail::kDepsSchema);
        ModuleCacheDetail::feedField(dh, "manifest", *manifestDigest);
        for (const auto& [depKey, depIface] : depIfaces) {
            ModuleCacheDetail::feedField(dh, "dep_key", depKey);
            ModuleCacheDetail::feedField(dh, "dep_iface", depIface);
        }
        out[i].depsInterfaceHash = dh.finalHex();

        Sha256 kh;
        ModuleCacheDetail::feedField(kh, "schema", ModuleCacheDetail::kModKeySchema);
        ModuleCacheDetail::feedField(kh, "compiler_fp", *compilerFp);
        ModuleCacheDetail::feedField(kh, "target", targetKey);
        ModuleCacheDetail::feedField(kh, "mode_flags", modeFlags);
        ModuleCacheDetail::feedField(kh, "is_entry", (i == program.entryModuleId) ? "1" : "0");
        ModuleCacheDetail::feedField(kh, "body_hash", out[i].bodyHash);
        ModuleCacheDetail::feedField(kh, "deps_iface_hash", out[i].depsInterfaceHash);
        out[i].moduleCacheKey = kh.finalHex();
    }

    return out;
}

std::filesystem::path moduleSummaryPath(const std::filesystem::path& cacheDir, std::string_view moduleCacheKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(moduleCacheKey)) {
        return {};
    }
    return cacheDir / "modules" / (std::string(moduleCacheKey) + ".smod");
}

std::filesystem::path moduleIrPath(const std::filesystem::path& cacheDir, std::string_view moduleCacheKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(moduleCacheKey)) {
        return {};
    }
    return cacheDir / "ir" / (std::string(moduleCacheKey) + ".sir");
}

std::optional<ModuleSummaryArtifact> verifyModuleSummaryHit(const std::filesystem::path& cacheDir,
                                                            const ModuleFingerprint& fp)
{
    const auto path = moduleSummaryPath(cacheDir, fp.moduleCacheKey);
    if (path.empty()) {
        return std::nullopt;
    }
    std::string text;
    if (!readBoundedRegularFileNoFollow(path, text, ModuleCacheDetail::kMaxArtifactBytes)) {
        return std::nullopt;
    }
    const auto lines = ModuleCacheDetail::splitLinesTrimCr(text);
    if (lines.size() != 14U || lines[0] != ModuleCacheDetail::kSmodSchema) {
        return std::nullopt;
    }
    auto stripPrefix = [](std::string_view line, std::string_view pfx) -> std::optional<std::string_view> {
        if (!line.starts_with(pfx)) {
            return std::nullopt;
        }
        return line.substr(pfx.size());
    };

    const auto mk = stripPrefix(lines[1], "module_key=");
    const auto ih = stripPrefix(lines[2], "interface_hash=");
    const auto bh = stripPrefix(lines[3], "body_hash=");
    const auto dh = stripPrefix(lines[4], "deps_interface_hash=");
    const auto fnS = stripPrefix(lines[5], "fn_count=");
    const auto tyS = stripPrefix(lines[6], "type_count=");
    const auto coS = stripPrefix(lines[7], "const_count=");
    const auto rfS = stripPrefix(lines[8], "rvsdg_fn_count=");
    const auto rnS = stripPrefix(lines[9], "rvsdg_node_count=");
    const auto rrS = stripPrefix(lines[10], "rvsdg_region_count=");
    const auto rbS = stripPrefix(lines[11], "rvsdg_bce_eliminated=");
    const auto rd = stripPrefix(lines[12], "rvsdg_digest=");
    const auto integ = stripPrefix(lines[13], "integrity_sha256=");
    if (!mk || !ih || !bh || !dh || !fnS || !tyS || !coS || !rfS || !rnS || !rrS || !rbS || !rd || !integ) {
        return std::nullopt;
    }
    if (*mk != fp.moduleCacheKey || *ih != fp.interfaceHash || *bh != fp.bodyHash || *dh != fp.depsInterfaceHash
        || !ModuleCacheDetail::isHex64Lower(*rd) || !ModuleCacheDetail::isHex64Lower(*integ)) {
        return std::nullopt;
    }

    ModuleSummaryArtifact art;
    art.moduleKey = std::string(*mk);
    art.interfaceHash = std::string(*ih);
    art.bodyHash = std::string(*bh);
    art.depsInterfaceHash = std::string(*dh);
    art.rvsdgDigest = std::string(*rd);
    if (!ModuleCacheDetail::parseU64Strict(*fnS, art.fnCount) || !ModuleCacheDetail::parseU64Strict(*tyS, art.typeCount)
        || !ModuleCacheDetail::parseU64Strict(*coS, art.constCount)
        || !ModuleCacheDetail::parseU64Strict(*rfS, art.rvsdgFnCount)
        || !ModuleCacheDetail::parseU64Strict(*rnS, art.rvsdgNodeCount)
        || !ModuleCacheDetail::parseU64Strict(*rrS, art.rvsdgRegionCount)
        || !ModuleCacheDetail::parseU64Strict(*rbS, art.rvsdgBceEliminated)) {
        return std::nullopt;
    }

    const std::string expectedIntegrity = sha256Hex(ModuleCacheDetail::formatSmodPayload(art));
    if (*integ != expectedIntegrity) {
        return std::nullopt;
    }
    return art;
}

bool storeModuleSummary(const std::filesystem::path& cacheDir, const ModuleSummaryArtifact& artifact)
{
    const auto path = moduleSummaryPath(cacheDir, artifact.moduleKey);
    if (path.empty() || !ModuleCacheDetail::isHex64Lower(artifact.interfaceHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.bodyHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.depsInterfaceHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.rvsdgDigest)) {
        return false;
    }
    std::string payload = ModuleCacheDetail::formatSmodPayload(artifact);
    const std::string integ = sha256Hex(payload);
    payload.append("integrity_sha256=");
    payload.append(integ);
    payload.push_back('\n');
    return writeTextFileAtomic(path, payload);
}

std::optional<ModuleIrArtifact> verifyModuleIrHit(const std::filesystem::path& cacheDir, const ModuleFingerprint& fp)
{
    const auto path = moduleIrPath(cacheDir, fp.moduleCacheKey);
    if (path.empty()) {
        return std::nullopt;
    }
    std::string text;
    if (!readBoundedRegularFileNoFollow(path, text, ModuleCacheDetail::kMaxArtifactBytes)) {
        return std::nullopt;
    }
    const auto lines = ModuleCacheDetail::splitLinesTrimCr(text);
    if (lines.size() != 12U || lines[0] != ModuleCacheDetail::kSirSchema) {
        return std::nullopt;
    }
    auto stripPrefix = [](std::string_view line, std::string_view pfx) -> std::optional<std::string_view> {
        if (!line.starts_with(pfx)) {
            return std::nullopt;
        }
        return line.substr(pfx.size());
    };

    const auto mk = stripPrefix(lines[1], "module_key=");
    const auto ih = stripPrefix(lines[2], "interface_hash=");
    const auto bh = stripPrefix(lines[3], "body_hash=");
    const auto dh = stripPrefix(lines[4], "deps_interface_hash=");
    const auto fnS = stripPrefix(lines[5], "fn_count=");
    const auto ndS = stripPrefix(lines[6], "node_count=");
    const auto rgS = stripPrefix(lines[7], "region_count=");
    const auto bceS = stripPrefix(lines[8], "bce_eliminated=");
    const auto cfS = stripPrefix(lines[9], "const_folded=");
    const auto id = stripPrefix(lines[10], "ir_digest=");
    const auto integ = stripPrefix(lines[11], "integrity_sha256=");
    if (!mk || !ih || !bh || !dh || !fnS || !ndS || !rgS || !bceS || !cfS || !id || !integ) {
        return std::nullopt;
    }
    if (*mk != fp.moduleCacheKey || *ih != fp.interfaceHash || *bh != fp.bodyHash || *dh != fp.depsInterfaceHash
        || !ModuleCacheDetail::isHex64Lower(*id) || !ModuleCacheDetail::isHex64Lower(*integ)) {
        return std::nullopt;
    }

    ModuleIrArtifact art;
    art.moduleKey = std::string(*mk);
    art.interfaceHash = std::string(*ih);
    art.bodyHash = std::string(*bh);
    art.depsInterfaceHash = std::string(*dh);
    art.irDigest = std::string(*id);
    if (!ModuleCacheDetail::parseU64Strict(*fnS, art.fnCount) || !ModuleCacheDetail::parseU64Strict(*ndS, art.nodeCount)
        || !ModuleCacheDetail::parseU64Strict(*rgS, art.regionCount)
        || !ModuleCacheDetail::parseU64Strict(*bceS, art.bceEliminated)
        || !ModuleCacheDetail::parseU64Strict(*cfS, art.constFolded)) {
        return std::nullopt;
    }

    const std::string expectedIntegrity = sha256Hex(ModuleCacheDetail::formatSirPayload(art));
    if (*integ != expectedIntegrity) {
        return std::nullopt;
    }
    return art;
}

bool storeModuleIr(const std::filesystem::path& cacheDir, const ModuleIrArtifact& artifact)
{
    const auto path = moduleIrPath(cacheDir, artifact.moduleKey);
    if (path.empty() || !ModuleCacheDetail::isHex64Lower(artifact.interfaceHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.bodyHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.depsInterfaceHash)
        || !ModuleCacheDetail::isHex64Lower(artifact.irDigest)) {
        return false;
    }
    std::string payload = ModuleCacheDetail::formatSirPayload(artifact);
    const std::string integ = sha256Hex(payload);
    payload.append("integrity_sha256=");
    payload.append(integ);
    payload.push_back('\n');
    return writeTextFileAtomic(path, payload);
}

ModuleSummaryArtifact buildModuleSummaryArtifact(const ModuleFingerprint& fp, const SemaResult& sema,
                                                 const RvsdgModule* rvsdg)
{
    ModuleSummaryArtifact art;
    art.moduleKey = fp.moduleCacheKey;
    art.interfaceHash = fp.interfaceHash;
    art.bodyHash = fp.bodyHash;
    art.depsInterfaceHash = fp.depsInterfaceHash;
    for (const auto& fn : sema.fns) {
        if (fn.moduleId == fp.moduleId) {
            ++art.fnCount;
        }
    }
    for (const auto& ci : sema.consts) {
        if (ci.moduleId == fp.moduleId) {
            ++art.constCount;
        }
    }
    art.typeCount = sema.types.count();
    if (rvsdg != nullptr) {
        uint64_t cf = 0;
        art.rvsdgDigest =
            ModuleCacheDetail::computeModuleRvsdgDigest(fp.moduleId, *rvsdg, art.rvsdgFnCount, art.rvsdgNodeCount,
                                                        art.rvsdgRegionCount, art.rvsdgBceEliminated, cf);
    } else {
        art.rvsdgDigest = sha256Hex("none");
    }
    return art;
}

ModuleIrArtifact buildModuleIrArtifact(const ModuleFingerprint& fp, const SemaResult& sema, const RvsdgModule& rvsdg)
{
    (void)sema;
    ModuleIrArtifact art;
    art.moduleKey = fp.moduleCacheKey;
    art.interfaceHash = fp.interfaceHash;
    art.bodyHash = fp.bodyHash;
    art.depsInterfaceHash = fp.depsInterfaceHash;
    art.irDigest = ModuleCacheDetail::computeModuleRvsdgDigest(fp.moduleId, rvsdg, art.fnCount, art.nodeCount,
                                                               art.regionCount, art.bceEliminated, art.constFolded);
    return art;
}

std::string computeCObjectCacheKey(std::string_view compilerFp, std::string_view ccFingerprint,
                                   std::string_view optFlags, std::string_view declsHeaderHash,
                                   std::string_view unitSourceHash)
{
    Sha256 h;
    ModuleCacheDetail::feedField(h, "schema", ModuleCacheDetail::kCObjSchema);
    ModuleCacheDetail::feedField(h, "compiler_fp", compilerFp);
    ModuleCacheDetail::feedField(h, "cc_fp", ccFingerprint);
    ModuleCacheDetail::feedField(h, "opt_flags", optFlags);
    ModuleCacheDetail::feedField(h, "decls_hash", declsHeaderHash);
    ModuleCacheDetail::feedField(h, "unit_hash", unitSourceHash);
    return h.finalHex();
}

std::filesystem::path cObjectCachePath(const std::filesystem::path& cacheDir, std::string_view objKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(objKey)) {
        return {};
    }
    return cacheDir / "obj" / (std::string(objKey) + ".o");
}

std::filesystem::path cObjectStampPath(const std::filesystem::path& cacheDir, std::string_view objKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(objKey)) {
        return {};
    }
    return cacheDir / "obj" / (std::string(objKey) + ".stamp");
}

std::filesystem::path nativeObjectCachePath(const std::filesystem::path& cacheDir, std::string_view objKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(objKey)) {
        return {};
    }
    return cacheDir / "nobj" / (std::string(objKey) + ".o");
}

std::filesystem::path nativeObjectStampPath(const std::filesystem::path& cacheDir, std::string_view objKey)
{
    if (cacheDir.empty() || !ModuleCacheDetail::isHex64Lower(objKey)) {
        return {};
    }
    return cacheDir / "nobj" / (std::string(objKey) + ".stamp");
}

bool verifyCachedObjectHit(const std::filesystem::path& objPath, const std::filesystem::path& stampPath,
                           std::string_view expectedKey)
{
    return verifyBuildCacheHit(stampPath, expectedKey, objPath, /*requireExecutable=*/false, {},
                               /*noFollowOutput=*/true);
}

bool storeCachedObject(const std::filesystem::path& objPath, const std::filesystem::path& stampPath,
                       std::string_view objKey, const std::filesystem::path& builtObjPath)
{
    if (objPath.empty() || stampPath.empty() || !ModuleCacheDetail::isHex64Lower(objKey)) {
        return false;
    }
    if (!copyFileAtomic(builtObjPath, objPath, /*executable=*/false)) {
        return false;
    }
    return storeBuildCacheStamp(stampPath, objKey, objPath);
}

} // namespace Stria
