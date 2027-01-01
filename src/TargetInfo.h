// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

enum class TargetOs : uint8_t {
    Linux = 0,
    FreeBSD = 1,
    MacOS = 2,
    Windows = 3,
    Wasi = 4,
};

enum class TargetArch : uint8_t {
    X86_64 = 0,
    Aarch64 = 1,
    Wasm32 = 2,
    Wasm64 = 3,
};

struct TargetInfo
{
    TargetOs os = TargetOs::Linux;
    TargetArch arch = TargetArch::X86_64;

    bool operator==(const TargetInfo&) const = default;
};

inline TargetInfo hostTargetInfo()
{
    TargetInfo info;
#if defined(_WIN32) || defined(_WIN64)
    info.os = TargetOs::Windows;
#elif defined(__APPLE__) && defined(__MACH__)
    info.os = TargetOs::MacOS;
#elif defined(__FreeBSD__)
    info.os = TargetOs::FreeBSD;
#elif defined(__wasi__)
    info.os = TargetOs::Wasi;
#else
    info.os = TargetOs::Linux;
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
    info.arch = TargetArch::Aarch64;
#elif defined(__wasm64__)
    info.arch = TargetArch::Wasm64;
#elif defined(__wasm32__) || defined(__wasm__)
    info.arch = TargetArch::Wasm32;
#else
    info.arch = TargetArch::X86_64;
#endif
    return info;
}

inline std::string_view hostNativeTargetTriple()
{
    const TargetInfo info = hostTargetInfo();
    switch (info.os) {
    case TargetOs::FreeBSD:
        return (info.arch == TargetArch::Aarch64) ? "aarch64-freebsd-elf" : "x86_64-freebsd-elf";
    case TargetOs::MacOS:
        return (info.arch == TargetArch::Aarch64) ? "aarch64-macos-macho" : "x86_64-macos-macho";
    case TargetOs::Windows:
        return "x86_64-windows-pe";
    case TargetOs::Wasi:
        return (info.arch == TargetArch::Wasm64) ? "wasm64-wasi" : "wasm32-wasi";
    case TargetOs::Linux:
        break;
    }
    return (info.arch == TargetArch::Aarch64) ? "aarch64-linux-elf" : "x86_64-linux-elf";
}

inline std::string_view targetOsVariantName(TargetOs os)
{
    switch (os) {
    case TargetOs::Linux:
        return "Linux";
    case TargetOs::FreeBSD:
        return "FreeBSD";
    case TargetOs::MacOS:
        return "MacOS";
    case TargetOs::Windows:
        return "Windows";
    case TargetOs::Wasi:
        return "Wasi";
    }
    return "Linux";
}

inline std::string_view targetArchVariantName(TargetArch arch)
{
    switch (arch) {
    case TargetArch::X86_64:
        return "X86_64";
    case TargetArch::Aarch64:
        return "Aarch64";
    case TargetArch::Wasm32:
        return "Wasm32";
    case TargetArch::Wasm64:
        return "Wasm64";
    }
    return "X86_64";
}

inline std::optional<TargetOs> targetOsFromVariantName(std::string_view name)
{
    if (name == "Linux") {
        return TargetOs::Linux;
    }
    if (name == "FreeBSD") {
        return TargetOs::FreeBSD;
    }
    if (name == "MacOS") {
        return TargetOs::MacOS;
    }
    if (name == "Windows") {
        return TargetOs::Windows;
    }
    if (name == "Wasi") {
        return TargetOs::Wasi;
    }
    return std::nullopt;
}

inline std::optional<TargetArch> targetArchFromVariantName(std::string_view name)
{
    if (name == "X86_64") {
        return TargetArch::X86_64;
    }
    if (name == "Aarch64") {
        return TargetArch::Aarch64;
    }
    if (name == "Wasm32") {
        return TargetArch::Wasm32;
    }
    if (name == "Wasm64") {
        return TargetArch::Wasm64;
    }
    return std::nullopt;
}

inline std::string targetCacheKey(TargetInfo info)
{
    return std::string(targetOsVariantName(info.os)) + ":" + std::string(targetArchVariantName(info.arch));
}

inline std::expected<TargetInfo, std::string> parseTargetTriple(std::string_view triple)
{
    if (triple.empty()) {
        return std::unexpected(std::string("E_TARGET_UNSUPPORTED: target triple cannot be empty"));
    }
    if (triple == "x86_64-linux-elf") {
        return TargetInfo{TargetOs::Linux, TargetArch::X86_64};
    }
    if (triple == "aarch64-linux-elf") {
        return TargetInfo{TargetOs::Linux, TargetArch::Aarch64};
    }
    if (triple == "x86_64-freebsd-elf") {
        return TargetInfo{TargetOs::FreeBSD, TargetArch::X86_64};
    }
    if (triple == "aarch64-freebsd-elf") {
        return TargetInfo{TargetOs::FreeBSD, TargetArch::Aarch64};
    }
    if (triple == "aarch64-macos-macho") {
        return TargetInfo{TargetOs::MacOS, TargetArch::Aarch64};
    }
    if (triple == "x86_64-macos-macho") {
        return TargetInfo{TargetOs::MacOS, TargetArch::X86_64};
    }
    if (triple == "x86_64-windows-pe" || triple == "x86_64-windows-coff") {
        return TargetInfo{TargetOs::Windows, TargetArch::X86_64};
    }
    if (triple == "wasm32" || triple == "wasm32-unknown-unknown" || triple == "wasm32-wasi" || triple == "wasm32-wasip1"
        || triple == "wasm32-wasip2") {
        return TargetInfo{TargetOs::Wasi, TargetArch::Wasm32};
    }
    if (triple == "wasm64" || triple == "wasm64-unknown-unknown" || triple == "wasm64-wasi") {
        return TargetInfo{TargetOs::Wasi, TargetArch::Wasm64};
    }

    std::vector<std::string_view> parts;
    size_t pos = 0;
    while (pos <= triple.size()) {
        const size_t dash = triple.find('-', pos);
        if (dash == std::string_view::npos) {
            parts.push_back(triple.substr(pos));
            break;
        }
        parts.push_back(triple.substr(pos, dash - pos));
        pos = dash + 1U;
    }
    if (parts.size() < 2U || parts.size() > 4U) {
        return std::unexpected("E_TARGET_UNSUPPORTED: unsupported target '" + std::string(triple) + "'");
    }

    std::optional<TargetArch> arch;
    if (parts[0] == "x86_64" || parts[0] == "amd64") {
        arch = TargetArch::X86_64;
    } else if (parts[0] == "aarch64" || parts[0] == "arm64") {
        arch = TargetArch::Aarch64;
    } else if (parts[0] == "wasm32") {
        arch = TargetArch::Wasm32;
    } else if (parts[0] == "wasm64") {
        arch = TargetArch::Wasm64;
    }
    if (!arch) {
        return std::unexpected("E_TARGET_UNSUPPORTED: unsupported target architecture in '" + std::string(triple)
                               + "'");
    }

    std::optional<TargetOs> os;
    for (size_t i = 1U; i < parts.size(); ++i) {
        const std::string_view seg = parts[i];
        if (seg == "linux") {
            os = TargetOs::Linux;
            break;
        }
        if (seg == "freebsd") {
            os = TargetOs::FreeBSD;
            break;
        }
        if (seg == "macos" || seg == "darwin") {
            os = TargetOs::MacOS;
            break;
        }
        if (seg == "windows" || seg == "win32" || seg == "mingw") {
            os = TargetOs::Windows;
            break;
        }
        if (seg == "wasi" || seg == "wasip1" || seg == "wasip2") {
            os = TargetOs::Wasi;
            break;
        }
    }
    if (!os && (*arch == TargetArch::Wasm32 || *arch == TargetArch::Wasm64)) {
        bool allUnknown = true;
        for (size_t i = 1U; i < parts.size(); ++i) {
            if (parts[i] != "unknown") {
                allUnknown = false;
                break;
            }
        }
        if (allUnknown) {
            os = TargetOs::Wasi;
        }
    }
    if (!os) {
        return std::unexpected("E_TARGET_UNSUPPORTED: unsupported target OS in '" + std::string(triple) + "'");
    }
    return TargetInfo{*os, *arch};
}

namespace TargetAttrDetail {

inline bool evalTargetOsValue(const AstPool& ast, const StringPool& strings, NodeId valNode, TargetOs activeOs,
                              DiagSink* diags, bool& matchedOut)
{
    if (valNode == kInvalidNode || valNode >= ast.kinds.size()) {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", Span{}, "'@target(os = ...)' expects a constant TargetOs variant");
        }
        return false;
    }
    const NodeKind k = ast.kinds[valNode];
    if (k == NodeKind::BinaryExpr && static_cast<TokenKind>(ast.c[valNode]) == TokenKind::Pipe) {
        bool lhsMatch = false;
        bool rhsMatch = false;
        const bool lhsOk = evalTargetOsValue(ast, strings, ast.a[valNode], activeOs, diags, lhsMatch);
        const bool rhsOk = evalTargetOsValue(ast, strings, ast.b[valNode], activeOs, diags, rhsMatch);
        if (!lhsOk || !rhsOk) {
            return false;
        }
        matchedOut = lhsMatch || rhsMatch;
        return true;
    }
    std::string_view variantName;
    if (k == NodeKind::DotVariantExpr && ast.names[valNode] != kInvalidSym) {
        variantName = strings.view(ast.names[valNode]);
    } else if (k == NodeKind::FieldExpr && ast.a[valNode] != kInvalidNode
               && ast.kinds[ast.a[valNode]] == NodeKind::IdentExpr
               && strings.view(ast.names[ast.a[valNode]]) == "TargetOs" && ast.names[valNode] != kInvalidSym) {
        variantName = strings.view(ast.names[valNode]);
    } else {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", ast.spans[valNode],
                         "'@target(os = ...)' expects a constant TargetOs variant such as '.Linux' or "
                         "'.Linux | .FreeBSD'");
        }
        return false;
    }
    const auto parsed = targetOsFromVariantName(variantName);
    if (!parsed) {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", ast.spans[valNode],
                         "unknown TargetOs variant '" + std::string(variantName) + "' in '@target'");
        }
        return false;
    }
    matchedOut = (*parsed == activeOs);
    return true;
}

inline bool evalTargetArchValue(const AstPool& ast, const StringPool& strings, NodeId valNode, TargetArch activeArch,
                                DiagSink* diags, bool& matchedOut)
{
    if (valNode == kInvalidNode || valNode >= ast.kinds.size()) {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", Span{}, "'@target(arch = ...)' expects a constant TargetArch variant");
        }
        return false;
    }
    const NodeKind k = ast.kinds[valNode];
    if (k == NodeKind::BinaryExpr && static_cast<TokenKind>(ast.c[valNode]) == TokenKind::Pipe) {
        bool lhsMatch = false;
        bool rhsMatch = false;
        const bool lhsOk = evalTargetArchValue(ast, strings, ast.a[valNode], activeArch, diags, lhsMatch);
        const bool rhsOk = evalTargetArchValue(ast, strings, ast.b[valNode], activeArch, diags, rhsMatch);
        if (!lhsOk || !rhsOk) {
            return false;
        }
        matchedOut = lhsMatch || rhsMatch;
        return true;
    }
    std::string_view variantName;
    if (k == NodeKind::DotVariantExpr && ast.names[valNode] != kInvalidSym) {
        variantName = strings.view(ast.names[valNode]);
    } else if (k == NodeKind::FieldExpr && ast.a[valNode] != kInvalidNode
               && ast.kinds[ast.a[valNode]] == NodeKind::IdentExpr
               && strings.view(ast.names[ast.a[valNode]]) == "TargetArch" && ast.names[valNode] != kInvalidSym) {
        variantName = strings.view(ast.names[valNode]);
    } else {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", ast.spans[valNode],
                         "'@target(arch = ...)' expects a constant TargetArch variant such as '.X86_64' or "
                         "'.X86_64 | .Aarch64'");
        }
        return false;
    }
    const auto parsed = targetArchFromVariantName(variantName);
    if (!parsed) {
        if (diags != nullptr) {
            diags->error("E_SEMA_TARGET_ATTR", ast.spans[valNode],
                         "unknown TargetArch variant '" + std::string(variantName) + "' in '@target'");
        }
        return false;
    }
    matchedOut = (*parsed == activeArch);
    return true;
}

inline void declAttrList(const AstPool& ast, NodeId decl, uint32_t& startOut, uint32_t& countOut, bool& onlyTargetAttr)
{
    startOut = 0;
    countOut = 0;
    onlyTargetAttr = false;
    if (decl == kInvalidNode || decl >= ast.kinds.size()) {
        return;
    }
    switch (ast.kinds[decl]) {
    case NodeKind::ImportDecl:
    case NodeKind::CImportDecl:
    case NodeKind::CppImportDecl:
        startOut = ast.c[decl];
        countOut = ast.d[decl];
        onlyTargetAttr = true;
        return;
    case NodeKind::ConstDecl:
    case NodeKind::TestDecl:
    case NodeKind::StaticAssertDecl:
    case NodeKind::OverlayDecl:
        startOut = ast.c[decl];
        countOut = ast.d[decl];
        return;
    case NodeKind::FnDecl:
    case NodeKind::StructDecl:
    case NodeKind::TableDecl:
    case NodeKind::EnumDecl:
    case NodeKind::TypeDecl:
    case NodeKind::CapDecl:
    case NodeKind::CapsetDecl:
    case NodeKind::TraitDecl:
    case NodeKind::ImplDecl:
    case NodeKind::CapHandlerDecl:
        startOut = ast.a[decl];
        countOut = ast.b[decl];
        return;
    default:
        return;
    }
}

} // namespace TargetAttrDetail

// Evaluates all '@target(...)' attributes attached to a top-level declaration or impl method.
// Returns true when the declaration is active for activeTarget.
inline bool evalDeclTargetAttrs(const AstPool& ast, const StringPool& strings, NodeId decl, TargetInfo activeTarget,
                                DiagSink* diags)
{
    uint32_t listStart = 0;
    uint32_t listCount = 0;
    bool onlyTargetAttr = false;
    TargetAttrDetail::declAttrList(ast, decl, listStart, listCount, onlyTargetAttr);
    if (listCount == 0U) {
        return true;
    }

    bool active = true;
    for (uint32_t i = 0U; i < listCount; ++i) {
        const uint64_t pos = static_cast<uint64_t>(listStart) + static_cast<uint64_t>(i);
        if (pos >= ast.listPool.size()) {
            break;
        }
        const NodeId item = ast.listPool[static_cast<size_t>(pos)];
        if (item == kInvalidNode || item >= ast.kinds.size() || ast.kinds[item] != NodeKind::Attr) {
            continue;
        }
        const std::string_view attrName =
            (ast.names[item] != kInvalidSym) ? strings.view(ast.names[item]) : std::string_view{};
        if (attrName != "target") {
            if (onlyTargetAttr && diags != nullptr) {
                diags->error("E_SEMA_TARGET_ATTR", ast.spans[item],
                             "import declarations only support '@target(...)' attributes");
            }
            continue;
        }

        const uint32_t argStart = ast.a[item];
        const uint32_t argCount = ast.b[item];
        if (argCount == 0U) {
            if (diags != nullptr) {
                diags->error("E_SEMA_TARGET_ATTR", ast.spans[item],
                             "'@target' requires at least one 'os' or 'arch' selector");
            }
            active = false;
            continue;
        }

        bool sawOs = false;
        bool sawArch = false;
        bool attrMatched = true;
        for (uint32_t ai = 0U; ai < argCount; ++ai) {
            const uint64_t apos = static_cast<uint64_t>(argStart) + static_cast<uint64_t>(ai);
            if (apos >= ast.listPool.size()) {
                break;
            }
            const NodeId argNode = ast.listPool[static_cast<size_t>(apos)];
            if (argNode == kInvalidNode || argNode >= ast.kinds.size() || ast.kinds[argNode] != NodeKind::AttrArg) {
                continue;
            }
            const SymId keySym = ast.names[argNode];
            const NodeId valNode = ast.a[argNode];
            if (keySym == kInvalidSym) {
                if (diags != nullptr) {
                    diags->error("E_SEMA_TARGET_ATTR", ast.spans[argNode],
                                 "'@target' argument must specify 'os = ...' or 'arch = ...'");
                }
                attrMatched = false;
                continue;
            }
            const std::string_view key = strings.view(keySym);
            if (key == "os") {
                if (sawOs) {
                    if (diags != nullptr) {
                        diags->error("E_SEMA_TARGET_ATTR", ast.spans[argNode], "duplicate 'os' selector in '@target'");
                    }
                    attrMatched = false;
                    continue;
                }
                sawOs = true;
                bool matchedOs = false;
                if (!TargetAttrDetail::evalTargetOsValue(ast, strings, valNode, activeTarget.os, diags, matchedOs)) {
                    attrMatched = false;
                } else {
                    attrMatched = attrMatched && matchedOs;
                }
            } else if (key == "arch") {
                if (sawArch) {
                    if (diags != nullptr) {
                        diags->error("E_SEMA_TARGET_ATTR", ast.spans[argNode],
                                     "duplicate 'arch' selector in '@target'");
                    }
                    attrMatched = false;
                    continue;
                }
                sawArch = true;
                bool matchedArch = false;
                if (!TargetAttrDetail::evalTargetArchValue(ast, strings, valNode, activeTarget.arch, diags,
                                                           matchedArch)) {
                    attrMatched = false;
                } else {
                    attrMatched = attrMatched && matchedArch;
                }
            } else {
                if (diags != nullptr) {
                    diags->error("E_SEMA_TARGET_ATTR", ast.spans[argNode],
                                 "unknown '@target' selector '" + std::string(key) + "' (expected 'os' or 'arch')");
                }
                attrMatched = false;
            }
        }
        active = active && attrMatched;
    }
    return active;
}

} // namespace Stria
