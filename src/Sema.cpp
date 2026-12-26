// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Sema.h"

#include "CIndex.h"
#include "CacheDir.h"
#include "Manifest.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>

namespace Stria {

namespace {

bool isPathUnderDir(const std::filesystem::path& target, const std::filesystem::path& root)
{
    if (root.empty()) {
        return true;
    }
    std::error_code ec1;
    std::error_code ec2;
    const auto canonTarget = std::filesystem::weakly_canonical(target, ec1);
    const auto canonRoot = std::filesystem::weakly_canonical(root, ec2);
    if (ec1 || ec2) {
        return false;
    }
    const auto rel = canonTarget.lexically_relative(canonRoot);
    if (rel.empty() || rel.is_absolute()) {
        return false;
    }
    const auto first = *rel.begin();
    return first != "..";
}

bool isValidOverlayIdent(std::string_view s)
{
    if (s.empty()) {
        return false;
    }
    const unsigned char c0 = static_cast<unsigned char>(s[0]);
    if (std::isalpha(c0) == 0 && c0 != '_') {
        return false;
    }
    for (size_t i = 1; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (std::isalnum(c) == 0 && c != '_') {
            return false;
        }
    }
    return true;
}

bool parseConstIntMagnitude(std::string_view text, uint64_t& out)
{
    int base = 10;
    size_t pos = 0;
    if (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        pos = 2;
    } else if (text.size() >= 2 && text[0] == '0' && (text[1] == 'b' || text[1] == 'B')) {
        base = 2;
        pos = 2;
    }
    std::string clean;
    clean.reserve(text.size());
    for (size_t i = pos; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '_') {
            continue;
        }
        const bool isDigit = (base == 2 && (c == '0' || c == '1')) || (base == 10 && (c >= '0' && c <= '9'))
            || (base == 16 && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')));
        if (!isDigit) {
            break;
        }
        clean.push_back(c);
    }
    if (clean.empty()) {
        return false;
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(clean.data(), clean.data() + clean.size(), val, base);
    if (ec != std::errc{} || ptr != clean.data() + clean.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parseConstFloat(std::string_view text, double& out)
{
    std::string clean;
    clean.reserve(text.size());
    bool sawExp = false;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '_') {
            continue;
        }
        if ((c >= '0' && c <= '9') || c == '.') {
            clean.push_back(c);
        } else if ((c == 'e' || c == 'E') && !sawExp) {
            sawExp = true;
            clean.push_back(c);
            if (i + 1 < text.size() && (text[i + 1] == '+' || text[i + 1] == '-')) {
                clean.push_back(text[++i]);
            }
        } else {
            break;
        }
    }
    if (clean.empty()) {
        return false;
    }
    char* endPtr = nullptr;
    const double val = std::strtod(clean.c_str(), &endPtr);
    if (endPtr != clean.c_str() + clean.size() || !std::isfinite(val)) {
        return false;
    }
    out = val;
    return true;
}

bool signedMinValueForType(TypeKind k, int64_t& minOut)
{
    switch (k) {
    case TypeKind::I8:
        minOut = -128;
        return true;
    case TypeKind::I16:
        minOut = -32768;
        return true;
    case TypeKind::I32:
        minOut = -2147483648LL;
        return true;
    case TypeKind::I64:
    case TypeKind::ISize:
        minOut = std::numeric_limits<int64_t>::min();
        return true;
    default:
        return false;
    }
}

bool parseDecimalU64(std::string_view text, uint64_t& out)
{
    std::string clean;
    clean.reserve(text.size());
    for (char c : text) {
        if (c == '_') {
            continue;
        }
        if (c < '0' || c > '9') {
            break;
        }
        clean.push_back(c);
    }
    if (clean.empty()) {
        return false;
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(clean.data(), clean.data() + clean.size(), val);
    if (ec != std::errc{} || ptr != clean.data() + clean.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parseBitUIntWidth(std::string_view name, uint8_t& bitsOut)
{
    if (name.size() < 2 || name.size() > 3 || name[0] != 'u' || name[1] == '0') {
        return false;
    }
    uint32_t bits = 0;
    for (size_t i = 1; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') {
            return false;
        }
        bits = (bits * 10U) + static_cast<uint32_t>(name[i] - '0');
    }
    if (bits < 1U || bits > 63U || bits == 8U || bits == 16U || bits == 32U) {
        return false;
    }
    bitsOut = static_cast<uint8_t>(bits);
    return true;
}

TypeId parseNumericSuffixType(std::string_view text, TypePool* types = nullptr)
{
    struct SuffixEntry
    {
        std::string_view suf;
        TypeId tid;
    };
    static constexpr SuffixEntry kSuffixes[] = {
        {"usize", kUSizeType}, {"isize", kISizeType}, {"u64", kU64Type}, {"u32", kU32Type},
        {"u16", kU16Type},     {"u8", kU8Type},       {"i64", kI64Type}, {"i32", kI32Type},
        {"i16", kI16Type},     {"i8", kI8Type},       {"f64", kF64Type}, {"f32", kF32Type},
    };
    const bool isHex = text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    for (const auto& e : kSuffixes) {
        if (text.size() > e.suf.size() && text.ends_with(e.suf)) {
            if (isHex && (e.tid == kF32Type || e.tid == kF64Type)) {
                continue;
            }
            return e.tid;
        }
    }
    // Check bit-width unsigned suffix u1..u63 (excluding u8/u16/u32).
    if (const size_t uPos = text.rfind('u'); uPos != std::string_view::npos && uPos > 0) {
        uint8_t bits = 0;
        if (parseBitUIntWidth(text.substr(uPos), bits)) {
            if (types != nullptr) {
                return types->internBitUInt(bits);
            }
            return kU64Type; // Non-error sentinel for suffix presence checks.
        }
    }
    return kErrorType;
}

TypeId lookupPrimitiveType(std::string_view name)
{
    if (name == "bool")
        return kBoolType;
    if (name == "Never")
        return kNeverType;
    if (name == "i8")
        return kI8Type;
    if (name == "i16")
        return kI16Type;
    if (name == "i32")
        return kI32Type;
    if (name == "i64")
        return kI64Type;
    if (name == "isize")
        return kISizeType;
    if (name == "u8")
        return kU8Type;
    if (name == "u16")
        return kU16Type;
    if (name == "u32")
        return kU32Type;
    if (name == "u64")
        return kU64Type;
    if (name == "usize")
        return kUSizeType;
    if (name == "f32")
        return kF32Type;
    if (name == "f64")
        return kF64Type;
    if (name == "str" || name == "Str")
        return kStrType;
    if (name == "CStr")
        return kCStrType;
    if (name == "u16_le")
        return kU16LeType;
    if (name == "u32_le")
        return kU32LeType;
    if (name == "u64_le")
        return kU64LeType;
    if (name == "u16_be")
        return kU16BeType;
    if (name == "u32_be")
        return kU32BeType;
    if (name == "u64_be")
        return kU64BeType;
    if (name == "i16_le")
        return kI16LeType;
    if (name == "i32_le")
        return kI32LeType;
    if (name == "i64_le")
        return kI64LeType;
    if (name == "i16_be")
        return kI16BeType;
    if (name == "i32_be")
        return kI32BeType;
    if (name == "i64_be")
        return kI64BeType;
    if (name == "ErrorTrace")
        return kErrorTraceType;
    if (name == "String")
        return kStringType;
    if (name == "BumpArena")
        return kBumpArenaType;
    if (name == "TempStr")
        return kTempStrType;
    return kErrorType;
}

bool stringLitHasInteriorNul(std::string_view raw)
{
    std::string decoded;
    if (!unquoteStringLit(raw, decoded)) {
        return false;
    }
    return decoded.find('\0') != std::string::npos;
}

bool canCoerceClosureKind(ClosureKind from, ClosureKind to)
{
    if (from == to) {
        return true;
    }
    if (from == ClosureKind::ParFn) {
        return to == ClosureKind::Fn || to == ClosureKind::FnMut || to == ClosureKind::ParFnOnce;
    }
    if (from == ClosureKind::Fn) {
        return to == ClosureKind::FnMut;
    }
    return false;
}

bool isValidCIdentifier(std::string_view s)
{
    if (s.empty()) {
        return false;
    }
    const char first = s.front();
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_')) {
        return false;
    }
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool isSafeLinkLibName(std::string_view lib)
{
    if (lib.empty() || lib.front() == '-') {
        return false;
    }
    for (char c : lib) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.' || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

class Checker
{
public:
    Checker(AstPool& ast, StringPool& strings, DiagSink& diags, SemaResult& out)
        : m_ast(ast)
        , m_strings(strings)
        , m_diags(diags)
        , m_out(out)
    {
        const size_t n = m_ast.kinds.size();
        m_out.nodeTypes.assign(n, kErrorType);
        m_out.nodeTargetKinds.assign(n, TargetKind::None);
        m_out.nodeTargets.assign(n, 0);
        m_nodeClosureCapDepth.assign(n, 0);
        // LocalId 0 = invalid sentinel.
        m_out.locals.push_back(LocalInfo{});
        m_moved.push_back(false);
        m_localScopeDepth.push_back(0);
        m_localClosureCapDepth.push_back(0);
        initBuiltinCaps();
        initBuiltinFfiTypes();
    }

    void checkProgram(const Program& program)
    {
        m_out.entryModuleId = program.entryModuleId;
        m_entryMod = program.entryModuleId;
        m_hasManifest = program.manifest.has_value();
        m_ffiModules = program.manifest ? program.manifest->ffiModules : std::vector<std::string>{};
        m_modules.clear();
        const uint32_t realModCount = static_cast<uint32_t>(program.modules.size());
        m_modules.resize(realModCount);

        for (size_t i = 0; i < program.modules.size(); ++i) {
            const auto& lm = program.modules[i];
            auto& env = m_modules[i];
            env.id = static_cast<uint32_t>(i);
            env.pathStr = lm.pathStr;
            env.packageLocalPath = lm.packageLocalPath;
            env.filePath = lm.filePath;
            env.packageRoot = lm.packageRoot;
            env.fileRoot = lm.fileRoot;
            env.isStd = lm.isStd;
            env.fromPathDep = lm.fromPathDep;
            env.depAlias = lm.depAlias;
            env.depHasFfiManifest = lm.depHasFfiManifest;
            env.depFfiAllowed = lm.depFfiAllowed;
            env.packageFfiAllowed = lm.packageFfiAllowed;
            for (const auto& imp : lm.imports) {
                env.importAliasToModId[imp.alias] = imp.targetModuleId;
                env.importAliasByStr[m_strings.view(imp.alias)] = imp.targetModuleId;
            }
        }

        // Enforce `allow_ffi_deps` on path dependencies and process `cimport`/`cppimport` before nominal registration.
        processCImportsAndCppImports(program, realModCount);

        // Register nominal type names and forward type alias declarations in every module.
        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            m_curMod = modId;
            const NodeId root = m_modules[modId].fileRoot;
            if (root == kInvalidNode || m_ast.kinds[root] != NodeKind::File) {
                continue;
            }
            const uint32_t start = m_ast.a[root];
            const uint32_t count = m_ast.b[root];
            for (uint32_t i = 0; i < count; ++i) {
                const NodeId decl = listItem(start, i);
                m_modules[modId].topDecls.push_back(decl);
                m_out.topDecls.push_back(decl);
                const bool isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                switch (m_ast.kinds[decl]) {
                case NodeKind::StructDecl: {
                    const SymId name = m_ast.names[decl];
                    if (!checkDuplicateType(name, m_ast.spans[decl])) {
                        if (hasGenParams(decl)) {
                            StructInfo attrProbe;
                            attrProbe.name = name;
                            attrProbe.declNode = decl;
                            attrProbe.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
                            attrProbe.isView = (m_ast.flags[decl] & kFlagView) != 0;
                            parseStructLayoutAttrs(decl, attrProbe, /*reportErrors=*/true);
                            registerGenericType(modId, name, decl, isPub);
                        } else {
                            StructInfo info;
                            info.name = name;
                            info.declNode = decl;
                            info.moduleId = modId;
                            info.isPub = isPub;
                            info.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
                            info.isView = (m_ast.flags[decl] & kFlagView) != 0;
                            parseStructLayoutAttrs(decl, info, /*reportErrors=*/true);
                            const TypeId tid = m_out.types.addStruct(std::move(info));
                            registerModuleType(modId, name, tid, isPub);
                            setNode(decl, tid, TargetKind::TypeName, tid);
                        }
                    }
                    break;
                }
                case NodeKind::TableDecl: {
                    const SymId name = m_ast.names[decl];
                    if (!checkDuplicateType(name, m_ast.spans[decl])) {
                        TableInfo info;
                        info.name = name;
                        info.declNode = decl;
                        info.moduleId = modId;
                        info.isPub = isPub;
                        const TypeId tid = m_out.types.addTable(std::move(info));
                        registerModuleType(modId, name, tid, isPub);
                        setNode(decl, tid, TargetKind::TypeName, tid);
                    }
                    break;
                }
                case NodeKind::EnumDecl: {
                    const SymId name = m_ast.names[decl];
                    if (!checkDuplicateType(name, m_ast.spans[decl])) {
                        if (hasGenParams(decl)) {
                            registerGenericType(modId, name, decl, isPub);
                        } else {
                            EnumInfo info;
                            info.name = name;
                            info.declNode = decl;
                            info.moduleId = modId;
                            info.isPub = isPub;
                            info.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
                            info.isFlat = hasAttr(decl, "flat");
                            const TypeId tid = m_out.types.addEnum(std::move(info));
                            registerModuleType(modId, name, tid, isPub);
                            setNode(decl, tid, TargetKind::TypeName, tid);
                        }
                    }
                    break;
                }
                case NodeKind::TypeDecl: {
                    const SymId name = m_ast.names[decl];
                    if (!checkDuplicateType(name, m_ast.spans[decl])) {
                        if (hasGenParams(decl)) {
                            registerGenericType(modId, name, decl, isPub);
                        } else if ((m_ast.flags[decl] & kFlagDistinct) != 0) {
                            DistinctInfo info;
                            info.name = name;
                            info.declNode = decl;
                            info.moduleId = modId;
                            info.isPub = isPub;
                            const TypeId tid = m_out.types.addDistinct(std::move(info));
                            registerModuleType(modId, name, tid, isPub);
                            setNode(decl, tid, TargetKind::TypeName, tid);
                        } else {
                            m_modules[modId].pendingAliases[name] = decl;
                            m_modules[modId].pendingAliasByStr[m_strings.view(name)] = name;
                            m_modules[modId].typeIsPub[name] = isPub;
                        }
                    }
                    break;
                }
                case NodeKind::CapDecl: {
                    const SymId name = m_ast.names[decl];
                    const std::string_view sv = m_strings.view(name);
                    if (lookupBuiltinCap(sv) != kInvalidCap || curMod().capByName.contains(name)
                        || curMod().capsetByName.contains(name) || curMod().typeByName.contains(name)
                        || curMod().pendingAliases.contains(name) || curMod().genericTypes.contains(name)) {
                        m_diags.error("E_SEMA_DUPLICATE_DECL", m_ast.spans[decl],
                                      "duplicate capability or type '" + std::string(sv) + "'");
                        break;
                    }
                    const CapId cid = static_cast<CapId>(m_out.caps.size());
                    CapInfo info;
                    info.id = cid;
                    info.name = name;
                    info.nameStr = std::string(sv);
                    info.declNode = decl;
                    info.moduleId = modId;
                    info.isPub = isPub;
                    info.isPar = (m_ast.flags[decl] & kFlagPar) != 0;
                    info.isBuiltin = false;
                    info.handlerType = m_out.types.addCapHandler(CapHandlerInfo{cid, info.nameStr, modId});
                    const TypeId hty = info.handlerType;
                    m_out.caps.push_back(std::move(info));
                    m_modules[modId].capByName[name] = cid;
                    m_modules[modId].capSymByStr[sv] = name;
                    m_modules[modId].capIsPub[name] = isPub;
                    setNode(decl, hty, TargetKind::CapHandlerLit, cid);
                    break;
                }
                case NodeKind::CapsetDecl: {
                    const SymId name = m_ast.names[decl];
                    const std::string_view sv = m_strings.view(name);
                    if (lookupBuiltinCap(sv) != kInvalidCap || curMod().capByName.contains(name)
                        || curMod().capsetByName.contains(name)) {
                        m_diags.error("E_SEMA_DUPLICATE_DECL", m_ast.spans[decl],
                                      "duplicate capability or capset '" + std::string(sv) + "'");
                        break;
                    }
                    m_modules[modId].capsetByName[name] = decl;
                    m_modules[modId].capsetSymByStr[sv] = name;
                    m_modules[modId].capsetIsPub[name] = isPub;
                    break;
                }
                default:
                    break;
                }
            }
        }

        // Resolve all non-generic type aliases and distinct underlying types across modules.
        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            m_curMod = modId;
            for (NodeId decl : m_modules[modId].topDecls) {
                if (m_ast.kinds[decl] == NodeKind::TypeDecl && !hasGenParams(decl)) {
                    if ((m_ast.flags[decl] & kFlagDistinct) != 0) {
                        const TypeId tid = m_out.nodeTypes[decl];
                        if (m_out.types.kindOf(tid) == TypeKind::Distinct) {
                            const TypeId und = resolveType(m_ast.c[decl]);
                            m_out.types.distinctInfo(tid).underlying = und;
                        }
                    } else {
                        const SymId aliasSym = m_ast.names[decl];
                        const TypeId resolvedTarget = resolveAliasInModule(modId, aliasSym);
                        TypeAliasInfo tai;
                        tai.name = aliasSym;
                        tai.declNode = decl;
                        tai.moduleId = modId;
                        tai.isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                        tai.target = resolvedTarget;
                        m_out.typeAliases.push_back(std::move(tai));
                    }
                }
            }
        }

        // Process `overlay c` and `overlay cpp` declarations after nominal registration and before signature
        // resolution.
        processOverlays(program, realModCount);
        generateCppBridgeSource();

        // Resolve struct fields, table columns, enum variants, constants, and function signatures.
        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            m_curMod = modId;
            for (NodeId decl : m_modules[modId].topDecls) {
                switch (m_ast.kinds[decl]) {
                case NodeKind::StructDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Struct) {
                        break;
                    }
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    std::unordered_set<SymId> seen;
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::FieldDecl) {
                            continue;
                        }
                        const SymId fname = m_ast.names[item];
                        if (!seen.insert(fname).second) {
                            m_diags.error("E_SEMA_DUPLICATE_FIELD", m_ast.spans[item],
                                          "duplicate field '" + std::string(m_strings.view(fname)) + "'");
                            continue;
                        }
                        const TypeId fty = resolveType(m_ast.a[item]);
                        setNode(item, fty);
                        if (!m_out.types.structInfo(tid).isLinear && fty != kErrorType && m_out.types.isLinear(fty)) {
                            m_diags.error("E_SEMA_LINEAR_FIELD", m_ast.spans[item],
                                          "struct '" + std::string(m_strings.view(m_out.types.structInfo(tid).name))
                                              + "' has linear field '" + std::string(m_strings.view(fname))
                                              + "' and must be declared `linear struct`");
                        }
                        m_out.types.structInfo(tid).fields.push_back(FieldInfo{fname, fty, false});
                    }
                    break;
                }
                case NodeKind::TableDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Table) {
                        break;
                    }
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    std::unordered_set<SymId> seen;
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::ColDecl) {
                            continue;
                        }
                        const SymId cname = m_ast.names[item];
                        if (!seen.insert(cname).second) {
                            m_diags.error("E_SEMA_DUPLICATE_FIELD", m_ast.spans[item],
                                          "duplicate column '" + std::string(m_strings.view(cname)) + "'");
                            continue;
                        }
                        const TypeId cty = resolveType(m_ast.a[item]);
                        const bool isCold = (m_ast.flags[item] & kFlagCold) != 0;
                        setNode(item, cty);
                        if (cty != kErrorType && m_out.types.isLinear(cty)) {
                            m_diags.error("E_SEMA_LINEAR_IN_CONTAINER", m_ast.spans[item],
                                          "table column '" + std::string(m_strings.view(cname))
                                              + "' cannot have linear type '" + m_out.types.format(cty, m_strings)
                                              + "'");
                        }
                        m_out.types.tableInfo(tid).cols.push_back(FieldInfo{cname, cty, isCold});
                    }
                    break;
                }
                case NodeKind::EnumDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Enum) {
                        break;
                    }
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    std::unordered_set<SymId> seen;
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::Variant) {
                            continue;
                        }
                        const SymId vname = m_ast.names[item];
                        if (!seen.insert(vname).second) {
                            m_diags.error("E_SEMA_DUPLICATE_VARIANT", m_ast.spans[item],
                                          "duplicate variant '" + std::string(m_strings.view(vname)) + "'");
                            continue;
                        }
                        VariantInfo vi;
                        vi.name = vname;
                        const uint32_t ps = m_ast.a[item];
                        const uint32_t pc = m_ast.b[item];
                        for (uint32_t j = 0; j < pc; ++j) {
                            const NodeId pNode = listItem(ps, j);
                            const TypeId pty = resolveType(pNode);
                            if (!m_out.types.enumInfo(tid).isLinear && pty != kErrorType && m_out.types.isLinear(pty)) {
                                m_diags.error("E_SEMA_LINEAR_FIELD", m_ast.spans[pNode],
                                              "enum '" + std::string(m_strings.view(m_out.types.enumInfo(tid).name))
                                                  + "' has linear payload in variant '"
                                                  + std::string(m_strings.view(vname))
                                                  + "' and must be declared `linear enum`");
                            }
                            if (m_out.types.enumInfo(tid).isFlat && pty != kErrorType && !m_out.types.isFlat(pty)) {
                                m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[pNode],
                                              "variant '" + std::string(m_strings.view(vname)) + "' payload type '"
                                                  + m_out.types.format(pty, m_strings)
                                                  + "' is not allowed in '@flat' enum '"
                                                  + std::string(m_strings.view(m_out.types.enumInfo(tid).name)) + "'");
                            }
                            vi.payloads.push_back(pty);
                        }
                        m_out.types.enumInfo(tid).variants.push_back(std::move(vi));
                    }
                    break;
                }
                case NodeKind::ConstDecl: {
                    const SymId name = m_ast.names[decl];
                    if (curMod().constByName.contains(name) || curMod().fnByName.contains(name)
                        || curMod().genericFns.contains(name)) {
                        m_diags.error("E_SEMA_DUPLICATE_DECL", m_ast.spans[decl],
                                      "duplicate declaration '" + std::string(m_strings.view(name)) + "'");
                        break;
                    }
                    const TypeId ty = resolveType(m_ast.a[decl]);
                    const bool isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                    const auto cid = static_cast<uint32_t>(m_out.consts.size());
                    m_out.consts.push_back(ConstDeclInfo{name, decl, modId, ty, isPub, ConstValue{}, false, {}});
                    curMod().constByName[name] = cid;
                    setNode(decl, ty, TargetKind::Const, cid);
                    break;
                }
                case NodeKind::FnDecl: {
                    const SymId name = m_ast.names[decl];
                    if (curMod().fnByName.contains(name) || curMod().constByName.contains(name)
                        || curMod().genericFns.contains(name)) {
                        m_diags.error("E_SEMA_DUPLICATE_DECL", m_ast.spans[decl],
                                      "duplicate declaration '" + std::string(m_strings.view(name)) + "'");
                        break;
                    }
                    const bool hasExtern = hasAttr(decl, "extern");
                    const bool hasKernel = hasAttr(decl, "kernel");
                    if (hasGenParams(decl)) {
                        if (hasExtern) {
                            m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[decl],
                                          "'@extern(\"C\")' function '" + std::string(m_strings.view(name))
                                              + "' cannot have generic parameters");
                            break;
                        }
                        if (hasKernel) {
                            m_diags.error("E_SEMA_KERNEL_INVALID", m_ast.spans[decl],
                                          "'@kernel' function '" + std::string(m_strings.view(name))
                                              + "' cannot have generic parameters");
                            break;
                        }
                        if (modId == m_entryMod && m_strings.view(name) == "main") {
                            m_diags.error("E_SEMA_MAIN_SIGNATURE", m_ast.spans[decl],
                                          "'main' cannot have generic parameters");
                        }
                        GenericTemplate tmpl = extractGenericTemplate(decl, modId, (m_ast.flags[decl] & kFlagPub) != 0);
                        curMod().genericFns[name] = std::move(tmpl);
                        break;
                    }
                    FnDeclInfo fn;
                    fn.name = name;
                    fn.declNode = decl;
                    fn.moduleId = modId;
                    fn.isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                    fn.hasBody = m_ast.d[decl] != kInvalidNode;
                    fn.returnType = (m_ast.c[decl] != kInvalidNode) ? resolveType(m_ast.c[decl]) : kUnitType;

                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::Param) {
                            continue;
                        }
                        FnParamInfo pi;
                        pi.name = m_ast.names[item];
                        pi.type = hasKernel ? resolveKernelParamType(m_ast.a[item]) : resolveType(m_ast.a[item]);
                        const uint32_t pf = m_ast.flags[item];
                        if ((pf & kFlagInout) != 0) {
                            pi.mode = ParamMode::Inout;
                        } else if ((pf & kFlagMove) != 0) {
                            pi.mode = ParamMode::Move;
                        } else if ((pf & kFlagIn) != 0) {
                            pi.mode = ParamMode::InBorrow;
                        } else {
                            pi.mode = ParamMode::In;
                        }
                        setNode(item, pi.type);
                        fn.params.push_back(pi);
                    }
                    resolveFnEffects(decl, fn.needsCaps, fn.failTypes, fn.errorType);
                    if (hasExtern) {
                        validateAndPopulateExternFn(decl, fn, modId);
                    }
                    const auto fnIdx = static_cast<uint32_t>(m_out.fns.size());
                    if (hasKernel) {
                        if (hasExtern) {
                            m_diags.error("E_SEMA_KERNEL_INVALID", m_ast.spans[decl],
                                          "'@kernel' function '" + std::string(m_strings.view(name))
                                              + "' cannot use '@extern'");
                        } else {
                            validateAndPopulateKernelFn(decl, fn, fnIdx);
                        }
                    }
                    if (modId == m_entryMod && m_strings.view(name) == "main" && fn.hasBody) {
                        bool paramsOk = fn.params.empty();
                        if (fn.params.size() == 1) {
                            const auto& p0 = fn.params[0];
                            paramsOk = ((p0.mode == ParamMode::In || p0.mode == ParamMode::InBorrow)
                                        && m_out.types.kindOf(p0.type) == TypeKind::ViewSlice
                                        && !m_out.types.viewSliceInfo(p0.type).isMut
                                        && m_out.types.viewSliceInfo(p0.type).elem == kStrType);
                        }
                        if (!paramsOk || (fn.returnType != kUnitType && fn.returnType != kI32Type)) {
                            m_diags.error("E_SEMA_MAIN_SIGNATURE", m_ast.spans[decl],
                                          "'main' must take no parameters or a single 'view [Str]' parameter and "
                                          "return '()' or 'i32'");
                        }
                        for (CapId req : fn.needsCaps) {
                            if (req >= kFirstUserCap) {
                                m_diags.error("E_SEMA_MAIN_USER_CAP", m_ast.spans[decl],
                                              "'main' cannot require user capability '" + m_out.caps[req].nameStr + "'",
                                              "bind it inside 'main' with `with " + m_out.caps[req].nameStr
                                                  + " = ... { ... }`");
                            } else if (req == kCapScratch) {
                                m_diags.error(
                                    "E_SEMA_MAIN_USER_CAP", m_ast.spans[decl],
                                    "'main' cannot require 'Scratch' capability",
                                    "allocate a BumpArena and bind it with `with Scratch = inout arena { ... }`");
                            }
                        }
                    }
                    if (modId == m_entryMod && m_strings.view(name) == "main" && fn.hasBody) {
                        m_out.entryMainFnIdx = fnIdx;
                    }
                    m_out.fns.push_back(std::move(fn));
                    curMod().fnByName[name] = fnIdx;
                    setNode(decl, m_out.fns[fnIdx].returnType, TargetKind::Fn, fnIdx);
                    break;
                }
                case NodeKind::CapDecl: {
                    if (m_out.nodeTargetKinds[decl] != TargetKind::CapHandlerLit) {
                        break;
                    }
                    const CapId cid = m_out.nodeTargets[decl];
                    const bool isParCap = m_out.caps[cid].isPar;
                    const std::string capName = m_out.caps[cid].nameStr;
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    std::unordered_set<SymId> seenMethods;
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::FnDecl) {
                            continue;
                        }
                        const SymId mname = m_ast.names[item];
                        if (!seenMethods.insert(mname).second) {
                            m_diags.error("E_SEMA_DUPLICATE_DECL", m_ast.spans[item],
                                          "duplicate method '" + std::string(m_strings.view(mname))
                                              + "' in capability '" + capName + "'");
                            continue;
                        }
                        CapMethodInfo mi;
                        mi.name = mname;
                        mi.nameStr = std::string(m_strings.view(mname));
                        mi.declNode = item;
                        mi.isMut = (m_ast.flags[item] & kFlagMut) != 0;
                        if (isParCap && mi.isMut) {
                            m_diags.error("E_SEMA_PAR_CAP_MUT", m_ast.spans[item],
                                          "'par cap' '" + capName + "' cannot declare 'mut fn' method '" + mi.nameStr
                                              + "'");
                        }
                        if (mi.isMut) {
                            m_out.caps[cid].hasMutMethod = true;
                        }
                        mi.returnType = (m_ast.c[item] != kInvalidNode) ? resolveType(m_ast.c[item]) : kUnitType;
                        const uint32_t ps = m_ast.a[item];
                        const uint32_t pc = m_ast.b[item];
                        for (uint32_t j = 0; j < pc; ++j) {
                            const NodeId pItem = listItem(ps, j);
                            if (m_ast.kinds[pItem] != NodeKind::Param) {
                                continue;
                            }
                            FnParamInfo pi;
                            pi.name = m_ast.names[pItem];
                            pi.type = resolveType(m_ast.a[pItem]);
                            const uint32_t pf = m_ast.flags[pItem];
                            if ((pf & kFlagInout) != 0) {
                                pi.mode = ParamMode::Inout;
                            } else if ((pf & kFlagMove) != 0) {
                                pi.mode = ParamMode::Move;
                            } else if ((pf & kFlagIn) != 0) {
                                pi.mode = ParamMode::InBorrow;
                            } else {
                                pi.mode = ParamMode::In;
                            }
                            setNode(pItem, pi.type);
                            mi.params.push_back(pi);
                        }
                        std::vector<CapId> methodNeeds;
                        resolveFnEffects(item, methodNeeds, mi.failTypes, mi.errorType);
                        if (!methodNeeds.empty()) {
                            m_diags.error("E_SEMA_CAP_METHOD_NEEDS", m_ast.spans[item],
                                          "capability method '" + capName + "." + mi.nameStr
                                              + "' cannot declare 'needs' capabilities");
                        }
                        m_out.caps[cid].methods.push_back(std::move(mi));
                    }
                    break;
                }
                case NodeKind::CapsetDecl: {
                    std::vector<CapId> resolvedCaps;
                    if (resolveCapsetInModule(modId, m_ast.names[decl], &resolvedCaps)) {
                        CapsetDeclInfo csi;
                        csi.name = m_ast.names[decl];
                        csi.declNode = decl;
                        csi.moduleId = modId;
                        csi.isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                        csi.caps = std::move(resolvedCaps);
                        m_out.capsets.push_back(std::move(csi));
                    }
                    break;
                }
                case NodeKind::TestDecl: {
                    TestDeclInfo ti;
                    const SymId rawSym = m_ast.names[decl];
                    if (rawSym != kInvalidSym) {
                        if (!unquoteStringLit(m_strings.view(rawSym), ti.name)) {
                            ti.name = std::string(m_strings.view(rawSym));
                        }
                    }
                    ti.modulePath = m_modules[modId].pathStr;
                    ti.declNode = decl;
                    ti.moduleId = modId;
                    ti.isStd = m_modules[modId].isStd;
                    m_out.tests.push_back(std::move(ti));
                    break;
                }
                default:
                    break;
                }
            }
        }

        // Validate const generic parameter declared types across all generic templates.
        for (uint32_t modId = 0; modId < m_modules.size(); ++modId) {
            m_curMod = modId;
            for (const auto& [sym, tmpl] : m_modules[modId].genericTypes) {
                validateConstGenParamTypes(tmpl);
            }
            for (const auto& [sym, tmpl] : m_modules[modId].genericFns) {
                validateConstGenParamTypes(tmpl);
            }
        }

        // Expose entry module lookup tables on SemaResult for single-module consumers and tests.
        if (m_entryMod < m_modules.size()) {
            m_out.typeByName = m_modules[m_entryMod].typeByName;
            m_out.constByName = m_modules[m_entryMod].constByName;
            m_out.fnByName = m_modules[m_entryMod].fnByName;
        }

        // Detect cyclic value types and validate view-escape and C-ABI rules after type definitions are populated.
        checkTypeCycles(0);
        validateResolvedTypes();
        const uint32_t typesAfterResolution = m_out.types.count();

        // Check constant initializers and non-generic function bodies.
        for (uint32_t cid = 0; cid < m_out.consts.size(); ++cid) {
            if (m_out.consts[cid].isSynthetic) {
                continue;
            }
            m_curMod = m_out.consts[cid].moduleId;
            const NodeId decl = m_out.consts[cid].declNode;
            const TypeId expected = m_out.consts[cid].type;
            if (expected != kErrorType && m_out.types.needsDrop(expected)) {
                m_diags.error("E_SEMA_CONST_TYPE", m_ast.spans[decl],
                              "constant type '" + m_out.types.format(expected, m_strings)
                                  + "' owns heap resources and cannot be declared `const`");
            }
            const TypeId got = checkExpr(m_ast.b[decl], expected);
            checkAssignable(expected, got, m_ast.spans[m_ast.b[decl]], "constant initializer");
        }
        for (uint32_t cid = 0; cid < m_out.consts.size(); ++cid) {
            if (m_out.consts[cid].isSynthetic) {
                continue;
            }
            m_curMod = m_out.consts[cid].moduleId;
            std::unordered_set<uint32_t> visiting{cid};
            int64_t folded = 0;
            bool hasSigned = false;
            const NodeId initNode = m_ast.b[m_out.consts[cid].declNode];
            const size_t errsBefore = m_diags.diagnostics().size();
            validateConstExpr(initNode, visiting, folded, hasSigned);
            if (m_diags.diagnostics().size() == errsBefore) {
                std::unordered_set<uint32_t> evalVisiting{cid};
                ConstValue cv;
                if (evalConstValue(initNode, cv, evalVisiting)) {
                    m_out.consts[cid].foldedValue = cv;
                }
            }
        }

        // Check top-level `static_assert(cond)` declarations after layouts and constants are resolved.
        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            m_curMod = modId;
            for (NodeId decl : m_modules[modId].topDecls) {
                if (m_ast.kinds[decl] == NodeKind::StaticAssertDecl) {
                    checkStaticAssertCond(m_ast.a[decl], m_ast.spans[decl]);
                }
            }
        }

        const uint32_t nonGenericFnCount = static_cast<uint32_t>(m_out.fns.size());
        for (uint32_t fnIdx = 0; fnIdx < nonGenericFnCount; ++fnIdx) {
            if (!m_out.fns[fnIdx].hasBody || m_out.fns[fnIdx].isOverlayWrapper || m_out.fns[fnIdx].isCppBridge) {
                continue;
            }
            m_curMod = m_out.fns[fnIdx].moduleId;
            checkFnBody(fnIdx);
        }

        for (uint32_t testIdx = 0; testIdx < m_out.tests.size(); ++testIdx) {
            m_curMod = m_out.tests[testIdx].moduleId;
            checkTestBody(testIdx);
        }

        // Drain monomorphized generic function bodies (checking one body can enqueue further instantiations).
        for (size_t i = 0; i < m_pendingGenericFnBodies.size(); ++i) {
            const PendingGenericFn item = m_pendingGenericFnBodies[i];
            const uint32_t prevMod = m_curMod;
            const uint32_t prevDepth = m_instDepth;
            auto prevTypes = std::move(m_typeParamSubst);
            auto prevConsts = std::move(m_constParamSubst);
            m_curMod = item.moduleId;
            m_instDepth = item.depth;
            m_typeParamSubst = item.typeSubst;
            m_constParamSubst = item.constSubst;
            checkFnBody(item.fnIdx);
            m_curMod = prevMod;
            m_instDepth = prevDepth;
            m_typeParamSubst = std::move(prevTypes);
            m_constParamSubst = std::move(prevConsts);
        }

        // Re-check value-type cycles when body checking or monomorphization creates new nominal types.
        if (m_out.types.count() > typesAfterResolution) {
            checkTypeCycles(typesAfterResolution);
        }

        // Verify no @kernel function reaches a recursive call cycle.
        checkKernelCallGraphRecursion();
    }

private:
    struct GenParamInfo
    {
        SymId name = kInvalidSym;
        bool isConst = false;
        bool isLinear = false;
        bool isErr = false;
        NodeId constOrDefaultType = kInvalidNode;
        std::vector<SymId> bounds;
        Span span{};
    };

    struct GenericTemplate
    {
        NodeId declNode = kInvalidNode;
        uint32_t moduleId = 0;
        bool isPub = false;
        std::vector<GenParamInfo> params;
    };

    struct InstKey
    {
        NodeId declNode = kInvalidNode;
        std::vector<TypeId> typeArgs;
        std::vector<uint64_t> constArgs;
        bool operator<(const InstKey& o) const
        {
            if (declNode != o.declNode) {
                return declNode < o.declNode;
            }
            if (typeArgs != o.typeArgs) {
                return typeArgs < o.typeArgs;
            }
            return constArgs < o.constArgs;
        }
    };

    struct PendingGenericFn
    {
        uint32_t fnIdx = 0;
        uint32_t moduleId = 0;
        uint32_t depth = 0;
        std::unordered_map<SymId, TypeId> typeSubst;
        std::unordered_map<SymId, uint64_t> constSubst;
    };

    struct ModuleEnv
    {
        uint32_t id = 0;
        std::string pathStr;
        std::string packageLocalPath;
        std::filesystem::path filePath;
        std::filesystem::path packageRoot;
        NodeId fileRoot = kInvalidNode;
        bool isStd = false;
        bool fromPathDep = false;
        std::string depAlias;
        bool depHasFfiManifest = false;
        bool depFfiAllowed = true;
        bool packageFfiAllowed = true;
        bool isSyntheticFfi = false;
        std::vector<NodeId> topDecls;
        std::unordered_map<SymId, TypeId> typeByName;
        std::unordered_map<std::string_view, SymId> typeSymByStr;
        std::unordered_map<SymId, bool> typeIsPub;
        std::unordered_map<SymId, NodeId> pendingAliases;
        std::unordered_map<std::string_view, SymId> pendingAliasByStr;
        std::unordered_set<SymId> resolvingAliases;
        std::unordered_map<SymId, GenericTemplate> genericTypes;
        std::unordered_map<std::string_view, SymId> genericTypeSymByStr;
        std::unordered_map<SymId, GenericTemplate> genericFns;
        std::unordered_map<SymId, uint32_t> constByName;
        std::unordered_map<SymId, uint32_t> fnByName;
        std::unordered_set<SymId> variadicCFns;
        std::unordered_map<SymId, CapId> capByName;
        std::unordered_map<std::string_view, SymId> capSymByStr;
        std::unordered_map<SymId, bool> capIsPub;
        std::unordered_map<SymId, NodeId> capsetByName;
        std::unordered_map<std::string_view, SymId> capsetSymByStr;
        std::unordered_map<SymId, bool> capsetIsPub;
        std::unordered_map<SymId, std::vector<CapId>> resolvedCapsets;
        std::unordered_set<SymId> resolvingCapsets;
        std::unordered_map<SymId, uint32_t> importAliasToModId;
        std::unordered_map<std::string_view, uint32_t> importAliasByStr;
    };

    struct PinnedBorrow
    {
        uint32_t localId = 0;
        uint32_t colIndex = std::numeric_limits<uint32_t>::max();
        bool isInout = false;
        Span span{};
    };

    struct DeferEntry
    {
        NodeId expr = kInvalidNode;
        Span span{};
        bool isErrOnly = false;
        std::vector<uint32_t> readLocals;
        std::vector<uint32_t> mutLocals;
        std::vector<uint32_t> rebindLocals;
        std::vector<uint32_t> movedLocals;
    };

    struct Scope
    {
        std::unordered_map<SymId, uint32_t> locals;
        std::vector<uint32_t> declaredLocals;
        std::vector<DeferEntry> defers;
    };

    struct BorrowOrigin
    {
        uint32_t ownerLocalId = 0;
        uint32_t colIndex = std::numeric_limits<uint32_t>::max();
        bool isMut = false;
    };

    struct BorrowInvalidation
    {
        bool invalidated = false;
        uint32_t ownerLocalId = 0;
        Span conflictSpan{};
        std::string reason;
    };

    struct ActivePin
    {
        uint32_t localId = 0;
        bool isMut = true;
        std::string context;
        uint32_t allowedAliasLocalId = 0;
    };

    struct LoopFrame
    {
        SymId label = kInvalidSym;
        size_t scopeDepth = 0;
        bool isForLoop = false;
        std::vector<bool> movedBefore;
        std::vector<bool> movedAtBreak;
        bool sawBreak = false;
        std::vector<PinnedBorrow> loopAccesses;
        std::vector<std::pair<uint32_t, Span>> usedOuterLocals;
        std::vector<bool> borrowInvalidatedBefore;
        std::vector<BorrowInvalidation> borrowInvalidatedAtBreak;
        std::vector<BorrowInvalidation> borrowInvalidatedAtContinue;
        bool sawContinue = false;
    };

    static constexpr CapId kInvalidCap = std::numeric_limits<CapId>::max();

    static CapId lookupBuiltinCap(std::string_view name)
    {
        if (name == "Alloc")
            return kCapAlloc;
        if (name == "Scratch")
            return kCapScratch;
        if (name == "Tasks")
            return kCapTasks;
        if (name == "Threads")
            return kCapThreads;
        if (name == "Blocking")
            return kCapBlocking;
        if (name == "Clock")
            return kCapClock;
        if (name == "Rng")
            return kCapRng;
        if (name == "Ffi")
            return kCapFfi;
        return kInvalidCap;
    }

    void initBuiltinCaps()
    {
        auto addBuiltin = [&](CapId id, const char* name, bool isPar, bool hasMut) {
            CapInfo info;
            info.id = id;
            info.name = kInvalidSym;
            info.nameStr = name;
            info.isPub = true;
            info.isPar = isPar;
            info.isBuiltin = true;
            info.hasMutMethod = hasMut;
            info.handlerType = m_out.types.addCapHandler(CapHandlerInfo{id, info.nameStr, 0});
            m_out.caps.push_back(std::move(info));
        };
        addBuiltin(kCapAlloc, "Alloc", true, false);
        addBuiltin(kCapScratch, "Scratch", false, true);
        addBuiltin(kCapTasks, "Tasks", true, false);
        addBuiltin(kCapThreads, "Threads", true, false);
        addBuiltin(kCapBlocking, "Blocking", true, false);
        addBuiltin(kCapClock, "Clock", true, false);
        addBuiltin(kCapRng, "Rng", false, true);
        addBuiltin(kCapFfi, "Ffi", true, false);

        CapMethodInfo nowNs;
        nowNs.nameStr = "now_ns";
        nowNs.returnType = kU64Type;
        nowNs.isMut = false;
        m_out.caps[kCapClock].methods.push_back(std::move(nowNs));

        CapMethodInfo nextU64;
        nextU64.nameStr = "next_u64";
        nextU64.returnType = kU64Type;
        nextU64.isMut = true;
        m_out.caps[kCapRng].methods.push_back(std::move(nextU64));
    }

    bool resolveCapsetInModule(uint32_t modId, SymId name, std::vector<CapId>* outCaps = nullptr)
    {
        auto& env = m_modules[modId];
        if (const auto rit = env.resolvedCapsets.find(name); rit != env.resolvedCapsets.end()) {
            if (outCaps != nullptr) {
                *outCaps = rit->second;
            }
            return true;
        }
        const auto dit = env.capsetByName.find(name);
        if (dit == env.capsetByName.end()) {
            return false;
        }
        const NodeId decl = dit->second;
        if (!env.resolvingCapsets.insert(name).second) {
            m_diags.error("E_SEMA_CYCLIC_CAPSET", m_ast.spans[decl],
                          "cyclic capset definition '" + std::string(m_strings.view(name)) + "'");
            return true;
        }
        const uint32_t prevMod = m_curMod;
        m_curMod = modId;
        std::vector<CapId> caps;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::NeedsItem) {
                continue;
            }
            resolveNeedsPath(m_strings.view(m_ast.names[item]), m_ast.spans[item], caps);
        }
        m_curMod = prevMod;
        env.resolvingCapsets.erase(name);
        std::sort(caps.begin(), caps.end());
        caps.erase(std::unique(caps.begin(), caps.end()), caps.end());
        env.resolvedCapsets[name] = caps;
        if (outCaps != nullptr) {
            *outCaps = std::move(caps);
        }
        return true;
    }

    CapId lookupCapByPath(std::string_view path, Span sp, bool reportUnknown)
    {
        if (const CapId bc = lookupBuiltinCap(path); bc != kInvalidCap) {
            return bc;
        }
        if (const size_t dot = path.find('.'); dot != std::string_view::npos) {
            const std::string_view alias = path.substr(0, dot);
            const std::string_view cname = path.substr(dot + 1);
            if (const auto ait = curMod().importAliasByStr.find(alias); ait != curMod().importAliasByStr.end()) {
                const uint32_t targetMod = ait->second;
                const auto& targetEnv = m_modules[targetMod];
                if (const auto sit = targetEnv.capSymByStr.find(cname); sit != targetEnv.capSymByStr.end()) {
                    if (targetMod != m_curMod && !targetEnv.capIsPub.at(sit->second)) {
                        m_diags.error("E_SEMA_PRIVATE_ITEM", sp,
                                      "capability '" + std::string(cname) + "' in module '" + targetEnv.pathStr
                                          + "' is private",
                                      "mark the declaration `pub` to export it");
                    }
                    return targetEnv.capByName.at(sit->second);
                }
            }
            if (reportUnknown) {
                m_diags.error("E_SEMA_UNKNOWN_CAP", sp, "unknown capability '" + std::string(path) + "'");
            }
            return kInvalidCap;
        }
        if (const auto sit = curMod().capSymByStr.find(path); sit != curMod().capSymByStr.end()) {
            return curMod().capByName.at(sit->second);
        }
        if (reportUnknown) {
            m_diags.error("E_SEMA_UNKNOWN_CAP", sp, "unknown capability '" + std::string(path) + "'");
        }
        return kInvalidCap;
    }

    void resolveNeedsPath(std::string_view path, Span sp, std::vector<CapId>& out)
    {
        if (const CapId bc = lookupBuiltinCap(path); bc != kInvalidCap) {
            out.push_back(bc);
            return;
        }
        if (const size_t dot = path.find('.'); dot != std::string_view::npos) {
            const std::string_view alias = path.substr(0, dot);
            const std::string_view cname = path.substr(dot + 1);
            if (const auto ait = curMod().importAliasByStr.find(alias); ait != curMod().importAliasByStr.end()) {
                const uint32_t targetMod = ait->second;
                const auto& targetEnv = m_modules[targetMod];
                if (const auto sit = targetEnv.capSymByStr.find(cname); sit != targetEnv.capSymByStr.end()) {
                    if (targetMod != m_curMod && !targetEnv.capIsPub.at(sit->second)) {
                        m_diags.error("E_SEMA_PRIVATE_ITEM", sp,
                                      "capability '" + std::string(cname) + "' in module '" + targetEnv.pathStr
                                          + "' is private",
                                      "mark the declaration `pub` to export it");
                    }
                    out.push_back(targetEnv.capByName.at(sit->second));
                    return;
                }
                if (const auto csit = targetEnv.capsetSymByStr.find(cname); csit != targetEnv.capsetSymByStr.end()) {
                    if (targetMod != m_curMod && !targetEnv.capsetIsPub.at(csit->second)) {
                        m_diags.error("E_SEMA_PRIVATE_ITEM", sp,
                                      "capset '" + std::string(cname) + "' in module '" + targetEnv.pathStr
                                          + "' is private",
                                      "mark the declaration `pub` to export it");
                    }
                    std::vector<CapId> expanded;
                    (void)resolveCapsetInModule(targetMod, csit->second, &expanded);
                    out.insert(out.end(), expanded.begin(), expanded.end());
                    return;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_CAP", sp, "unknown capability or capset '" + std::string(path) + "'");
            return;
        }
        if (const auto sit = curMod().capSymByStr.find(path); sit != curMod().capSymByStr.end()) {
            out.push_back(curMod().capByName.at(sit->second));
            return;
        }
        if (const auto csit = curMod().capsetSymByStr.find(path); csit != curMod().capsetSymByStr.end()) {
            std::vector<CapId> expanded;
            (void)resolveCapsetInModule(m_curMod, csit->second, &expanded);
            out.insert(out.end(), expanded.begin(), expanded.end());
            return;
        }
        m_diags.error("E_SEMA_UNKNOWN_CAP", sp, "unknown capability or capset '" + std::string(path) + "'");
    }

    void resolveFnEffects(NodeId decl, std::vector<CapId>& needsOut, std::vector<TypeId>& failsOut, TypeId& errTypeOut)
    {
        needsOut.clear();
        failsOut.clear();
        errTypeOut = kErrorType;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode) {
                continue;
            }
            if (m_ast.kinds[item] == NodeKind::NeedsItem) {
                resolveNeedsPath(m_strings.view(m_ast.names[item]), m_ast.spans[item], needsOut);
            } else if (m_ast.kinds[item] == NodeKind::FailsItem) {
                const TypeId et = resolveType(m_ast.a[item]);
                if (et != kErrorType) {
                    if (containsNonEscapingView(et)) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[item],
                                      "error type '" + m_out.types.format(et, m_strings)
                                          + "' cannot contain a non-escaping closure or CStr view");
                    } else if (!m_out.types.isAffine(et)) {
                        m_diags.error("E_SEMA_INVALID_ERROR_TYPE", m_ast.spans[item],
                                      "error type '" + m_out.types.format(et, m_strings)
                                          + "' must satisfy 'Affine' (non-view, non-linear)");
                    } else {
                        failsOut.push_back(et);
                    }
                }
            }
        }
        std::sort(needsOut.begin(), needsOut.end());
        needsOut.erase(std::unique(needsOut.begin(), needsOut.end()), needsOut.end());
        std::sort(failsOut.begin(), failsOut.end());
        failsOut.erase(std::unique(failsOut.begin(), failsOut.end()), failsOut.end());
        if (failsOut.size() == 1) {
            errTypeOut = failsOut[0];
        } else if (failsOut.size() > 1) {
            errTypeOut = m_out.types.internErrorUnion(failsOut);
        }
    }

    AstPool& m_ast;
    StringPool& m_strings;
    DiagSink& m_diags;
    SemaResult& m_out;

    struct ImportedHeaderRef
    {
        uint32_t synModId = 0;
        bool isCpp = false;
        CIndex index;
        std::unordered_map<std::string, uint32_t> fnByCName;
        std::unordered_map<std::string, CFuncDecl> cFuncDecls;
        std::unordered_map<std::string, TypeId> typeByCName;
        std::unordered_map<std::string, uint32_t> constByCName;
        std::unordered_map<TypeId, std::string> cppEnumFullName;
    };

    std::map<std::tuple<uint32_t, bool, std::string>, ImportedHeaderRef> m_importedHeaders;
    std::vector<std::string> m_cppImportHeaders;
    std::vector<TypeId> m_cppByValueTypes;
    std::vector<TypeId> m_cppOpaqueTypes;

    std::vector<ModuleEnv> m_modules;
    uint32_t m_curMod = 0;
    uint32_t m_entryMod = 0;
    bool m_hasManifest = false;
    std::vector<std::string> m_ffiModules;
    std::unordered_map<SymId, TypeId> m_typeParamSubst;
    std::unordered_map<SymId, uint64_t> m_constParamSubst;
    std::map<InstKey, TypeId> m_genericTypeInsts;
    std::set<InstKey> m_resolvingGenericAliases;
    std::map<InstKey, uint32_t> m_genericFnInsts;
    std::vector<PendingGenericFn> m_pendingGenericFnBodies;
    uint32_t m_instDepth = 0;
    static constexpr uint32_t kMaxInstDepth = 64;
    static constexpr size_t kMaxGenericFnInsts = 4096;

    ModuleEnv& curMod()
    {
        return m_modules[m_curMod];
    }
    const ModuleEnv& curMod() const
    {
        return m_modules[m_curMod];
    }

    void registerModuleType(uint32_t modId, SymId name, TypeId tid, bool isPub)
    {
        auto& env = m_modules[modId];
        env.typeByName[name] = tid;
        env.typeSymByStr[m_strings.view(name)] = name;
        env.typeIsPub[name] = isPub;
    }

    struct CallArgTracker
    {
        size_t outerLocalLimit = 0;
        std::unordered_set<uint32_t> locals{};
        std::unordered_set<uint32_t> mutLocals{};
        std::unordered_set<uint32_t> rebindLocals{};
        bool isDeferTracker = false;
    };

    struct PlaceMutInfo
    {
        bool isPlace = false;
        bool isMut = false;
        bool crossedViewSlice = false;
        uint32_t rootLocal = 0;
    };

    struct ProjectedCapture
    {
        uint32_t localId = 0;
        uint32_t colIndex = std::numeric_limits<uint32_t>::max();
        CaptureMode mode = CaptureMode::In;
        Span span{};
    };

    struct ScopeBlockFrame
    {
        uint32_t handleLocalId = 0;
        size_t scopeBlockDepth = 0;
        std::vector<PinnedBorrow> pinnedBorrows;
    };

    struct IndependentForFrame
    {
        size_t outerLocalLimit = 0;
        size_t loopIdx = 0;
        std::unordered_set<uint32_t> reportedCaptureErrs;
        std::unordered_set<uint32_t> reportedShareErrs;
    };

    struct ForbiddenCapFrame
    {
        std::unordered_set<CapId> caps;
        std::string diagCode;
        std::string context;
        bool forbidMutUserCaps = false;
    };

    struct LambdaCaptureFrame
    {
        size_t outerLocalLimit = 0;
        size_t creationScopeDepth = 0;
        size_t minScopeDepth = 0;
        ClosureKind kind = ClosureKind::Fn;
        bool kindIsInferred = false;
        bool hasParPrefix = false;
        TypeId inferredRetType = kErrorType;
        bool hasInferredRet = false;
        std::unordered_set<CapId> declaredNeedsCaps;
        std::unordered_set<CapId> locallyProvidedCaps;
        std::unordered_map<uint32_t, CaptureMode> captures;
        std::vector<uint32_t> captureOrder;
        std::vector<ProjectedCapture> projectedCaptures;
        std::unordered_set<CapId> capturedCaps;
        std::vector<CapId> capturedCapOrder;
        std::unordered_map<uint32_t, Span> captureFirstSpan;
        std::unordered_map<CapId, Span> capFirstSpan;
    };

    std::vector<Scope> m_scopes;
    std::vector<bool> m_moved; // Always matches m_out.locals.size(); never shrinks.
    std::vector<size_t> m_localScopeDepth;
    std::vector<size_t> m_localClosureCapDepth;
    std::vector<size_t> m_nodeClosureCapDepth;
    std::unordered_map<NodeId, std::vector<BorrowOrigin>> m_nodeBorrowOrigins;
    std::unordered_map<uint32_t, std::vector<BorrowOrigin>> m_localBorrowOrigins;
    std::vector<BorrowInvalidation> m_borrowInvalidated;
    std::vector<ActivePin> m_activePins;
    bool m_checkingWithScratchTarget = false;
    uint32_t m_activeScratchRegion = 0;
    uint32_t m_nextScratchRegion = 0;
    std::unordered_map<uint32_t, size_t> m_scratchRegionScopeDepth;
    std::unordered_map<NodeId, uint32_t> m_nodeScratchRegion;
    std::vector<uint32_t> m_localScratchRegion;
    std::unordered_map<CapId, size_t> m_capScopeDepth;
    std::vector<LoopFrame> m_loops;
    std::vector<CallArgTracker> m_callArgTrackers;
    std::vector<CallArgTracker> m_mutatedTrackers;
    std::vector<size_t> m_liveLinearTempScopes;
    std::vector<LambdaCaptureFrame> m_lambdaStack;
    std::vector<ScopeBlockFrame> m_scopeBlocks;
    std::vector<IndependentForFrame> m_indForStack;
    std::vector<size_t> m_indForControlFlowStack;
    std::vector<ForbiddenCapFrame> m_forbiddenCapStack;
    std::vector<uint32_t> m_activeWeakLocks;
    std::unordered_map<uint32_t, std::vector<ProjectedCapture>> m_lambdaProjectedCaptures;
    std::unordered_map<uint32_t, std::vector<LambdaCapture>> m_localClosureCaptures;
    bool m_suppressIdentCaptureAndPinCheck = false;
    bool m_suppressIdentReadTrack = false;
    std::unordered_set<uint32_t> m_coercedFnSet;
    std::unordered_set<CapId> m_activeCaps;
    std::vector<TypeId> m_curFailTypes;
    TypeId m_curErrorType = kErrorType;
    uint32_t m_curFnIdx = std::numeric_limits<uint32_t>::max();
    bool m_inKernel = false;
    bool m_allowScopeHandleLambdaParam = false;
    std::unordered_set<NodeId> m_activeKernelPushDecls;
    uint32_t m_deferDepth = 0;
    size_t m_deferLoopFloor = 0;
    size_t m_fnScopeFloor = 0;
    TypeId m_curReturnType = kUnitType;

    bool isFfiAllowedInModule(uint32_t modId) const
    {
        if (!m_hasManifest) {
            return true;
        }
        if (modId >= m_modules.size()) {
            return false;
        }
        const auto& env = m_modules[modId];
        if (env.isStd) {
            return true;
        }
        if (env.fromPathDep && !env.depFfiAllowed) {
            return false;
        }
        if (env.packageFfiAllowed) {
            return true;
        }
        if (!env.fromPathDep) {
            for (const auto& pat : m_ffiModules) {
                if (matchModuleGlob(pat, env.pathStr)) {
                    return true;
                }
            }
        }
        return false;
    }

    bool checkFfiAccess(uint32_t modId, Span sp, std::string_view construct)
    {
        if (isFfiAllowedInModule(modId)) {
            return true;
        }
        if (modId < m_modules.size() && m_modules[modId].fromPathDep && !m_modules[modId].depFfiAllowed) {
            m_diags.error("E_SEMA_FFI_DEP_DENIED", sp,
                          std::string(construct) + " is forbidden in dependency '" + m_modules[modId].depAlias + "'",
                          "add '" + m_modules[modId].depAlias + "' to `[package] allow_ffi_deps` in stria.toml");
            return false;
        }
        const std::string modName = (modId < m_modules.size()) ? m_modules[modId].pathStr : std::string{};
        m_diags.error("E_SEMA_FFI_QUARANTINE", sp, std::string(construct) + " is forbidden in module '" + modName + "'",
                      "add this module to `[package] ffi_modules` in stria.toml");
        return false;
    }

    bool checkSysIntrinsicAccess(uint32_t modId, Span sp, std::string_view construct)
    {
        if (modId < m_modules.size()) {
            const auto& env = m_modules[modId];
            if (env.isStd && env.pathStr == "std/os/linux") {
                return true;
            }
            if (m_hasManifest && !env.isStd && isFfiAllowedInModule(modId)) {
                return true;
            }
        }
        const std::string modName = (modId < m_modules.size()) ? m_modules[modId].pathStr : std::string{};
        m_diags.error("E_SEMA_FFI_QUARANTINE", sp, std::string(construct) + " is forbidden in module '" + modName + "'",
                      "use `std/os/linux` or add this module to `[package] ffi_modules` in stria.toml");
        return false;
    }

    bool containsNonEscapingFnImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::CapHandler:
            return true;
        case TypeKind::FnType: {
            const ClosureKind ck = m_out.types.fnTypeInfo(tid).kind;
            return ck == ClosureKind::Fn || ck == ClosureKind::FnMut || ck == ClosureKind::ParFn
                || ck == ClosureKind::ParFnOnce;
        }
        case TypeKind::Struct:
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsNonEscapingFnImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsNonEscapingFnImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::Distinct:
            return containsNonEscapingFnImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Tuple:
            for (TypeId elem : m_out.types.tupleInfo(tid).elems) {
                if (containsNonEscapingFnImpl(elem, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsNonEscapingFnImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsNonEscapingFnImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::ViewSlice:
            return containsNonEscapingFnImpl(m_out.types.viewSliceInfo(tid).elem, visited);
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsNonEscapingFnImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsNonEscapingFn(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsNonEscapingFnImpl(tid, visited);
    }

    bool containsNonEscapingViewImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::CStr:
        case TypeKind::ScopeHandle:
        case TypeKind::Task:
        case TypeKind::TempVec:
        case TypeKind::TempStr:
            return true;
        case TypeKind::CapHandler:
            return true;
        case TypeKind::FnType: {
            const ClosureKind ck = m_out.types.fnTypeInfo(tid).kind;
            return ck == ClosureKind::Fn || ck == ClosureKind::FnMut || ck == ClosureKind::ParFn
                || ck == ClosureKind::ParFnOnce;
        }
        case TypeKind::Struct:
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsNonEscapingViewImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsNonEscapingViewImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::Distinct:
            return containsNonEscapingViewImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Tuple:
            for (TypeId elem : m_out.types.tupleInfo(tid).elems) {
                if (containsNonEscapingViewImpl(elem, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsNonEscapingViewImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsNonEscapingViewImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::ViewSlice:
            return containsNonEscapingViewImpl(m_out.types.viewSliceInfo(tid).elem, visited);
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsNonEscapingViewImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsNonEscapingView(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsNonEscapingViewImpl(tid, visited);
    }

    bool containsScopeOrTaskImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::ScopeHandle:
        case TypeKind::Task:
            return true;
        case TypeKind::Struct:
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsScopeOrTaskImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsScopeOrTaskImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::Distinct:
            return containsScopeOrTaskImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Tuple:
            for (TypeId elem : m_out.types.tupleInfo(tid).elems) {
                if (containsScopeOrTaskImpl(elem, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsScopeOrTaskImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsScopeOrTaskImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::ViewSlice:
            return containsScopeOrTaskImpl(m_out.types.viewSliceInfo(tid).elem, visited);
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsScopeOrTaskImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsScopeOrTask(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsScopeOrTaskImpl(tid, visited);
    }

    size_t nodeClosureDepth(NodeId id) const
    {
        return (id != kInvalidNode && id < m_nodeClosureCapDepth.size()) ? m_nodeClosureCapDepth[id] : 0;
    }

    void setNodeClosureDepth(NodeId id, size_t depth)
    {
        if (id != kInvalidNode && id < m_nodeClosureCapDepth.size()) {
            m_nodeClosureCapDepth[id] = depth;
        }
    }

    void propagatePatternClosureDepth(NodeId pat, size_t depth)
    {
        if (pat == kInvalidNode || depth == 0) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternPath:
            if (m_out.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_out.nodeTargets[pat];
                if (lid != 0 && lid < m_localClosureCapDepth.size()) {
                    m_localClosureCapDepth[lid] = std::max(m_localClosureCapDepth[lid], depth);
                }
            } else {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    propagatePatternClosureDepth(listItem(m_ast.a[pat], i), depth);
                }
            }
            break;
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternTuple:
            for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                propagatePatternClosureDepth(listItem(m_ast.a[pat], i), depth);
            }
            break;
        default:
            break;
        }
    }

    void validateResolvedTypes()
    {
        // Validate structs, tables, enums, and distinct types after all fields/variants/underlying types are populated.
        for (uint32_t modId = 0; modId < m_modules.size(); ++modId) {
            for (NodeId decl : m_modules[modId].topDecls) {
                switch (m_ast.kinds[decl]) {
                case NodeKind::TypeDecl:
                    if (!hasGenParams(decl) && (m_ast.flags[decl] & kFlagDistinct) != 0) {
                        const TypeId tid = m_out.nodeTypes[decl];
                        if (m_out.types.kindOf(tid) == TypeKind::Distinct) {
                            const TypeId und = m_out.types.distinctInfo(tid).underlying;
                            if (und != kErrorType && containsNonEscapingView(und)) {
                                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[decl],
                                              "distinct type cannot wrap non-escaping closure or CStr type '"
                                                  + m_out.types.format(und, m_strings) + "'");
                            }
                        }
                    }
                    break;
                case NodeKind::StructDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Struct) {
                        break;
                    }
                    if (!m_out.types.structInfo(tid).isView) {
                        const std::string sname(m_strings.view(m_out.types.structInfo(tid).name));
                        const uint32_t s = m_ast.a[decl];
                        const uint32_t c = m_ast.b[decl];
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId item = listItem(s, i);
                            if (m_ast.kinds[item] != NodeKind::FieldDecl) {
                                continue;
                            }
                            const TypeId fty = m_out.nodeTypes[item];
                            if (fty != kErrorType && containsNonEscapingView(fty)) {
                                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[item],
                                              "owning struct '" + sname
                                                  + "' cannot contain non-escaping closure or CStr field '"
                                                  + std::string(m_strings.view(m_ast.names[item])) + "'",
                                              "declare the struct `view struct` to hold non-escaping views");
                            }
                        }
                    }
                    validateStructLayout(tid, m_ast.spans[decl], /*useFieldSpans=*/true);
                    break;
                }
                case NodeKind::TableDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Table) {
                        break;
                    }
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::ColDecl) {
                            continue;
                        }
                        const TypeId cty = m_out.nodeTypes[item];
                        if (cty != kErrorType && containsNonEscapingView(cty)) {
                            m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[item],
                                          "table column '" + std::string(m_strings.view(m_ast.names[item]))
                                              + "' cannot contain non-escaping closure or CStr type '"
                                              + m_out.types.format(cty, m_strings) + "'");
                        }
                    }
                    break;
                }
                case NodeKind::EnumDecl: {
                    const TypeId tid = m_out.nodeTypes[decl];
                    if (m_out.types.kindOf(tid) != TypeKind::Enum) {
                        break;
                    }
                    const uint32_t s = m_ast.a[decl];
                    const uint32_t c = m_ast.b[decl];
                    const auto& ei = m_out.types.enumInfo(tid);
                    size_t vIdx = 0;
                    for (uint32_t i = 0; i < c && vIdx < ei.variants.size(); ++i) {
                        const NodeId item = listItem(s, i);
                        if (m_ast.kinds[item] != NodeKind::Variant) {
                            continue;
                        }
                        const auto& vi = ei.variants[vIdx++];
                        const uint32_t ps = m_ast.a[item];
                        const uint32_t pc = m_ast.b[item];
                        for (uint32_t j = 0; j < pc && j < vi.payloads.size(); ++j) {
                            const TypeId pty = vi.payloads[j];
                            if (pty != kErrorType && containsNonEscapingView(pty)) {
                                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[listItem(ps, j)],
                                              "enum variant '" + std::string(m_strings.view(vi.name))
                                                  + "' cannot contain non-escaping closure or CStr payload '"
                                                  + m_out.types.format(pty, m_strings) + "'");
                            }
                        }
                    }
                    break;
                }
                default:
                    break;
                }
            }
        }

        // Validate constants (CStr constants are valid static storage; closures are forbidden).
        for (const auto& ci : m_out.consts) {
            if (ci.type != kErrorType && containsNonEscapingFn(ci.type)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[ci.declNode],
                              "constant cannot have non-escaping closure type '"
                                  + m_out.types.format(ci.type, m_strings) + "'");
            }
        }

        // Validate functions (return types, fails types, and `@extern("C")` C-ABI compatibility).
        for (const auto& fn : m_out.fns) {
            if (fn.isFromHeader || fn.isCppBridge || fn.isOverlayWrapper) {
                continue;
            }
            const std::string fnName(m_strings.view(fn.name));
            if (fn.isExternC) {
                for (const auto& p : fn.params) {
                    if (!isCAbiType(p.type, /*allowUnit=*/false)) {
                        m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[fn.declNode],
                                      "parameter '" + std::string(m_strings.view(p.name)) + "' of type '"
                                          + m_out.types.format(p.type, m_strings)
                                          + "' is not C-ABI compatible in '@extern(\"C\")' function '" + fnName + "'");
                    }
                }
                if (!isCAbiType(fn.returnType, /*allowUnit=*/true)) {
                    m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[fn.declNode],
                                  "return type '" + m_out.types.format(fn.returnType, m_strings)
                                      + "' is not C-ABI compatible in '@extern(\"C\")' function '" + fnName + "'");
                }
            } else if (fn.returnType != kErrorType && containsNonEscapingView(fn.returnType)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[fn.declNode],
                              "function '" + fnName + "' cannot return non-escaping closure or CStr type '"
                                  + m_out.types.format(fn.returnType, m_strings) + "'");
            }
            for (const auto& p : fn.params) {
                if (p.mode == ParamMode::Inout && p.type != kErrorType && containsScopeOrTask(p.type)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[fn.declNode],
                                  "parameter '" + std::string(m_strings.view(p.name))
                                      + "' cannot pass 'ScopeHandle' or 'Task' by 'inout'");
                }
            }
            for (TypeId et : fn.failTypes) {
                if (et != kErrorType && containsNonEscapingView(et)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[fn.declNode],
                                  "error type '" + m_out.types.format(et, m_strings)
                                      + "' cannot contain a non-escaping closure or CStr view");
                }
            }
        }

        // Validate capability method return and error types.
        for (const auto& cap : m_out.caps) {
            for (const auto& m : cap.methods) {
                if (m.declNode == kInvalidNode) {
                    continue;
                }
                if (m.returnType != kErrorType && containsNonEscapingView(m.returnType)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[m.declNode],
                                  "capability method '" + cap.nameStr + "." + m.nameStr
                                      + "' cannot return non-escaping closure or CStr type '"
                                      + m_out.types.format(m.returnType, m_strings) + "'");
                }
                for (const auto& p : m.params) {
                    if (p.mode == ParamMode::Inout && p.type != kErrorType && containsScopeOrTask(p.type)) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[m.declNode],
                                      "capability method parameter '" + std::string(m_strings.view(p.name))
                                          + "' cannot pass 'ScopeHandle' or 'Task' by 'inout'");
                    }
                }
                for (TypeId et : m.failTypes) {
                    if (et != kErrorType && containsNonEscapingView(et)) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[m.declNode],
                                      "error type '" + m_out.types.format(et, m_strings)
                                          + "' cannot contain a non-escaping closure or CStr view");
                    }
                }
            }
        }
    }

    bool isCopyableView(TypeId tid) const
    {
        const TypeKind k = m_out.types.kindOf(tid);
        if (k == TypeKind::CStr) {
            return true;
        }
        if (k == TypeKind::FnType) {
            const ClosureKind ck = m_out.types.fnTypeInfo(tid).kind;
            return ck == ClosureKind::Fn || ck == ClosureKind::ParFn;
        }
        return false;
    }

    bool isCAbiTypeImpl(TypeId tid, bool allowUnit, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType) {
            return true;
        }
        if (tid == kUnitType || tid == kNeverType) {
            return allowUnit;
        }
        if (tid == kBoolType || tid == kCStrType || m_out.types.isNumeric(tid)) {
            return true;
        }
        if (!visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::CPtr:
            return true;
        case TypeKind::Enum:
            return m_out.types.enumInfo(tid).isOpenExternC;
        case TypeKind::Distinct:
            return isCAbiTypeImpl(m_out.types.distinctInfo(tid).underlying, false, visited);
        case TypeKind::Struct: {
            const auto& si = m_out.types.structInfo(tid);
            if (si.isExternC) {
                return true;
            }
            if (si.isLinear || si.isView) {
                return false;
            }
            if (!m_out.types.isPlain(tid) && !(si.declNode != kInvalidNode && hasAttr(si.declNode, "repr"))) {
                return false;
            }
            for (const auto& f : si.fields) {
                if (!isCAbiTypeImpl(f.type, false, visited)) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
        }
    }

    bool isCAbiType(TypeId tid, bool allowUnit) const
    {
        std::unordered_set<TypeId> visited;
        return isCAbiTypeImpl(tid, allowUnit, visited);
    }

    void validateAndPopulateExternFn(NodeId decl, FnDeclInfo& fn, uint32_t modId)
    {
        const std::string fnName(m_strings.view(fn.name));
        NodeId externAttr = kInvalidNode;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item != kInvalidNode && m_ast.kinds[item] == NodeKind::Attr
                && m_strings.view(m_ast.names[item]) == "extern") {
                externAttr = item;
                break;
            }
        }
        if (externAttr == kInvalidNode) {
            return;
        }
        if (fn.hasBody) {
            m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[decl],
                          "'@extern(\"C\")' function '" + fnName + "' cannot have a body");
            fn.hasBody = false;
        }
        if (!fn.failTypes.empty()) {
            m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[decl],
                          "'@extern(\"C\")' function '" + fnName + "' cannot declare a 'fails' clause");
        }
        (void)checkFfiAccess(modId, m_ast.spans[decl], "'@extern(\"C\")' declaration");

        const uint32_t as = m_ast.a[externAttr];
        const uint32_t ac = m_ast.b[externAttr];
        bool sawAbi = false;
        std::string abiStr;
        std::string symbolStr;
        std::string linkStr;
        for (uint32_t i = 0; i < ac; ++i) {
            const NodeId argNode = listItem(as, i);
            if (argNode == kInvalidNode || m_ast.kinds[argNode] != NodeKind::AttrArg) {
                continue;
            }
            const SymId keySym = m_ast.names[argNode];
            const NodeId valNode = m_ast.a[argNode];
            std::string valStr;
            const bool isStrLit = (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::LiteralExpr
                                   && static_cast<TokenKind>(m_ast.c[valNode]) == TokenKind::StringLit
                                   && unquoteStringLit(m_strings.view(m_ast.names[valNode]), valStr));
            if (keySym == kInvalidSym) {
                if (sawAbi || !isStrLit) {
                    m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[argNode],
                                  "'@extern' expects a single ABI string argument \"C\"");
                } else {
                    sawAbi = true;
                    abiStr = std::move(valStr);
                }
            } else {
                const std::string_view key = m_strings.view(keySym);
                if (key == "symbol") {
                    if (!isStrLit || !isValidCIdentifier(valStr)) {
                        m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[argNode],
                                      "'@extern' `symbol` must be a valid C identifier string literal");
                    } else {
                        symbolStr = std::move(valStr);
                    }
                } else if (key == "link") {
                    if (!isStrLit || !isSafeLinkLibName(valStr)) {
                        m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[argNode],
                                      "'@extern' `link` must be a valid library name string literal");
                    } else {
                        linkStr = std::move(valStr);
                    }
                } else {
                    m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[argNode],
                                  "unknown '@extern' attribute argument '" + std::string(key) + "'");
                }
            }
        }
        if (!sawAbi || abiStr != "C") {
            m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[externAttr], "'@extern' only supports the \"C\" ABI");
        }
        for (CapId cid : fn.needsCaps) {
            if (cid != kCapFfi) {
                m_diags.error("E_SEMA_EXTERN_INVALID", m_ast.spans[decl],
                              "'@extern(\"C\")' function '" + fnName + "' cannot require capability '"
                                  + m_out.caps[cid].nameStr + "' (only `needs Ffi` is permitted)");
            }
        }
        fn.needsCaps.clear();
        fn.needsCaps.push_back(kCapFfi);

        fn.isExternC = true;
        fn.externSymbol = symbolStr.empty() ? fnName : std::move(symbolStr);
        fn.externLinkLib = std::move(linkStr);
        if (!fn.externLinkLib.empty() && isSafeLinkLibName(fn.externLinkLib)
            && std::find(m_out.externLinkLibs.begin(), m_out.externLinkLibs.end(), fn.externLinkLib)
                == m_out.externLinkLibs.end()) {
            m_out.externLinkLibs.push_back(fn.externLinkLib);
        }
    }

    void checkPinnedBorrowConflict(uint32_t lid, uint32_t colIndex, bool isMut, Span sp)
    {
        if (lid == 0 || m_scopeBlocks.empty()) {
            return;
        }
        for (auto& lf : m_loops) {
            if (lid < m_localScopeDepth.size() && m_localScopeDepth[lid] < lf.scopeDepth) {
                lf.loopAccesses.push_back(PinnedBorrow{lid, colIndex, isMut, sp});
            }
        }
        for (const auto& sb : m_scopeBlocks) {
            if (lid < m_localScopeDepth.size() && m_localScopeDepth[lid] >= sb.scopeBlockDepth) {
                continue;
            }
            for (const auto& pb : sb.pinnedBorrows) {
                if (pb.localId != lid) {
                    continue;
                }
                if (!pb.isInout && !isMut) {
                    continue;
                }
                if (pb.colIndex != std::numeric_limits<uint32_t>::max()
                    && colIndex != std::numeric_limits<uint32_t>::max() && pb.colIndex != colIndex) {
                    continue;
                }
                m_diags.error("E_SEMA_ALIAS_CONFLICT", sp,
                              "conflicting access to '" + std::string(m_strings.view(m_out.locals[lid].name))
                                  + "' while a borrow is pinned by a spawned task in this 'scope'");
                return;
            }
        }
    }

    void recordProjectedCapture(uint32_t lid, uint32_t colIndex, CaptureMode mode, Span sp)
    {
        if (lid == 0) {
            return;
        }
        const TypeId baseTy = m_out.locals[lid].type;
        TypeId effTy = baseTy;
        if (colIndex != std::numeric_limits<uint32_t>::max() && m_out.types.kindOf(baseTy) == TypeKind::Table) {
            const auto& cols = m_out.types.tableInfo(baseTy).cols;
            if (colIndex < cols.size()) {
                effTy = cols[colIndex].type;
            }
        }
        for (auto it = m_indForStack.rbegin(); it != m_indForStack.rend(); ++it) {
            if (lid >= it->outerLocalLimit) {
                break;
            }
            if (mode == CaptureMode::Inout || mode == CaptureMode::Move) {
                if (it->reportedCaptureErrs.insert(lid).second) {
                    m_diags.error("E_SEMA_INDEPENDENT_FOR_CAPTURE", sp,
                                  "independent 'for' loop cannot mutably borrow or move outer variable '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "'");
                }
            } else if (!m_out.types.isShare(effTy)) {
                if (it->reportedShareErrs.insert(lid).second) {
                    m_diags.error("E_SEMA_NOT_SHARE", sp,
                                  "independent 'for' loop cannot share non-Share outer variable '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "' of type '"
                                      + m_out.types.format(effTy, m_strings) + "'");
                }
            }
        }
        if (m_lambdaStack.empty()) {
            return;
        }
        for (auto it = m_lambdaStack.rbegin(); it != m_lambdaStack.rend(); ++it) {
            if (lid >= it->outerLocalLimit) {
                break;
            }
            auto found = it->captures.find(lid);
            if (found == it->captures.end()) {
                it->captures[lid] = mode;
                it->captureOrder.push_back(lid);
                it->captureFirstSpan[lid] = sp;
            } else if (static_cast<uint8_t>(mode) > static_cast<uint8_t>(found->second)) {
                found->second = mode;
                it->captureFirstSpan[lid] = sp;
            }
            it->projectedCaptures.push_back(ProjectedCapture{lid, colIndex, mode, sp});
        }
    }

    void recordLambdaCapture(uint32_t lid, CaptureMode mode, Span sp)
    {
        if (lid == 0 || m_suppressIdentCaptureAndPinCheck) {
            return;
        }
        recordProjectedCapture(lid, std::numeric_limits<uint32_t>::max(), mode, sp);
    }

    void recordLambdaCapCapture(CapId cid, Span sp)
    {
        if (m_lambdaStack.empty()) {
            return;
        }
        for (auto it = m_lambdaStack.rbegin(); it != m_lambdaStack.rend(); ++it) {
            if (it->locallyProvidedCaps.contains(cid)) {
                break;
            }
            if (it->capturedCaps.insert(cid).second) {
                it->capturedCapOrder.push_back(cid);
                it->capFirstSpan[cid] = sp;
            }
        }
    }

    TypeId fnToFnType(uint32_t fnIdx)
    {
        const auto& fn = m_out.fns[fnIdx];
        FnTypeInfo fti;
        bool hasNonShareNeed = false;
        for (CapId cid : fn.needsCaps) {
            if (cid < m_out.caps.size() && (!m_out.caps[cid].isPar || m_out.caps[cid].hasMutMethod)) {
                hasNonShareNeed = true;
                break;
            }
        }
        fti.kind = hasNonShareNeed ? ClosureKind::FnMut : ClosureKind::ParFn;
        fti.paramTypes.reserve(fn.params.size());
        fti.paramModes.reserve(fn.params.size());
        for (const auto& p : fn.params) {
            fti.paramTypes.push_back(p.type);
            fti.paramModes.push_back(p.mode);
        }
        fti.retType = fn.returnType;
        fti.needsCaps = fn.needsCaps;
        fti.errorType = fn.errorType;
        return m_out.types.internFnType(std::move(fti));
    }

    void recordCoercedFnValue(uint32_t fnIdx)
    {
        if (m_coercedFnSet.insert(fnIdx).second) {
            m_out.coercedFnValues.push_back(fnIdx);
        }
    }

    void recordMutatedLocal(uint32_t lid, Span sp = Span{}, uint32_t colIndex = std::numeric_limits<uint32_t>::max(),
                            std::string_view reason = "mutated", bool walkOrigins = true)
    {
        if (lid == 0) {
            return;
        }
        for (auto& tr : m_mutatedTrackers) {
            if (lid < tr.outerLocalLimit) {
                tr.locals.insert(lid);
                if (walkOrigins) {
                    tr.mutLocals.insert(lid);
                } else {
                    tr.rebindLocals.insert(lid);
                }
            }
        }
        invalidateBorrowsForAccess(lid, colIndex, /*isMutAccess=*/true, sp, /*skipBorrowLid=*/lid, reason,
                                   /*markInvalidations=*/m_deferDepth == 0, walkOrigins);
    }

    static bool borrowColsOverlap(uint32_t a, uint32_t b)
    {
        return a == std::numeric_limits<uint32_t>::max() || b == std::numeric_limits<uint32_t>::max() || a == b;
    }

    void collectAffectedOwners(uint32_t lid, uint32_t colIndex, std::vector<std::pair<uint32_t, uint32_t>>& out,
                               std::unordered_set<uint32_t>& visited) const
    {
        if (lid == 0 || !visited.insert(lid).second) {
            return;
        }
        out.emplace_back(lid, colIndex);
        if (const auto it = m_localBorrowOrigins.find(lid); it != m_localBorrowOrigins.end()) {
            for (const auto& orig : it->second) {
                const uint32_t effCol = (colIndex == std::numeric_limits<uint32_t>::max()) ? orig.colIndex : colIndex;
                collectAffectedOwners(orig.ownerLocalId, effCol, out, visited);
            }
        }
    }

    void markBorrowsInvalidatedIn(std::vector<BorrowInvalidation>& target, uint32_t ownerLid, uint32_t colIndex,
                                  bool isMutAccess, Span sp, uint32_t skipBorrowLid, std::string_view reason,
                                  bool walkOrigins = true) const
    {
        if (ownerLid == 0) {
            return;
        }
        std::vector<std::pair<uint32_t, uint32_t>> affected;
        if (walkOrigins) {
            std::unordered_set<uint32_t> visited;
            collectAffectedOwners(ownerLid, colIndex, affected, visited);
        } else {
            affected.emplace_back(ownerLid, colIndex);
        }
        if (target.size() < m_out.locals.size()) {
            target.resize(m_out.locals.size());
        }
        for (const auto& [borrowLid, origins] : m_localBorrowOrigins) {
            if (borrowLid == 0 || borrowLid == skipBorrowLid || borrowLid >= target.size()) {
                continue;
            }
            if (target[borrowLid].invalidated) {
                continue;
            }
            if (borrowLid < m_localScopeDepth.size() && m_localScopeDepth[borrowLid] > m_scopes.size()) {
                continue;
            }
            bool conflict = false;
            uint32_t conflictOwner = ownerLid;
            for (const auto& orig : origins) {
                if (!isMutAccess && !orig.isMut) {
                    continue;
                }
                for (const auto& [affLid, affCol] : affected) {
                    if (orig.ownerLocalId == affLid && borrowColsOverlap(orig.colIndex, affCol)) {
                        conflict = true;
                        conflictOwner = affLid;
                        break;
                    }
                }
                if (conflict) {
                    break;
                }
            }
            if (conflict) {
                target[borrowLid] = BorrowInvalidation{true, conflictOwner, sp, std::string(reason)};
            }
        }
    }

    void invalidateBorrowsForAccess(uint32_t ownerLid, uint32_t colIndex, bool isMutAccess, Span sp,
                                    uint32_t skipBorrowLid, std::string_view reason, bool markInvalidations = true,
                                    bool walkOrigins = true)
    {
        if (ownerLid == 0) {
            return;
        }
        std::vector<std::pair<uint32_t, uint32_t>> affected;
        if (walkOrigins) {
            std::unordered_set<uint32_t> visited;
            collectAffectedOwners(ownerLid, colIndex, affected, visited);
        } else {
            affected.emplace_back(ownerLid, colIndex);
        }

        // Check active lexical pins (e.g. `with Scratch = inout arena`, `for` loops). Runs even inside `defer`.
        for (const auto& pin : m_activePins) {
            if (m_checkingWithScratchTarget && pin.context == "'with Scratch'") {
                continue;
            }
            if (pin.allowedAliasLocalId != 0 && ownerLid == pin.allowedAliasLocalId) {
                continue;
            }
            for (const auto& [affLid, affCol] : affected) {
                (void)affCol;
                if (pin.localId == affLid && (pin.isMut || isMutAccess)) {
                    m_diags.error("E_SEMA_ALIAS_CONFLICT", sp,
                                  "cannot access '" + std::string(m_strings.view(m_out.locals[affLid].name))
                                      + "' while it is borrowed by " + pin.context);
                    return;
                }
            }
        }

        if (markInvalidations) {
            markBorrowsInvalidatedIn(m_borrowInvalidated, ownerLid, colIndex, isMutAccess, sp, skipBorrowLid, reason,
                                     walkOrigins);
        }
    }

    void checkBorrowStillValid(uint32_t lid, Span sp)
    {
        if (lid == 0) {
            return;
        }
        for (auto& lf : m_loops) {
            if (lid < m_localScopeDepth.size() && m_localScopeDepth[lid] < lf.scopeDepth) {
                lf.usedOuterLocals.emplace_back(lid, sp);
            }
        }
        if (lid < m_borrowInvalidated.size() && m_borrowInvalidated[lid].invalidated) {
            const auto& inv = m_borrowInvalidated[lid];
            const std::string bname(m_strings.view(m_out.locals[lid].name));
            const std::string oname = (inv.ownerLocalId != 0 && inv.ownerLocalId < m_out.locals.size())
                ? std::string(m_strings.view(m_out.locals[inv.ownerLocalId].name))
                : std::string("owner");
            m_diags.error("E_SEMA_ALIAS_CONFLICT", sp,
                          "cannot use borrowed view '" + bname + "' after '" + oname + "' was " + inv.reason);
        }
    }

    void expandTrackedOriginsImpl(uint32_t lid, bool asMut, CallArgTracker& tr,
                                  std::unordered_set<uint32_t>& visited) const
    {
        if (lid == 0 || !visited.insert(lid).second) {
            return;
        }
        if (const auto it = m_localBorrowOrigins.find(lid); it != m_localBorrowOrigins.end()) {
            for (const auto& orig : it->second) {
                if (orig.ownerLocalId != 0 && orig.ownerLocalId < tr.outerLocalLimit) {
                    if (asMut || orig.isMut) {
                        tr.mutLocals.insert(orig.ownerLocalId);
                    } else {
                        tr.locals.insert(orig.ownerLocalId);
                    }
                }
                expandTrackedOriginsImpl(orig.ownerLocalId, asMut || orig.isMut, tr, visited);
            }
        }
        if (const auto cit = m_localClosureCaptures.find(lid); cit != m_localClosureCaptures.end()) {
            for (const auto& cap : cit->second) {
                const bool capMut = (cap.mode == CaptureMode::Inout || cap.mode == CaptureMode::Move);
                if (cap.localId != 0 && cap.localId < tr.outerLocalLimit) {
                    if (capMut) {
                        tr.mutLocals.insert(cap.localId);
                    } else {
                        tr.locals.insert(cap.localId);
                    }
                }
                expandTrackedOriginsImpl(cap.localId, capMut, tr, visited);
            }
        }
    }

    void expandTrackedOrigins(uint32_t lid, bool asMut, CallArgTracker& tr) const
    {
        std::unordered_set<uint32_t> visited;
        expandTrackedOriginsImpl(lid, asMut, tr, visited);
    }

    void setNodeBorrowOrigins(NodeId id, std::vector<BorrowOrigin> origins)
    {
        if (id == kInvalidNode || origins.empty()) {
            return;
        }
        m_nodeBorrowOrigins[id] = std::move(origins);
    }

    void appendNodeBorrowOrigins(NodeId dst, NodeId src)
    {
        if (dst == kInvalidNode || src == kInvalidNode) {
            return;
        }
        const auto it = m_nodeBorrowOrigins.find(src);
        if (it == m_nodeBorrowOrigins.end() || it->second.empty()) {
            return;
        }
        auto& dstVec = m_nodeBorrowOrigins[dst];
        dstVec.insert(dstVec.end(), it->second.begin(), it->second.end());
    }

    std::vector<BorrowOrigin> collectExprBorrowOrigins(NodeId expr, bool forceMut, bool forceImmut) const
    {
        std::vector<BorrowOrigin> out;
        if (expr == kInvalidNode) {
            return out;
        }
        if (const auto it = m_nodeBorrowOrigins.find(expr); it != m_nodeBorrowOrigins.end()) {
            for (auto orig : it->second) {
                if (forceMut) {
                    orig.isMut = true;
                } else if (forceImmut) {
                    orig.isMut = false;
                }
                out.push_back(orig);
            }
        }
        const uint32_t root = rootLocalOf(expr);
        if (root != 0) {
            const TypeId rootTy = (root < m_out.locals.size()) ? m_out.locals[root].type : kErrorType;
            const TypeKind rk = (rootTy != kErrorType) ? m_out.types.kindOf(rootTy) : TypeKind::Error;
            const bool isMutSlice = (rk == TypeKind::ViewSlice && m_out.types.viewSliceInfo(rootTy).isMut);
            const bool isParamLocal = (root < m_out.locals.size()) && m_out.locals[root].isParam;
            const bool isPureViewLocal = !isParamLocal && !isMutSlice
                && (rk == TypeKind::Str || rk == TypeKind::ViewSlice || rk == TypeKind::CStr
                    || (rk == TypeKind::Struct && m_out.types.structInfo(rootTy).isView))
                && !containsTempArena(rootTy) && !m_out.types.needsDrop(rootTy);
            if (!isPureViewLocal) {
                const bool isMut = forceMut ? true : (forceImmut ? false : false);
                out.push_back(BorrowOrigin{root, std::numeric_limits<uint32_t>::max(), isMut});
            }
            if (const auto lit = m_localBorrowOrigins.find(root); lit != m_localBorrowOrigins.end()) {
                for (auto orig : lit->second) {
                    if (forceMut) {
                        orig.isMut = true;
                    } else if (forceImmut) {
                        orig.isMut = false;
                    }
                    out.push_back(orig);
                }
            }
        }
        return out;
    }

    void propagatePatternBorrowOrigins(NodeId pat, const std::vector<BorrowOrigin>& origins)
    {
        if (pat == kInvalidNode || origins.empty()) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternPath:
            if (m_out.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_out.nodeTargets[pat];
                if (lid != 0) {
                    m_localBorrowOrigins[lid] = origins;
                    if (lid < m_borrowInvalidated.size()) {
                        m_borrowInvalidated[lid] = BorrowInvalidation{};
                    }
                }
            } else {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    propagatePatternBorrowOrigins(listItem(m_ast.a[pat], i), origins);
                }
            }
            break;
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternTuple:
            for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                propagatePatternBorrowOrigins(listItem(m_ast.a[pat], i), origins);
            }
            break;
        default:
            break;
        }
    }

    size_t scratchRegionDepth(uint32_t region) const
    {
        if (region == 0) {
            return 0;
        }
        const auto it = m_scratchRegionScopeDepth.find(region);
        return (it != m_scratchRegionScopeDepth.end()) ? it->second : 0;
    }

    uint32_t deeperScratchRegion(uint32_t a, uint32_t b) const
    {
        if (a == 0) {
            return b;
        }
        if (b == 0) {
            return a;
        }
        return (scratchRegionDepth(b) > scratchRegionDepth(a)) ? b : a;
    }

    uint32_t nodeScratchRegion(NodeId id) const
    {
        const auto it = m_nodeScratchRegion.find(id);
        return (it != m_nodeScratchRegion.end()) ? it->second : 0;
    }

    void setNodeScratchRegion(NodeId id, uint32_t region)
    {
        if (id != kInvalidNode && region != 0) {
            m_nodeScratchRegion[id] = region;
        }
    }

    void mergeNodeScratchRegion(NodeId dst, uint32_t candidate)
    {
        if (dst == kInvalidNode || candidate == 0) {
            return;
        }
        const uint32_t cur = nodeScratchRegion(dst);
        m_nodeScratchRegion[dst] = deeperScratchRegion(cur, candidate);
    }

    void mergeLocalScratchRegion(uint32_t lid, uint32_t candidate)
    {
        if (lid == 0 || candidate == 0 || lid >= m_localScratchRegion.size()) {
            return;
        }
        m_localScratchRegion[lid] = deeperScratchRegion(m_localScratchRegion[lid], candidate);
    }

    void unionLocalBorrowOrigins(uint32_t lid, const std::vector<BorrowOrigin>& add)
    {
        if (lid == 0 || add.empty()) {
            return;
        }
        auto& dst = m_localBorrowOrigins[lid];
        for (const auto& orig : add) {
            bool found = false;
            for (auto& existing : dst) {
                if (existing.ownerLocalId == orig.ownerLocalId && existing.colIndex == orig.colIndex) {
                    existing.isMut = existing.isMut || orig.isMut;
                    found = true;
                    break;
                }
            }
            if (!found) {
                dst.push_back(orig);
            }
        }
    }

    void mergeLocalBorrowOriginsMap(std::unordered_map<uint32_t, std::vector<BorrowOrigin>>& dst,
                                    const std::unordered_map<uint32_t, std::vector<BorrowOrigin>>& branch,
                                    size_t outerLimit)
    {
        for (const auto& [lid, origs] : branch) {
            if (lid == 0 || lid >= outerLimit) {
                continue;
            }
            auto& dvec = dst[lid];
            for (const auto& orig : origs) {
                bool found = false;
                for (auto& existing : dvec) {
                    if (existing.ownerLocalId == orig.ownerLocalId && existing.colIndex == orig.colIndex) {
                        existing.isMut = existing.isMut || orig.isMut;
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    dvec.push_back(orig);
                }
            }
        }
    }

    void restoreLocalBorrowOriginsPrefix(const std::unordered_map<uint32_t, std::vector<BorrowOrigin>>& saved,
                                         size_t outerLimit)
    {
        for (auto it = m_localBorrowOrigins.begin(); it != m_localBorrowOrigins.end();) {
            if (it->first < outerLimit) {
                it = m_localBorrowOrigins.erase(it);
            } else {
                ++it;
            }
        }
        for (const auto& [lid, origs] : saved) {
            if (lid < outerLimit) {
                m_localBorrowOrigins[lid] = origs;
            }
        }
    }

    void restoreLocalScratchRegionPrefix(const std::vector<uint32_t>& saved)
    {
        if (m_localScratchRegion.size() < m_out.locals.size()) {
            m_localScratchRegion.resize(m_out.locals.size(), 0);
        }
        const size_t n = std::min(saved.size(), m_localScratchRegion.size());
        for (size_t i = 0; i < n; ++i) {
            m_localScratchRegion[i] = saved[i];
        }
    }

    void mergeLocalScratchRegionIntoPrefix(std::vector<uint32_t>& dst, const std::vector<uint32_t>& branch) const
    {
        if (dst.size() < m_out.locals.size()) {
            dst.resize(m_out.locals.size(), 0);
        }
        const size_t n = std::min(dst.size(), branch.size());
        for (size_t i = 0; i < n; ++i) {
            dst[i] = deeperScratchRegion(dst[i], branch[i]);
        }
    }

    bool containsAnyViewImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::Str:
        case TypeKind::CStr:
        case TypeKind::ViewSlice:
        case TypeKind::TempVec:
        case TypeKind::TempStr:
        case TypeKind::ErrorTrace:
        case TypeKind::ScopeHandle:
        case TypeKind::Task:
            return true;
        case TypeKind::FnType:
            return m_out.types.fnTypeInfo(tid).kind != ClosureKind::OwnFn;
        case TypeKind::Struct:
            if (m_out.types.structInfo(tid).isView) {
                return true;
            }
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsAnyViewImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Tuple:
            for (TypeId e : m_out.types.tupleInfo(tid).elems) {
                if (containsAnyViewImpl(e, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsAnyViewImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsAnyViewImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::Distinct:
            return containsAnyViewImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsAnyViewImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsAnyViewImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsMutViewImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::ViewSlice:
            return m_out.types.viewSliceInfo(tid).isMut
                || containsMutViewImpl(m_out.types.viewSliceInfo(tid).elem, visited);
        case TypeKind::Struct:
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsMutViewImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Tuple:
            for (TypeId e : m_out.types.tupleInfo(tid).elems) {
                if (containsMutViewImpl(e, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsMutViewImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsMutViewImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::Distinct:
            return containsMutViewImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsMutViewImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsMutViewImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsMutView(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsMutViewImpl(tid, visited);
    }

    bool containsAnyView(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsAnyViewImpl(tid, visited);
    }

    void checkReturnedValueBorrowsAndScratch(NodeId valNode, TypeId valTy, Span sp, bool isFail)
    {
        if (valNode == kInvalidNode || valTy == kNeverType || valTy == kErrorType) {
            return;
        }
        const uint32_t sreg = nodeScratchRegion(valNode);
        if (sreg != 0) {
            const size_t regDepth = scratchRegionDepth(sreg);
            if (isFail || regDepth > 1 || (!m_lambdaStack.empty() && regDepth >= m_fnScopeFloor)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", sp,
                              isFail ? "cannot fail with scratch arena value"
                                     : "cannot return scratch arena value outside its 'with Scratch' block");
            }
        }
        if (containsAnyView(valTy)) {
            if (const auto bit = m_nodeBorrowOrigins.find(valNode); bit != m_nodeBorrowOrigins.end()) {
                std::unordered_set<uint32_t> reported;
                for (const auto& orig : bit->second) {
                    const uint32_t olid = orig.ownerLocalId;
                    if (olid == 0 || olid >= m_out.locals.size()) {
                        continue;
                    }
                    const auto& li = m_out.locals[olid];
                    const bool paramSurvives = li.isParam
                        && (li.isInoutParam || li.isPassedByPtr
                            || (containsAnyView(li.type) && !m_out.types.needsDrop(li.type)));
                    const bool diesOnExit =
                        !paramSurvives && olid < m_localScopeDepth.size() && m_localScopeDepth[olid] > m_fnScopeFloor;
                    if ((isFail || diesOnExit) && reported.insert(olid).second) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", sp,
                                      std::string(isFail ? "cannot fail with" : "cannot return")
                                          + " view borrowing local '" + std::string(m_strings.view(li.name)) + "'");
                    }
                }
            }
        }
    }

    void propagateCallResultBorrowsAndScratch(NodeId callId, TypeId resTy, uint32_t argStart, uint32_t argCount,
                                              bool calleeNeedsScratch, NodeId calleeNode = kInvalidNode)
    {
        if (callId == kInvalidNode || resTy == kErrorType || resTy == kNeverType) {
            return;
        }
        const bool trackViews = containsAnyView(resTy);
        const bool trackScratch = trackViews || containsTempArena(resTy);
        if (!trackViews && !trackScratch) {
            return;
        }
        const bool retHasMutView = containsMutView(resTy);
        for (uint32_t i = 0; i < argCount; ++i) {
            const NodeId argNode = listItem(argStart, i);
            const NodeId argExpr = m_ast.a[argNode];
            if (trackViews) {
                const bool argInout = (m_ast.flags[argNode] & kFlagInout) != 0;
                const TypeId argTy = (argExpr != kInvalidNode && argExpr < m_out.nodeTypes.size())
                    ? m_out.nodeTypes[argExpr]
                    : kErrorType;
                const bool isByValueScalar = !argInout && argTy != kErrorType && !containsAnyView(argTy)
                    && (argTy == kBoolType || argTy == kUnitType || m_out.types.isNumeric(argTy)
                        || m_out.types.isSimdVec(argTy) || m_out.types.kindOf(argTy) == TypeKind::Id
                        || (m_out.types.kindOf(argTy) == TypeKind::Enum && m_out.types.enumInfo(argTy).isOpenExternC));
                if (!isByValueScalar) {
                    const auto origs = collectExprBorrowOrigins(argExpr, /*forceMut=*/retHasMutView && argInout,
                                                                /*forceImmut=*/false);
                    if (!origs.empty()) {
                        auto& dst = m_nodeBorrowOrigins[callId];
                        dst.insert(dst.end(), origs.begin(), origs.end());
                    }
                }
            }
            if (trackScratch) {
                mergeNodeScratchRegion(callId, nodeScratchRegion(argExpr));
            }
        }
        if (calleeNode != kInvalidNode) {
            if (trackViews) {
                appendNodeBorrowOrigins(callId, calleeNode);
            }
            if (trackScratch) {
                mergeNodeScratchRegion(callId, nodeScratchRegion(calleeNode));
            }
        }
        if (trackScratch && calleeNeedsScratch && m_activeScratchRegion != 0) {
            mergeNodeScratchRegion(callId, m_activeScratchRegion);
        }
    }

    void rejectUnexpectedInout(NodeId argNode, std::string_view fnLabel)
    {
        if (argNode != kInvalidNode && (m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                          "unexpected `inout` on non-`inout` argument to '" + std::string(fnLabel) + "'");
        }
    }

    void propagatePatternScratchRegion(NodeId pat, uint32_t region)
    {
        if (pat == kInvalidNode || region == 0) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternPath:
            if (m_out.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_out.nodeTargets[pat];
                if (lid != 0 && lid < m_localScratchRegion.size()) {
                    m_localScratchRegion[lid] = region;
                }
            } else {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    propagatePatternScratchRegion(listItem(m_ast.a[pat], i), region);
                }
            }
            break;
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternTuple:
            for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                propagatePatternScratchRegion(listItem(m_ast.a[pat], i), region);
            }
            break;
        default:
            break;
        }
    }

    bool containsTempArenaImpl(TypeId tid, std::unordered_set<TypeId>& visited) const
    {
        if (tid == kErrorType || !visited.insert(tid).second) {
            return false;
        }
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::TempVec:
        case TypeKind::TempStr:
            return true;
        case TypeKind::Struct:
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                if (containsTempArenaImpl(f.type, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Tuple:
            for (TypeId e : m_out.types.tupleInfo(tid).elems) {
                if (containsTempArenaImpl(e, visited)) {
                    return true;
                }
            }
            return false;
        case TypeKind::Array:
            return containsTempArenaImpl(m_out.types.arrayInfo(tid).elem, visited);
        case TypeKind::Option:
            return containsTempArenaImpl(m_out.types.optionInfo(tid).inner, visited);
        case TypeKind::Distinct:
            return containsTempArenaImpl(m_out.types.distinctInfo(tid).underlying, visited);
        case TypeKind::Enum:
            for (const auto& v : m_out.types.enumInfo(tid).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsTempArenaImpl(pt, visited)) {
                        return true;
                    }
                }
            }
            return false;
        case TypeKind::ErrorUnion:
            for (TypeId v : m_out.types.errorUnionInfo(tid).variants) {
                if (containsTempArenaImpl(v, visited)) {
                    return true;
                }
            }
            return false;
        default:
            return false;
        }
    }

    bool containsTempArena(TypeId tid) const
    {
        std::unordered_set<TypeId> visited;
        return containsTempArenaImpl(tid, visited);
    }

    void restoreBorrowInvalidatedPrefix(const std::vector<BorrowInvalidation>& saved)
    {
        m_borrowInvalidated.resize(m_out.locals.size());
        const size_t n = std::min(saved.size(), m_borrowInvalidated.size());
        for (size_t i = 0; i < n; ++i) {
            m_borrowInvalidated[i] = saved[i];
        }
    }

    void mergeBorrowInvalidatedIntoPrefix(std::vector<BorrowInvalidation>& dst,
                                          const std::vector<BorrowInvalidation>& branch)
    {
        if (dst.size() < m_out.locals.size()) {
            dst.resize(m_out.locals.size());
        }
        const size_t n = std::min(dst.size(), branch.size());
        for (size_t i = 0; i < n; ++i) {
            if (!dst[i].invalidated && branch[i].invalidated) {
                dst[i] = branch[i];
            }
        }
    }

    bool isConstPlace(NodeId expr) const
    {
        NodeId cur = expr;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IdentExpr:
                return m_out.nodeTargetKinds[cur] == TargetKind::Const;
            case NodeKind::FieldExpr:
                if (m_out.nodeTargetKinds[cur] == TargetKind::Const) {
                    return true;
                }
                cur = m_ast.a[cur];
                break;
            case NodeKind::TupleIndexExpr:
            case NodeKind::IndexExpr:
                cur = m_ast.a[cur];
                break;
            default:
                return false;
            }
        }
        return false;
    }

    NodeId listItem(uint32_t start, uint32_t idx) const
    {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(idx);
        if (pos >= m_ast.listPool.size()) {
            return kInvalidNode;
        }
        return m_ast.listPool[static_cast<size_t>(pos)];
    }

    void ensureNodeCapacity()
    {
        const size_t n = m_ast.kinds.size();
        if (m_out.nodeTypes.size() < n) {
            m_out.nodeTypes.resize(n, kErrorType);
            m_out.nodeTargetKinds.resize(n, TargetKind::None);
            m_out.nodeTargets.resize(n, 0);
            m_nodeClosureCapDepth.resize(n, 0);
        }
    }

    bool hasGenParams(NodeId decl) const
    {
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item != kInvalidNode && m_ast.kinds[item] == NodeKind::GenParam) {
                return true;
            }
        }
        return false;
    }

    GenericTemplate extractGenericTemplate(NodeId decl, uint32_t modId, bool isPub)
    {
        GenericTemplate tmpl;
        tmpl.declNode = decl;
        tmpl.moduleId = modId;
        tmpl.isPub = isPub;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        std::unordered_set<SymId> seenParams;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::GenParam) {
                continue;
            }
            const SymId pname = m_ast.names[item];
            if (pname != kInvalidSym && !seenParams.insert(pname).second) {
                m_diags.error("E_SEMA_DUPLICATE_GEN_PARAM", m_ast.spans[item],
                              "duplicate generic parameter '" + std::string(m_strings.view(pname)) + "'");
                continue;
            }
            GenParamInfo gp;
            gp.name = pname;
            gp.isConst = (m_ast.flags[item] & kFlagConst) != 0;
            gp.isLinear = (m_ast.flags[item] & kFlagLinear) != 0;
            gp.isErr = (m_ast.flags[item] & kFlagErr) != 0;
            gp.constOrDefaultType = m_ast.c[item];
            gp.span = m_ast.spans[item];
            const uint32_t bs = m_ast.a[item];
            const uint32_t bc = m_ast.b[item];
            for (uint32_t j = 0; j < bc; ++j) {
                const NodeId bNode = listItem(bs, j);
                if (bNode != kInvalidNode && m_ast.kinds[bNode] == NodeKind::Bound) {
                    gp.bounds.push_back(m_ast.names[bNode]);
                }
            }
            tmpl.params.push_back(std::move(gp));
        }
        return tmpl;
    }

    void validateConstGenParamTypes(const GenericTemplate& tmpl)
    {
        for (const auto& gp : tmpl.params) {
            if (!gp.isConst) {
                continue;
            }
            const TypeId cty = resolveType(gp.constOrDefaultType);
            if (cty != kErrorType && cty != kUSizeType) {
                m_diags.error("E_SEMA_CONST_GENERIC_TYPE", gp.span,
                              "const generic parameter '" + std::string(m_strings.view(gp.name))
                                  + "' must have type 'usize', got '" + m_out.types.format(cty, m_strings) + "'");
            }
        }
    }

    void registerGenericType(uint32_t modId, SymId name, NodeId decl, bool isPub)
    {
        auto& env = m_modules[modId];
        env.genericTypes[name] = extractGenericTemplate(decl, modId, isPub);
        env.genericTypeSymByStr[m_strings.view(name)] = name;
        env.typeIsPub[name] = isPub;
    }

    void setNode(NodeId id, TypeId ty, TargetKind tk = TargetKind::None, uint32_t target = 0)
    {
        if (id == kInvalidNode || id >= m_out.nodeTypes.size()) {
            return;
        }
        m_out.nodeTypes[id] = ty;
        if (tk != TargetKind::None) {
            m_out.nodeTargetKinds[id] = tk;
            m_out.nodeTargets[id] = target;
        }
    }

    bool hasAttr(NodeId decl, std::string_view attrName) const
    {
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (m_ast.kinds[item] == NodeKind::Attr && m_strings.view(m_ast.names[item]) == attrName) {
                return true;
            }
        }
        return false;
    }

    TypeId resolveBuiltinTypeName(std::string_view name)
    {
        const TypeId prim = lookupPrimitiveType(name);
        if (prim != kErrorType) {
            return prim;
        }
        uint8_t bits = 0;
        if (parseBitUIntWidth(name, bits)) {
            return m_out.types.internBitUInt(bits);
        }
        if (name == "f32x2") {
            return m_out.types.internSimdVec(kF32Type, 2);
        }
        if (name == "f32x4") {
            return m_out.types.internSimdVec(kF32Type, 4);
        }
        if (name == "f64x2") {
            return m_out.types.internSimdVec(kF64Type, 2);
        }
        if (name == "i32x4") {
            return m_out.types.internSimdVec(kI32Type, 4);
        }
        if (name == "u32x4") {
            return m_out.types.internSimdVec(kU32Type, 4);
        }
        if (name == "u8x16") {
            return m_out.types.internSimdVec(kU8Type, 16);
        }
        if (name == "i8x16") {
            return m_out.types.internSimdVec(kI8Type, 16);
        }
        if (name == "i16x8") {
            return m_out.types.internSimdVec(kI16Type, 8);
        }
        if (name == "u16x8") {
            return m_out.types.internSimdVec(kU16Type, 8);
        }
        return kErrorType;
    }

    TypeId resolveSimdVecType(NodeId spanNode, uint32_t argStart, uint32_t argCount, bool reportErrors)
    {
        if (argCount != 2) {
            if (reportErrors) {
                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[spanNode],
                              "'vec[T, N]' requires 2 arguments: element type and lane count");
            }
            return kErrorType;
        }
        const TypeId elem = resolveType(listItem(argStart, 0));
        uint64_t lanes = 0;
        if (!evalConstGenericArg(listItem(argStart, 1), lanes)) {
            if (reportErrors) {
                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[listItem(argStart, 1)],
                              "SIMD vector lane count must be a constant power-of-2 integer in {2, 4, 8, 16, 32}");
            }
            return kErrorType;
        }
        if (elem == kErrorType) {
            return kErrorType;
        }
        if (lanes > 64ULL || !m_out.types.isValidSimd(elem, static_cast<uint32_t>(lanes))) {
            if (reportErrors) {
                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[spanNode],
                              "invalid SIMD vector 'vec[" + m_out.types.format(elem, m_strings) + ", "
                                  + std::to_string(lanes)
                                  + "]': element must be i8..i64, u8..u64, f32 or f64, lanes in {2, 4, 8, 16, 32}, "
                                    "and total size <= 64 bytes");
            }
            return kErrorType;
        }
        return m_out.types.internSimdVec(elem, static_cast<uint32_t>(lanes));
    }

    TypeId resolveKernelParamType(NodeId typeNode)
    {
        if (typeNode != kInvalidNode && m_ast.kinds[typeNode] == NodeKind::TypePath
            && m_strings.view(m_ast.names[typeNode]) == "vec" && m_ast.b[typeNode] == 2) {
            const uint32_t argStart = m_ast.a[typeNode];
            const TypeId elem = resolveType(listItem(argStart, 0));
            uint64_t lanes = 0;
            if (elem == kU32Type && evalConstGenericArg(listItem(argStart, 1), lanes) && lanes == 3ULL) {
                const TypeId vt = m_out.types.internSimdVec(kU32Type, 3U);
                setNode(typeNode, vt);
                return vt;
            }
        }
        return resolveType(typeNode);
    }

    void validateAndPopulateKernelFn(NodeId decl, FnDeclInfo& fn, uint32_t fnIdx)
    {
        const std::string fnName(m_strings.view(fn.name));
        if (!fn.hasBody) {
            m_diags.error("E_SEMA_KERNEL_INVALID", m_ast.spans[decl],
                          "'@kernel' function '" + fnName + "' requires a body");
        }
        if (fn.returnType != kUnitType && fn.returnType != kErrorType) {
            m_diags.error("E_SEMA_KERNEL_SIGNATURE", m_ast.spans[decl],
                          "'@kernel' function '" + fnName + "' must return '()', got '"
                              + m_out.types.format(fn.returnType, m_strings) + "'");
        }
        if (!fn.needsCaps.empty()) {
            m_diags.error("E_SEMA_KERNEL_CAP", m_ast.spans[decl],
                          "'@kernel' function '" + fnName + "' forbids capability requirements");
        }
        if (!fn.failTypes.empty()) {
            m_diags.error("E_SEMA_KERNEL_FAILS", m_ast.spans[decl],
                          "'@kernel' function '" + fnName + "' forbids 'fails' clauses");
        }

        KernelInfo ki;
        ki.fnIdx = fnIdx;
        ki.wgX = 64U;
        ki.wgY = 1U;
        ki.wgZ = 1U;
        ki.fpMode = KernelFpMode::Exact;

        bool seenWg = false;
        bool seenFp = false;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (m_ast.kinds[item] != NodeKind::Attr || m_strings.view(m_ast.names[item]) != "kernel") {
                continue;
            }
            const uint32_t as = m_ast.a[item];
            const uint32_t ac = m_ast.b[item];
            for (uint32_t j = 0; j < ac; ++j) {
                const NodeId arg = listItem(as, j);
                if (arg == kInvalidNode || m_ast.kinds[arg] != NodeKind::AttrArg) {
                    continue;
                }
                const SymId keySym = m_ast.names[arg];
                const NodeId valNode = m_ast.a[arg];
                if (keySym == kInvalidSym) {
                    m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                  "'@kernel' expects named arguments 'wg = (x, y, z)' or 'fp = .exact | .fast_gpu'");
                    continue;
                }
                const std::string_view key = m_strings.view(keySym);
                if (key == "wg") {
                    if (seenWg) {
                        m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                      "duplicate 'wg' argument in '@kernel' attribute");
                        continue;
                    }
                    seenWg = true;
                    if (valNode == kInvalidNode || m_ast.kinds[valNode] != NodeKind::TupleExpr
                        || m_ast.b[valNode] != 3U) {
                        m_diags.error("E_SEMA_KERNEL_WORKGROUP", m_ast.spans[arg],
                                      "'@kernel' workgroup 'wg' requires a 3-tuple of positive u32 constants");
                        continue;
                    }
                    uint64_t dims[3] = {0, 0, 0};
                    bool dimsOk = true;
                    const uint32_t ts = m_ast.a[valNode];
                    for (uint32_t d = 0; d < 3U; ++d) {
                        const NodeId dn = listItem(ts, d);
                        if (!evalConstGenericArg(dn, dims[d]) || dims[d] == 0ULL
                            || dims[d] > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) {
                            dimsOk = false;
                            break;
                        }
                    }
                    if (!dimsOk) {
                        m_diags.error("E_SEMA_KERNEL_WORKGROUP", m_ast.spans[arg],
                                      "'@kernel' workgroup dimensions must be positive u32 constants");
                        continue;
                    }
                    if (dims[0] > 1024ULL || dims[1] > 1024ULL || dims[2] > 1024ULL
                        || (dims[0] * dims[1] * dims[2]) > 1024ULL) {
                        m_diags.error("E_SEMA_KERNEL_WORKGROUP", m_ast.spans[arg],
                                      "'@kernel' workgroup size wx * wy * wz cannot exceed 1024");
                        continue;
                    }
                    ki.wgX = static_cast<uint32_t>(dims[0]);
                    ki.wgY = static_cast<uint32_t>(dims[1]);
                    ki.wgZ = static_cast<uint32_t>(dims[2]);
                } else if (key == "fp") {
                    if (seenFp) {
                        m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                      "duplicate 'fp' argument in '@kernel' attribute");
                        continue;
                    }
                    seenFp = true;
                    if (valNode == kInvalidNode || m_ast.kinds[valNode] != NodeKind::DotVariantExpr) {
                        m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                      "'@kernel' 'fp' mode must be '.exact' or '.fast_gpu'");
                        continue;
                    }
                    const std::string_view mode = m_strings.view(m_ast.names[valNode]);
                    if (mode == "exact") {
                        ki.fpMode = KernelFpMode::Exact;
                    } else if (mode == "fast_gpu") {
                        ki.fpMode = KernelFpMode::FastGpu;
                    } else {
                        m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                      "unknown '@kernel' 'fp' mode '." + std::string(mode)
                                          + "', expected '.exact' or '.fast_gpu'");
                    }
                } else {
                    m_diags.error("E_SEMA_KERNEL_ATTR", m_ast.spans[arg],
                                  "unknown '@kernel' argument '" + std::string(key) + "'");
                }
            }
        }

        uint32_t paramIdx = 0;
        uint32_t nextBinding = 0;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (m_ast.kinds[item] != NodeKind::Param) {
                continue;
            }
            const auto& p = fn.params[paramIdx];
            const Span pSpan = m_ast.spans[item];
            if (p.mode != ParamMode::In && p.mode != ParamMode::InBorrow) {
                m_diags.error("E_SEMA_KERNEL_PARAM", pSpan,
                              "'@kernel' parameter '" + std::string(m_strings.view(p.name))
                                  + "' must use default 'in' mode",
                              "use 'view mut [T]' for writable storage buffers");
            }
            const TypeId pt = p.type;
            if (pt != kErrorType) {
                const TypeKind pk = m_out.types.kindOf(pt);
                const bool isGidVec3 = (pk == TypeKind::SimdVec && m_out.types.simdVecInfo(pt).elem == kU32Type
                                        && m_out.types.simdVecInfo(pt).lanes == 3U);
                if (isGidVec3 || pt == kU32Type) {
                    if (ki.hasGlobalId) {
                        m_diags.error("E_SEMA_KERNEL_PARAM", pSpan,
                                      "'@kernel' function '" + fnName + "' allows at most one invocation ID parameter");
                    } else {
                        ki.hasGlobalId = true;
                        ki.globalIdIsVec3 = isGidVec3;
                        ki.globalIdParamIdx = paramIdx;
                        ki.bindings.push_back(KernelParamBinding{isGidVec3 ? KernelParamBinding::Kind::GlobalIdVec3
                                                                           : KernelParamBinding::Kind::GlobalIdU32,
                                                                 paramIdx, 0, pt});
                    }
                } else if (pk == TypeKind::ViewSlice) {
                    const auto& vs = m_out.types.viewSliceInfo(pt);
                    std::string reason;
                    if (!m_out.types.isZeroValid(vs.elem) || !m_out.types.isKernelGpuLegalType(vs.elem, &reason)) {
                        if (reason.empty()) {
                            reason = "element type must satisfy ZeroValid and std430 GPU layout";
                        }
                        m_diags.error("E_SEMA_KERNEL_BUFFER_TYPE", pSpan,
                                      "invalid '@kernel' storage buffer element type '"
                                          + m_out.types.format(vs.elem, m_strings) + "': " + reason);
                    }
                    ki.bindings.push_back(KernelParamBinding{vs.isMut ? KernelParamBinding::Kind::StorageReadWrite
                                                                      : KernelParamBinding::Kind::StorageRead,
                                                             paramIdx, nextBinding++, vs.elem});
                } else if (pk == TypeKind::Struct) {
                    if (ki.hasPushConstant) {
                        m_diags.error("E_SEMA_KERNEL_PARAM", pSpan,
                                      "'@kernel' function '" + fnName + "' allows at most one push constant parameter");
                    } else {
                        std::string reason;
                        const bool legal = m_out.types.isZeroValid(pt) && m_out.types.isKernelGpuLegalType(pt, &reason);
                        if (!legal) {
                            if (reason.empty()) {
                                reason = "push constant must be a ZeroValid @flat @layout(std430) struct";
                            }
                            m_diags.error("E_SEMA_KERNEL_PUSH_TYPE", pSpan,
                                          "invalid '@kernel' push constant type '" + m_out.types.format(pt, m_strings)
                                              + "': " + reason);
                        } else {
                            const TypeLayout lay = m_out.types.layoutOf(pt);
                            if (!lay.valid || lay.size > 128ULL) {
                                m_diags.error("E_SEMA_KERNEL_PUSH_SIZE", pSpan,
                                              "'@kernel' push constant '" + m_out.types.format(pt, m_strings)
                                                  + "' size (" + std::to_string(lay.size)
                                                  + " bytes) exceeds 128-byte limit");
                            }
                            ki.pushSizeBytes = lay.size;
                        }
                        ki.hasPushConstant = true;
                        ki.pushParamIdx = paramIdx;
                        ki.pushType = pt;
                        ki.bindings.push_back(
                            KernelParamBinding{KernelParamBinding::Kind::PushConstant, paramIdx, 0, pt});
                    }
                } else {
                    m_diags.error("E_SEMA_KERNEL_PARAM", pSpan,
                                  "unsupported '@kernel' parameter type '" + m_out.types.format(pt, m_strings) + "'",
                                  "use 'vec[u32, 3]' or 'u32' for gid, a @flat @layout(std430) push struct, or "
                                  "'view [T]' / 'view mut [T]' buffers");
                }
            }
            ++paramIdx;
        }

        if (nextBinding == 0U) {
            m_diags.error("E_SEMA_KERNEL_SIGNATURE", m_ast.spans[decl],
                          "'@kernel' function '" + fnName
                              + "' requires at least one storage buffer slice ('view [T]' or 'view mut [T]')");
        }

        fn.isKernel = true;
        fn.kernelIdx = static_cast<uint32_t>(m_out.kernels.size());
        m_out.kernels.push_back(std::move(ki));
    }

    uint32_t resolveKernelExprFnIdx(NodeId expr, bool reportErrors)
    {
        if (expr == kInvalidNode) {
            return std::numeric_limits<uint32_t>::max();
        }
        if (m_ast.kinds[expr] == NodeKind::IdentExpr) {
            const SymId sym = m_ast.names[expr];
            if (const auto fit = curMod().fnByName.find(sym); fit != curMod().fnByName.end()) {
                const uint32_t fnIdx = fit->second;
                if (!m_out.fns[fnIdx].isKernel) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[expr],
                                      "function '" + std::string(m_strings.view(sym)) + "' is not a '@kernel'");
                    }
                    return std::numeric_limits<uint32_t>::max();
                }
                setNode(expr, kUnitType, TargetKind::Fn, fnIdx);
                return fnIdx;
            }
        } else if (m_ast.kinds[expr] == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[expr];
            if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr) {
                if (const auto ait = curMod().importAliasToModId.find(m_ast.names[base]);
                    ait != curMod().importAliasToModId.end()) {
                    const uint32_t targetMod = ait->second;
                    const auto& targetEnv = m_modules[targetMod];
                    setNode(base, kUnitType, TargetKind::ModuleAlias, targetMod);
                    const SymId fname = m_ast.names[expr];
                    if (const auto fit = targetEnv.fnByName.find(fname); fit != targetEnv.fnByName.end()) {
                        const uint32_t fnIdx = fit->second;
                        if (targetMod != m_curMod && !m_out.fns[fnIdx].isPub) {
                            if (reportErrors) {
                                m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[expr],
                                              "kernel '" + std::string(m_strings.view(fname)) + "' in module '"
                                                  + targetEnv.pathStr + "' is private");
                            }
                        }
                        if (!m_out.fns[fnIdx].isKernel) {
                            if (reportErrors) {
                                m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[expr],
                                              "function '" + std::string(m_strings.view(fname))
                                                  + "' is not a '@kernel'");
                            }
                            return std::numeric_limits<uint32_t>::max();
                        }
                        setNode(expr, kUnitType, TargetKind::Fn, fnIdx);
                        return fnIdx;
                    }
                }
            }
        }
        if (reportErrors) {
            m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[expr], "expected a '@kernel' function name");
        }
        return std::numeric_limits<uint32_t>::max();
    }

    TypeId resolveKernelPushType(NodeId spanNode, uint32_t argStart, uint32_t argCount, bool reportErrors)
    {
        if (argCount != 1U) {
            if (reportErrors) {
                m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[spanNode],
                              "'Kernel.Push[k]' requires 1 kernel name argument");
            }
            return kErrorType;
        }
        const NodeId argNode = listItem(argStart, 0);
        if (argNode == kInvalidNode
            || (m_ast.kinds[argNode] != NodeKind::TypePath && m_ast.kinds[argNode] != NodeKind::IdentExpr)) {
            if (reportErrors) {
                m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[spanNode],
                              "'Kernel.Push[k]' requires a '@kernel' function name");
            }
            return kErrorType;
        }
        const std::string_view raw = m_strings.view(m_ast.names[argNode]);
        uint32_t targetMod = m_curMod;
        std::string_view fnNameStr = raw;
        if (const size_t dot = raw.find('.'); dot != std::string_view::npos) {
            const std::string_view alias = raw.substr(0, dot);
            fnNameStr = raw.substr(dot + 1);
            const SymId asym = m_strings.intern(alias);
            const auto ait = curMod().importAliasToModId.find(asym);
            if (ait == curMod().importAliasToModId.end()) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[argNode],
                                  "unknown module alias '" + std::string(alias) + "' in 'Kernel.Push'");
                }
                return kErrorType;
            }
            targetMod = ait->second;
        }
        const SymId fnSym = m_strings.intern(fnNameStr);
        const auto& targetEnv = m_modules[targetMod];
        if (const auto fit = targetEnv.fnByName.find(fnSym); fit != targetEnv.fnByName.end()) {
            const auto& fn = m_out.fns[fit->second];
            if (targetMod != m_curMod && !fn.isPub && reportErrors) {
                m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[argNode],
                              "kernel '" + std::string(fnNameStr) + "' in module '" + targetEnv.pathStr
                                  + "' is private");
            }
            if (!fn.isKernel) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[argNode],
                                  "function '" + std::string(fnNameStr) + "' is not a '@kernel'");
                }
                return kErrorType;
            }
            const auto& ki = m_out.kernels[fn.kernelIdx];
            if (!ki.hasPushConstant || ki.pushType == kErrorType) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_KERNEL_NO_PUSH", m_ast.spans[spanNode],
                                  "'@kernel' function '" + std::string(fnNameStr) + "' has no push constant parameter");
                }
                return kErrorType;
            }
            return ki.pushType;
        }
        // Fallback for type aliases or signatures declared before the @kernel in source order.
        for (NodeId decl : targetEnv.topDecls) {
            if (m_ast.kinds[decl] != NodeKind::FnDecl || m_ast.names[decl] != fnSym) {
                continue;
            }
            if (targetMod != m_curMod && (m_ast.flags[decl] & kFlagPub) == 0 && reportErrors) {
                m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[argNode],
                              "kernel '" + std::string(fnNameStr) + "' in module '" + targetEnv.pathStr
                                  + "' is private");
            }
            if (!hasAttr(decl, "kernel")) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[argNode],
                                  "function '" + std::string(fnNameStr) + "' is not a '@kernel'");
                }
                return kErrorType;
            }
            if (!m_activeKernelPushDecls.insert(decl).second) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_KERNEL_PUSH_TYPE", m_ast.spans[spanNode],
                                  "cyclic 'Kernel.Push' reference involving '@kernel' function '"
                                      + std::string(fnNameStr) + "'");
                }
                return kErrorType;
            }
            struct ActivePushGuard
            {
                std::unordered_set<NodeId>& set;
                NodeId key;
                ~ActivePushGuard()
                {
                    set.erase(key);
                }
            } guard{m_activeKernelPushDecls, decl};
            const uint32_t savedMod = m_curMod;
            m_curMod = targetMod;
            const uint32_t ps = m_ast.a[decl];
            const uint32_t pc = m_ast.b[decl];
            TypeId foundPush = kErrorType;
            for (uint32_t i = 0; i < pc; ++i) {
                const NodeId item = listItem(ps, i);
                if (m_ast.kinds[item] != NodeKind::Param) {
                    continue;
                }
                const TypeId pt = resolveKernelParamType(m_ast.a[item]);
                if (pt != kErrorType && m_out.types.kindOf(pt) == TypeKind::Struct) {
                    foundPush = pt;
                    break;
                }
            }
            m_curMod = savedMod;
            if (foundPush == kErrorType && reportErrors) {
                m_diags.error("E_SEMA_KERNEL_NO_PUSH", m_ast.spans[spanNode],
                              "'@kernel' function '" + std::string(fnNameStr) + "' has no push constant parameter");
            }
            return foundPush;
        }
        if (reportErrors) {
            m_diags.error("E_SEMA_KERNEL_EXPECTED", m_ast.spans[argNode],
                          "unknown '@kernel' function '" + std::string(fnNameStr) + "'");
        }
        return kErrorType;
    }

    void checkKernelCallGraphRecursion()
    {
        if (m_out.kernels.empty()) {
            return;
        }
        const size_t fnCount = m_out.fns.size();
        std::vector<std::vector<std::pair<uint32_t, Span>>> adj(fnCount);
        auto collectCalls = [&](auto&& self, uint32_t ownerFn, NodeId n) -> void {
            if (n == kInvalidNode || n >= m_ast.kinds.size()) {
                return;
            }
            if (m_ast.kinds[n] == NodeKind::CallExpr && m_out.nodeTargetKinds[n] == TargetKind::Fn) {
                const uint32_t calleeFn = m_out.nodeTargets[n];
                if (calleeFn < fnCount) {
                    adj[ownerFn].emplace_back(calleeFn, m_ast.spans[n]);
                }
            }
            const NodeKind k = m_ast.kinds[n];
            switch (k) {
            case NodeKind::Block:
            case NodeKind::TupleExpr:
            case NodeKind::ArrayExpr:
            case NodeKind::RaceExpr:
            case NodeKind::CallExpr: {
                if (k == NodeKind::CallExpr) {
                    self(self, ownerFn, m_ast.c[n]);
                }
                const uint32_t s = m_ast.a[n];
                const uint32_t c = m_ast.b[n];
                for (uint32_t i = 0; i < c; ++i) {
                    self(self, ownerFn, listItem(s, i));
                }
                break;
            }
            case NodeKind::CallArg:
            case NodeKind::ExprStmt:
            case NodeKind::ReturnStmt:
            case NodeKind::BreakStmt:
            case NodeKind::UnaryExpr:
            case NodeKind::MoveExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::TryExpr:
            case NodeKind::FailExpr:
            case NodeKind::FieldInit:
                self(self, ownerFn, m_ast.a[n]);
                break;
            case NodeKind::LetStmt:
                self(self, ownerFn, m_ast.c[n]);
                break;
            case NodeKind::VarStmt:
                self(self, ownerFn, m_ast.b[n]);
                break;
            case NodeKind::AssignStmt:
            case NodeKind::BinaryExpr:
            case NodeKind::RangeExpr:
            case NodeKind::CoalesceExpr:
            case NodeKind::IndexExpr:
                self(self, ownerFn, m_ast.a[n]);
                self(self, ownerFn, m_ast.b[n]);
                break;
            case NodeKind::IfExpr:
            case NodeKind::ForStmt:
                self(self, ownerFn, m_ast.a[n]);
                self(self, ownerFn, m_ast.b[n]);
                self(self, ownerFn, m_ast.c[n]);
                break;
            case NodeKind::LoopExpr:
                self(self, ownerFn, m_ast.a[n]);
                break;
            case NodeKind::MatchExpr: {
                self(self, ownerFn, m_ast.c[n]);
                const uint32_t s = m_ast.a[n];
                const uint32_t c = m_ast.b[n];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId arm = listItem(s, i);
                    self(self, ownerFn, m_ast.b[arm]);
                    self(self, ownerFn, m_ast.c[arm]);
                }
                break;
            }
            case NodeKind::StructLitExpr: {
                const uint32_t s = m_ast.a[n];
                const uint32_t c = m_ast.b[n];
                for (uint32_t i = 0; i < c; ++i) {
                    self(self, ownerFn, m_ast.a[listItem(s, i)]);
                }
                break;
            }
            default:
                break;
            }
        };
        for (uint32_t fi = 0; fi < fnCount; ++fi) {
            if (m_out.fns[fi].hasBody && m_out.fns[fi].declNode != kInvalidNode) {
                collectCalls(collectCalls, fi, m_ast.d[m_out.fns[fi].declNode]);
            }
        }
        for (const auto& ki : m_out.kernels) {
            std::vector<uint8_t> color(fnCount, 0);
            auto dfs = [&](auto&& self, uint32_t u) -> void {
                color[u] = 1;
                for (const auto& [v, sp] : adj[u]) {
                    if (color[v] == 1) {
                        m_diags.error("E_SEMA_KERNEL_RECURSION", sp,
                                      "'@kernel' function '" + std::string(m_strings.view(m_out.fns[ki.fnIdx].name))
                                          + "' forbids recursion");
                    } else if (color[v] == 0) {
                        self(self, v);
                    }
                }
                color[u] = 2;
            };
            dfs(dfs, ki.fnIdx);
        }
    }

    TypeId checkDivOrRemOrCall(NodeId id, bool isRem, uint32_t argStart, uint32_t argCount, TypeId expected)
    {
        const char* fnName = isRem ? "rem_or" : "div_or";
        if (argCount != 3U) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'" + std::string(fnName) + "' takes 3 arguments (a, b, fallback)");
            for (uint32_t i = 0; i < argCount; ++i) {
                (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
            }
            return kErrorType;
        }
        const NodeId aArg = listItem(argStart, 0);
        const NodeId bArg = listItem(argStart, 1);
        const NodeId fArg = listItem(argStart, 2);
        const NodeId aExpr = m_ast.a[aArg];
        const NodeId bExpr = m_ast.a[bArg];
        const NodeId fExpr = m_ast.a[fArg];
        const bool aUntyped = isUnsuffixedIntLit(aExpr);
        const bool bUntyped = isUnsuffixedIntLit(bExpr);
        const bool fUntyped = isUnsuffixedIntLit(fExpr);
        TypeId hint = (expected != kErrorType && m_out.types.isInt(expected)) ? expected : kErrorType;
        TypeId at = kErrorType;
        TypeId bt = kErrorType;
        TypeId ft = kErrorType;
        if (!aUntyped) {
            at = checkExpr(aExpr, hint);
            const TypeId h2 = (at != kErrorType && at != kNeverType) ? at : hint;
            bt = checkExpr(bExpr, h2);
            ft = checkExpr(fExpr, h2);
        } else if (!bUntyped) {
            bt = checkExpr(bExpr, hint);
            const TypeId h2 = (bt != kErrorType && bt != kNeverType) ? bt : hint;
            at = checkExpr(aExpr, h2);
            ft = checkExpr(fExpr, h2);
        } else if (!fUntyped) {
            ft = checkExpr(fExpr, hint);
            const TypeId h2 = (ft != kErrorType && ft != kNeverType) ? ft : hint;
            at = checkExpr(aExpr, h2);
            bt = checkExpr(bExpr, h2);
        } else {
            at = checkExpr(aExpr, hint);
            const TypeId h2 = (at != kErrorType && at != kNeverType) ? at : hint;
            bt = checkExpr(bExpr, h2);
            ft = checkExpr(fExpr, h2);
        }
        if (at == kNeverType || bt == kNeverType || ft == kNeverType) {
            setNode(id, kNeverType, isRem ? TargetKind::BuiltinRemOr : TargetKind::BuiltinDivOr, kErrorType);
            return kNeverType;
        }
        const TypeId ty = (at != kErrorType) ? at : ((bt != kErrorType) ? bt : ft);
        if (ty == kErrorType) {
            return kErrorType;
        }
        if (!m_out.types.isInt(ty)) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[id],
                          "'" + std::string(fnName) + "' requires integer operands, got '"
                              + m_out.types.format(ty, m_strings) + "'");
            return kErrorType;
        }
        checkAssignable(ty, bt, m_ast.spans[bArg], std::string("'") + fnName + "' divisor");
        checkAssignable(ty, ft, m_ast.spans[fArg], std::string("'") + fnName + "' fallback");
        setNode(id, ty, isRem ? TargetKind::BuiltinRemOr : TargetKind::BuiltinDivOr, ty);
        return ty;
    }

    bool isKernelLocalTypeAllowed(TypeId ty) const
    {
        if (ty == kErrorType || ty == kNeverType || ty == kUnitType || ty == kBoolType || ty == kU32Type
            || ty == kI32Type || ty == kF32Type || ty == kUSizeType) {
            return true;
        }
        const TypeKind k = m_out.types.kindOf(ty);
        if (k == TypeKind::Distinct) {
            return isKernelLocalTypeAllowed(m_out.types.distinctInfo(ty).underlying);
        }
        if (k == TypeKind::SimdVec) {
            const auto& sv = m_out.types.simdVecInfo(ty);
            if (sv.elem == kU32Type && sv.lanes == 3U) {
                return true;
            }
            return m_out.types.isKernelGpuLegalType(ty);
        }
        if (k == TypeKind::ViewSlice) {
            const TypeId elem = m_out.types.viewSliceInfo(ty).elem;
            return m_out.types.isZeroValid(elem) && m_out.types.isKernelGpuLegalType(elem);
        }
        if (k == TypeKind::Array || k == TypeKind::Struct) {
            return m_out.types.isZeroValid(ty) && m_out.types.isKernelGpuLegalType(ty);
        }
        return false;
    }

    void checkKernelLocalType(TypeId ty, Span sp)
    {
        if (!m_inKernel || isKernelLocalTypeAllowed(ty)) {
            return;
        }
        m_diags.error("E_SEMA_KERNEL_ILLEGAL_TYPE", sp,
                      "'@kernel' functions forbid local type '" + m_out.types.format(ty, m_strings) + "'");
    }

    static bool isKernelAllowedCallTarget(TargetKind tk)
    {
        switch (tk) {
        case TargetKind::None:
        case TargetKind::SliceLen:
        case TargetKind::BuiltinDivOr:
        case TargetKind::BuiltinRemOr:
        case TargetKind::FloatFma:
        case TargetKind::FloatMin:
        case TargetKind::FloatMax:
        case TargetKind::FloatSqrt:
        case TargetKind::SimdNew:
        case TargetKind::SimdSplat:
        case TargetKind::SimdMin:
        case TargetKind::SimdMax:
        case TargetKind::SimdAbs:
        case TargetKind::SimdDot:
        case TargetKind::SimdFma:
        case TargetKind::SimdSum:
        case TargetKind::BuiltinCastFrom:
        case TargetKind::BuiltinCastTrunc:
        case TargetKind::BuiltinCastSat:
        case TargetKind::BuiltinBitcast:
        case TargetKind::BuiltinSizeOf:
        case TargetKind::BuiltinAlignOf:
        case TargetKind::BuiltinOffsetOf:
        case TargetKind::BuiltinStaticAssert:
        case TargetKind::DistinctNew:
        case TargetKind::DistinctRaw:
            return true;
        default:
            return false;
        }
    }

    void validateKernelCallResult(NodeId id, TypeId resTy)
    {
        const TargetKind tk = m_out.nodeTargetKinds[id];
        if (!isKernelAllowedCallTarget(tk)) {
            m_diags.error("E_SEMA_KERNEL_UNSUPPORTED_CALL", m_ast.spans[id],
                          "'@kernel' functions forbid this function or builtin call");
            return;
        }
        if (tk != TargetKind::None) {
            checkKernelLocalType(resTy, m_ast.spans[id]);
        }
    }

    TypeId checkKernelDispatchCpuCall(NodeId id, uint32_t argStart, uint32_t argCount)
    {
        if (argCount < 3U) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Kernel.dispatch_cpu' requires kernel, grid tuple '(gx, gy, gz)' and buffer arguments");
            for (uint32_t i = 0; i < argCount; ++i) {
                (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
            }
            return kUnitType;
        }
        const NodeId kArg = listItem(argStart, 0);
        if ((m_ast.flags[kArg] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[kArg],
                          "kernel argument to 'Kernel.dispatch_cpu' must not be marked 'inout'");
        }
        const uint32_t fnIdx = resolveKernelExprFnIdx(m_ast.a[kArg], /*reportErrors=*/true);
        const TypeId gridTy = m_out.types.internTuple({kU32Type, kU32Type, kU32Type});
        const NodeId gridArg = listItem(argStart, 1);
        std::unordered_set<uint32_t> mutRoots;
        std::unordered_set<uint32_t> readRoots;
        const TypeId actualGridTy = checkTrackedValueArg(gridArg, gridTy, "Kernel.dispatch_cpu", mutRoots, readRoots);
        checkAssignable(gridTy, actualGridTy, m_ast.spans[gridArg], "'Kernel.dispatch_cpu' grid dimensions");
        if (fnIdx == std::numeric_limits<uint32_t>::max()) {
            for (uint32_t i = 2U; i < argCount; ++i) {
                (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
            }
            return kUnitType;
        }
        const uint32_t kIdx = m_out.fns[fnIdx].kernelIdx;
        const KernelInfo ki = m_out.kernels[kIdx];
        const auto fnParams = m_out.fns[fnIdx].params;
        std::vector<KernelParamBinding> expectedBinds;
        for (const auto& b : ki.bindings) {
            if (b.kind == KernelParamBinding::Kind::PushConstant || b.kind == KernelParamBinding::Kind::StorageRead
                || b.kind == KernelParamBinding::Kind::StorageReadWrite) {
                expectedBinds.push_back(b);
            }
        }
        const uint32_t expectedTotal = 2U + static_cast<uint32_t>(expectedBinds.size());
        if (argCount != expectedTotal) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Kernel.dispatch_cpu' expects " + std::to_string(expectedTotal) + " arguments for kernel '"
                              + std::string(m_strings.view(m_out.fns[fnIdx].name)) + "', got "
                              + std::to_string(argCount));
            for (uint32_t i = 2U; i < argCount; ++i) {
                (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
            }
            return kUnitType;
        }
        bool diverged = (actualGridTy == kNeverType);
        for (size_t bi = 0; bi < expectedBinds.size(); ++bi) {
            const NodeId argNode = listItem(argStart, 2U + static_cast<uint32_t>(bi));
            const NodeId argExpr = m_ast.a[argNode];
            const TypeId paramTy = fnParams[expectedBinds[bi].paramIdx].type;
            const auto prevMut = mutRoots;
            const auto prevRead = readRoots;
            const size_t errsBefore = m_diags.diagnostics().size();
            const TypeId at = checkTrackedValueArg(argNode, paramTy, "Kernel.dispatch_cpu", mutRoots, readRoots);
            if (at == kNeverType) {
                diverged = true;
            }
            if (expectedBinds[bi].kind == KernelParamBinding::Kind::StorageReadWrite) {
                const uint32_t sliceRoot = rootLocalOf(argExpr);
                if (sliceRoot != 0 && m_out.types.kindOf(m_out.locals[sliceRoot].type) == TypeKind::ViewSlice) {
                    const bool hadConflict = (m_diags.diagnostics().size() > errsBefore);
                    if (!hadConflict && (prevMut.contains(sliceRoot) || prevRead.contains(sliceRoot))) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable slice '"
                                          + std::string(m_strings.view(m_out.locals[sliceRoot].name))
                                          + "' in 'Kernel.dispatch_cpu'");
                    }
                    readRoots.erase(sliceRoot);
                    mutRoots.insert(sliceRoot);
                }
            }
            checkAssignable(paramTy, at, m_ast.spans[argNode], "'Kernel.dispatch_cpu' argument");
        }
        const TypeId res = diverged ? kNeverType : kUnitType;
        setNode(id, res, TargetKind::KernelDispatchCpu, kIdx);
        return res;
    }

    TypeId checkKernelSpirvCall(NodeId id, uint32_t argStart, uint32_t argCount)
    {
        const TypeId retTy = m_out.types.internViewSlice(kU32Type, /*isMut=*/false);
        if (argCount != 1U) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Kernel.spirv' takes 1 kernel argument");
            for (uint32_t i = 0; i < argCount; ++i) {
                (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
            }
            return retTy;
        }
        const NodeId kArg = listItem(argStart, 0);
        if ((m_ast.flags[kArg] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[kArg],
                          "kernel argument to 'Kernel.spirv' must not be marked 'inout'");
        }
        const uint32_t fnIdx = resolveKernelExprFnIdx(m_ast.a[kArg], /*reportErrors=*/true);
        if (fnIdx == std::numeric_limits<uint32_t>::max()) {
            return retTy;
        }
        const uint32_t kIdx = m_out.fns[fnIdx].kernelIdx;
        setNode(id, retTy, TargetKind::KernelSpirv, kIdx);
        return retTy;
    }

    void parseStructLayoutAttrs(NodeId decl, StructInfo& info, bool reportErrors)
    {
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        bool sawLayoutKind = false;
        Span alignSpan{};
        Span packedSpan{};
        Span layoutSpan{};
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::Attr) {
                continue;
            }
            const std::string_view aname = m_strings.view(m_ast.names[item]);
            const uint32_t as = m_ast.a[item];
            const uint32_t ac = m_ast.b[item];
            auto err = [&](Span sp, const std::string& msg) {
                if (reportErrors) {
                    m_diags.error("E_SEMA_LAYOUT_INVALID", sp, msg);
                }
            };
            if (aname == "flat") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@flat' takes no arguments");
                }
                info.isFlat = true;
            } else if (aname == "zero_pad") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@zero_pad' takes no arguments");
                }
                info.isZeroPad = true;
            } else if (aname == "abi_hash") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@abi_hash' takes no arguments");
                }
                info.hasAbiHash = true;
            } else if (aname == "thread_confined") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@thread_confined' takes no arguments");
                }
                info.isThreadConfined = true;
            } else if (aname == "opaque") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@opaque' takes no arguments");
                }
                info.isOpaque = true;
            } else if (aname == "packed") {
                if (ac != 0) {
                    err(m_ast.spans[item], "'@packed' takes no arguments");
                }
                if (sawLayoutKind && info.layoutKind != StructLayoutKind::Packed) {
                    err(m_ast.spans[item], "cannot combine '@packed' with another '@layout' or '@repr' attribute");
                } else {
                    info.layoutKind = StructLayoutKind::Packed;
                    sawLayoutKind = true;
                    packedSpan = m_ast.spans[item];
                }
            } else if (aname == "repr") {
                bool ok = false;
                if (ac == 1) {
                    const NodeId argNode = listItem(as, 0);
                    const NodeId valNode = (argNode != kInvalidNode && m_ast.kinds[argNode] == NodeKind::AttrArg
                                            && m_ast.names[argNode] == kInvalidSym)
                        ? m_ast.a[argNode]
                        : kInvalidNode;
                    if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::IdentExpr
                        && m_strings.view(m_ast.names[valNode]) == "C") {
                        ok = true;
                    }
                }
                if (!ok) {
                    err(m_ast.spans[item], "'@repr' requires argument 'C' (`@repr(C)`)");
                } else if (sawLayoutKind && info.layoutKind != StructLayoutKind::ReprC) {
                    err(m_ast.spans[item], "cannot combine '@repr(C)' with '@packed' or '@layout(...)'");
                } else {
                    info.layoutKind = StructLayoutKind::ReprC;
                    sawLayoutKind = true;
                    layoutSpan = m_ast.spans[item];
                }
            } else if (aname == "layout") {
                StructLayoutKind lk = StructLayoutKind::Default;
                if (ac == 1) {
                    const NodeId argNode = listItem(as, 0);
                    const NodeId valNode = (argNode != kInvalidNode && m_ast.kinds[argNode] == NodeKind::AttrArg
                                            && m_ast.names[argNode] == kInvalidSym)
                        ? m_ast.a[argNode]
                        : kInvalidNode;
                    if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::IdentExpr) {
                        const std::string_view lv = m_strings.view(m_ast.names[valNode]);
                        if (lv == "std140") {
                            lk = StructLayoutKind::Std140;
                        } else if (lv == "std430") {
                            lk = StructLayoutKind::Std430;
                        }
                    }
                }
                if (lk == StructLayoutKind::Default) {
                    err(m_ast.spans[item], "'@layout' requires 'std140' or 'std430'");
                } else if (sawLayoutKind && info.layoutKind != lk) {
                    err(m_ast.spans[item], "conflicting layout attributes on struct");
                } else {
                    info.layoutKind = lk;
                    sawLayoutKind = true;
                    layoutSpan = m_ast.spans[item];
                }
            } else if (aname == "align") {
                uint64_t alignVal = 0;
                bool ok = false;
                if (ac == 1) {
                    const NodeId argNode = listItem(as, 0);
                    const NodeId valNode = (argNode != kInvalidNode && m_ast.kinds[argNode] == NodeKind::AttrArg
                                            && m_ast.names[argNode] == kInvalidSym)
                        ? m_ast.a[argNode]
                        : kInvalidNode;
                    if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::IdentExpr
                        && m_strings.view(m_ast.names[valNode]) == "cacheline") {
                        alignVal = 64ULL;
                        ok = true;
                    } else if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::LiteralExpr
                               && static_cast<TokenKind>(m_ast.c[valNode]) == TokenKind::IntLit) {
                        if (parseConstIntMagnitude(m_strings.view(m_ast.names[valNode]), alignVal) && alignVal >= 1ULL
                            && alignVal <= 4096ULL && (alignVal & (alignVal - 1ULL)) == 0ULL) {
                            ok = true;
                        }
                    }
                }
                if (!ok) {
                    err(m_ast.spans[item], "'@align' requires a power-of-2 integer in 1..4096 or 'cacheline'");
                } else {
                    info.explicitAlign = alignVal;
                    alignSpan = m_ast.spans[item];
                }
            }
        }
        if (info.layoutKind == StructLayoutKind::Packed && info.explicitAlign != 0) {
            if (reportErrors) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", alignSpan.length > 0 ? alignSpan : packedSpan,
                              "cannot combine '@packed' with '@align(...)'");
            }
            info.explicitAlign = 0;
        }
        if (info.isFlat && (info.isView || info.isLinear || info.isThreadConfined)) {
            if (reportErrors) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[decl],
                              "'@flat' cannot be applied to 'view', 'linear' or '@thread_confined' structs");
            }
        }
        if (info.layoutKind == StructLayoutKind::Packed && (info.isView || info.isLinear)) {
            if (reportErrors) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", packedSpan.length > 0 ? packedSpan : m_ast.spans[decl],
                              "'@packed' cannot be applied to 'view' or 'linear' structs");
            }
        }
        if ((info.layoutKind == StructLayoutKind::Std140 || info.layoutKind == StructLayoutKind::Std430)
            && (info.isView || info.isLinear)) {
            if (reportErrors) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", layoutSpan.length > 0 ? layoutSpan : m_ast.spans[decl],
                              "'@layout(std140/std430)' cannot be applied to 'view' or 'linear' structs");
            }
        }
    }

    void validateStructLayout(TypeId tid, Span fallbackSpan, bool useFieldSpans)
    {
        if (m_out.types.kindOf(tid) != TypeKind::Struct) {
            return;
        }
        const auto& si = m_out.types.structInfo(tid);
        const std::string sname = m_out.types.format(tid, m_strings);
        std::vector<Span> fieldSpans;
        if (useFieldSpans && si.declNode != kInvalidNode) {
            const uint32_t s = m_ast.a[si.declNode];
            const uint32_t c = m_ast.b[si.declNode];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId item = listItem(s, i);
                if (item != kInvalidNode && m_ast.kinds[item] == NodeKind::FieldDecl) {
                    fieldSpans.push_back(m_ast.spans[item]);
                }
            }
        }
        auto spanForField = [&](size_t idx) -> Span {
            return (idx < fieldSpans.size()) ? fieldSpans[idx] : fallbackSpan;
        };

        bool hadFieldLayoutErr = false;
        for (const auto& f : si.fields) {
            if (f.type == kErrorType) {
                hadFieldLayoutErr = true;
                break;
            }
        }

        if (si.isFlat) {
            for (size_t i = 0; i < si.fields.size(); ++i) {
                const TypeId ft = si.fields[i].type;
                if (ft != kErrorType && !m_out.types.isFlat(ft)) {
                    m_diags.error("E_SEMA_LAYOUT_INVALID", spanForField(i),
                                  "field '" + std::string(m_strings.view(si.fields[i].name)) + "' of type '"
                                      + m_out.types.format(ft, m_strings) + "' is not allowed in '@flat' struct '"
                                      + sname + "'");
                }
            }
        }

        if (si.layoutKind == StructLayoutKind::Packed) {
            for (size_t i = 0; i < si.fields.size(); ++i) {
                const TypeId ft = si.fields[i].type;
                if (ft != kErrorType && m_out.types.packedBitWidthOf(ft) == 0) {
                    hadFieldLayoutErr = true;
                    m_diags.error("E_SEMA_LAYOUT_INVALID", spanForField(i),
                                  "field '" + std::string(m_strings.view(si.fields[i].name)) + "' of type '"
                                      + m_out.types.format(ft, m_strings) + "' is not allowed in '@packed' struct '"
                                      + sname + "'");
                }
            }
        }

        if (si.layoutKind == StructLayoutKind::Std140 || si.layoutKind == StructLayoutKind::Std430) {
            const char* lkName = (si.layoutKind == StructLayoutKind::Std140) ? "std140" : "std430";
            for (size_t i = 0; i < si.fields.size(); ++i) {
                const TypeId ft = si.fields[i].type;
                if (ft == kErrorType) {
                    continue;
                }
                std::string reason;
                if (!m_out.types.isGpuLegalType(ft, si.layoutKind, &reason)) {
                    hadFieldLayoutErr = true;
                    m_diags.error("E_SEMA_LAYOUT_INVALID", spanForField(i),
                                  "field '" + std::string(m_strings.view(si.fields[i].name)) + "' of type '"
                                      + m_out.types.format(ft, m_strings) + "' is not allowed in '@layout(" + lkName
                                      + ")' struct '" + sname + "': " + reason);
                }
            }
        }

        if (si.isZeroPad || si.explicitAlign != 0 || si.hasAbiHash) {
            const StructLayout sl = m_out.types.structLayoutOf(tid);
            if (!sl.valid) {
                if (!hadFieldLayoutErr) {
                    m_diags.error("E_SEMA_LAYOUT_INVALID", fallbackSpan,
                                  "cannot compute fixed byte layout for struct '" + sname
                                      + "' required by '@zero_pad', '@align' or '@abi_hash'");
                }
            } else if (si.explicitAlign != 0 && si.explicitAlign < sl.naturalAlign) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", fallbackSpan,
                              "'@align(" + std::to_string(si.explicitAlign) + ")' on struct '" + sname
                                  + "' is less than its natural alignment " + std::to_string(sl.naturalAlign));
            }
        }
    }

    bool isPackedFieldProjection(NodeId expr) const
    {
        NodeId cur = expr;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::FieldExpr: {
                const NodeId base = m_ast.a[cur];
                if (base != kInvalidNode && base < m_out.nodeTypes.size()) {
                    const TypeId bt = m_out.nodeTypes[base];
                    if (m_out.types.kindOf(bt) == TypeKind::Struct
                        && m_out.types.structInfo(bt).layoutKind == StructLayoutKind::Packed) {
                        return true;
                    }
                }
                cur = base;
                break;
            }
            case NodeKind::TupleIndexExpr:
            case NodeKind::IndexExpr:
                cur = m_ast.a[cur];
                break;
            default:
                return false;
            }
        }
        return false;
    }

    bool isStridedStd140ArrayField(NodeId expr) const
    {
        if (expr == kInvalidNode || m_ast.kinds[expr] != NodeKind::FieldExpr) {
            return false;
        }
        const NodeId base = m_ast.a[expr];
        if (base == kInvalidNode || base >= m_out.nodeTypes.size()) {
            return false;
        }
        const TypeId bt = m_out.nodeTypes[base];
        if (m_out.types.kindOf(bt) != TypeKind::Struct
            || m_out.types.structInfo(bt).layoutKind != StructLayoutKind::Std140) {
            return false;
        }
        const auto& si = m_out.types.structInfo(bt);
        const StructLayout sl = m_out.types.structLayoutOf(bt);
        if (!sl.valid) {
            return false;
        }
        const SymId fname = m_ast.names[expr];
        for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
            if (si.fields[i].name == fname) {
                return sl.fields[i].isStridedStd140Array;
            }
        }
        return false;
    }

    bool checkDuplicateType(SymId name, Span sp)
    {
        if (curMod().typeByName.contains(name) || curMod().pendingAliases.contains(name)
            || curMod().genericTypes.contains(name) || curMod().capByName.contains(name)
            || curMod().capsetByName.contains(name) || lookupBuiltinCap(m_strings.view(name)) != kInvalidCap) {
            m_diags.error("E_SEMA_DUPLICATE_TYPE", sp, "duplicate type '" + std::string(m_strings.view(name)) + "'");
            return true;
        }
        return false;
    }

    bool evalConstGenericArg(NodeId argNode, uint64_t& valOut) const
    {
        if (argNode == kInvalidNode) {
            return false;
        }
        if (m_ast.kinds[argNode] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[argNode]) == TokenKind::IntLit) {
            return parseConstIntMagnitude(m_strings.view(m_ast.names[argNode]), valOut);
        }
        if ((m_ast.kinds[argNode] == NodeKind::TypePath && m_ast.b[argNode] == 0)
            || m_ast.kinds[argNode] == NodeKind::IdentExpr) {
            const SymId sym = m_ast.names[argNode];
            if (const auto it = m_constParamSubst.find(sym); it != m_constParamSubst.end()) {
                valOut = it->second;
                return true;
            }
            if (const auto cit = curMod().constByName.find(sym); cit != curMod().constByName.end()) {
                const auto& ci = m_out.consts[cit->second];
                if (ci.isSynthetic) {
                    if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
                        valOut = ci.foldedValue.unsignedVal;
                        return true;
                    }
                    if (ci.foldedValue.kind == ConstValue::Kind::Signed && ci.foldedValue.signedVal >= 0) {
                        valOut = static_cast<uint64_t>(ci.foldedValue.signedVal);
                        return true;
                    }
                    return false;
                }
                const NodeId init = m_ast.b[ci.declNode];
                if (init != kInvalidNode && m_ast.kinds[init] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[init]) == TokenKind::IntLit) {
                    return parseConstIntMagnitude(m_strings.view(m_ast.names[init]), valOut);
                }
            }
        }
        return false;
    }

    static bool isKnownBoundName(std::string_view b)
    {
        return b == "Plain" || b == "BitValid" || b == "ZeroValid" || b == "Affine" || b == "ArenaSafe" || b == "Flat"
            || b == "Send" || b == "Share";
    }

    void checkGenParamBounds(const GenericTemplate& tmpl, const std::vector<TypeId>& typeArgs, Span useSpan)
    {
        size_t ti = 0;
        for (const auto& gp : tmpl.params) {
            if (gp.isConst) {
                continue;
            }
            if (ti >= typeArgs.size()) {
                break;
            }
            const TypeId argTy = typeArgs[ti++];
            if (argTy == kErrorType) {
                continue;
            }
            if (gp.isLinear) {
                if (m_out.types.isView(argTy)) {
                    m_diags.error("E_SEMA_BOUND_VIOLATION", useSpan,
                                  "view type '" + m_out.types.format(argTy, m_strings)
                                      + "' cannot satisfy 'linear' generic parameter '"
                                      + std::string(m_strings.view(gp.name)) + "'");
                }
            } else if (!m_out.types.isAffine(argTy)) {
                m_diags.error("E_SEMA_BOUND_VIOLATION", useSpan,
                              "type '" + m_out.types.format(argTy, m_strings)
                                  + "' does not satisfy default 'Affine' bound (non-view, non-linear) for '"
                                  + std::string(m_strings.view(gp.name)) + "'");
            }
            for (SymId bSym : gp.bounds) {
                const std::string_view bName = m_strings.view(bSym);
                if (!isKnownBoundName(bName)) {
                    m_diags.error("E_SEMA_UNKNOWN_BOUND", gp.span,
                                  "unknown generic bound '" + std::string(bName) + "'");
                    continue;
                }
                if (!m_out.types.satisfiesBound(argTy, bName)) {
                    m_diags.error("E_SEMA_BOUND_VIOLATION", useSpan,
                                  "type '" + m_out.types.format(argTy, m_strings) + "' does not satisfy bound '"
                                      + std::string(bName) + "' for generic parameter '"
                                      + std::string(m_strings.view(gp.name)) + "'");
                }
            }
        }
    }

    bool resolveGenericArgList(const GenericTemplate& tmpl, uint32_t argStart, uint32_t argCount, Span useSpan,
                               std::vector<TypeId>& typeArgsOut, std::vector<uint64_t>& constArgsOut,
                               std::vector<GenericArgDisplay>& displayOut)
    {
        typeArgsOut.clear();
        constArgsOut.clear();
        displayOut.clear();
        if (argCount > tmpl.params.size()) {
            m_diags.error("E_SEMA_GENERIC_ARITY", useSpan,
                          "expected at most " + std::to_string(tmpl.params.size()) + " generic arguments, got "
                              + std::to_string(argCount));
            return false;
        }
        std::unordered_map<SymId, TypeId> resolvedTypeSubst;
        std::unordered_map<SymId, uint64_t> resolvedConstSubst;
        bool ok = true;
        for (size_t i = 0; i < tmpl.params.size(); ++i) {
            const auto& gp = tmpl.params[i];
            if (i < argCount) {
                const NodeId argNode = listItem(argStart, static_cast<uint32_t>(i));
                if (gp.isConst) {
                    uint64_t val = 0;
                    if (!evalConstGenericArg(argNode, val)) {
                        m_diags.error("E_SEMA_CONST_GENERIC_ARG", m_ast.spans[argNode],
                                      "const generic argument for '" + std::string(m_strings.view(gp.name))
                                          + "' must be a non-negative integer constant");
                        ok = false;
                    }
                    constArgsOut.push_back(val);
                    displayOut.push_back(GenericArgDisplay{true, kErrorType, val});
                    resolvedConstSubst[gp.name] = val;
                } else {
                    const TypeId ty = resolveType(argNode);
                    if (ty == kErrorType) {
                        ok = false;
                    }
                    typeArgsOut.push_back(ty);
                    displayOut.push_back(GenericArgDisplay{false, ty, 0});
                    resolvedTypeSubst[gp.name] = ty;
                }
            } else if (!gp.isConst && gp.constOrDefaultType != kInvalidNode) {
                const uint32_t prevMod = m_curMod;
                auto prevTypes = std::move(m_typeParamSubst);
                auto prevConsts = std::move(m_constParamSubst);
                m_curMod = tmpl.moduleId;
                m_typeParamSubst = resolvedTypeSubst;
                m_constParamSubst = resolvedConstSubst;
                const TypeId defTy = resolveType(gp.constOrDefaultType);
                m_curMod = prevMod;
                m_typeParamSubst = std::move(prevTypes);
                m_constParamSubst = std::move(prevConsts);
                typeArgsOut.push_back(defTy);
                displayOut.push_back(GenericArgDisplay{false, defTy, 0});
                resolvedTypeSubst[gp.name] = defTy;
            } else {
                m_diags.error("E_SEMA_GENERIC_ARITY", useSpan,
                              "missing generic argument for '" + std::string(m_strings.view(gp.name)) + "'");
                return false;
            }
        }
        checkGenParamBounds(tmpl, typeArgsOut, useSpan);
        return ok;
    }

    TypeId instantiateGenericType(const GenericTemplate& tmpl, const std::vector<TypeId>& typeArgs,
                                  const std::vector<uint64_t>& constArgs,
                                  const std::vector<GenericArgDisplay>& displayArgs, Span useSpan)
    {
        const InstKey key{tmpl.declNode, typeArgs, constArgs};
        if (m_resolvingGenericAliases.contains(key)) {
            m_diags.error("E_SEMA_CYCLIC_TYPE", useSpan,
                          "cyclic generic type alias '" + std::string(m_strings.view(m_ast.names[tmpl.declNode]))
                              + "'");
            return kErrorType;
        }
        if (const auto it = m_genericTypeInsts.find(key); it != m_genericTypeInsts.end()) {
            return it->second;
        }
        if (m_instDepth >= kMaxInstDepth) {
            m_diags.error("E_SEMA_GENERIC_RECURSION", useSpan,
                          "generic instantiation depth limit exceeded for '"
                              + std::string(m_strings.view(m_ast.names[tmpl.declNode])) + "'");
            return kErrorType;
        }

        std::unordered_map<SymId, TypeId> newTypeSubst;
        std::unordered_map<SymId, uint64_t> newConstSubst;
        size_t ti = 0;
        size_t ci = 0;
        for (const auto& gp : tmpl.params) {
            if (gp.isConst) {
                if (ci < constArgs.size()) {
                    newConstSubst[gp.name] = constArgs[ci++];
                }
            } else {
                if (ti < typeArgs.size()) {
                    newTypeSubst[gp.name] = typeArgs[ti++];
                }
            }
        }

        const uint32_t prevMod = m_curMod;
        auto prevTypes = std::move(m_typeParamSubst);
        auto prevConsts = std::move(m_constParamSubst);
        m_curMod = tmpl.moduleId;
        m_typeParamSubst = std::move(newTypeSubst);
        m_constParamSubst = std::move(newConstSubst);
        ++m_instDepth;

        TypeId result = kErrorType;
        const NodeId decl = tmpl.declNode;
        const SymId name = m_ast.names[decl];
        const NodeKind dk = m_ast.kinds[decl];

        if (dk == NodeKind::StructDecl) {
            StructInfo info;
            info.name = name;
            info.declNode = decl;
            info.moduleId = tmpl.moduleId;
            info.isPub = tmpl.isPub;
            info.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
            info.isView = (m_ast.flags[decl] & kFlagView) != 0;
            parseStructLayoutAttrs(decl, info, /*reportErrors=*/false);
            info.isGenericInst = true;
            info.genericArgs = displayArgs;
            result = m_out.types.addStruct(std::move(info));
            m_genericTypeInsts[key] = result;

            const uint32_t s = m_ast.a[decl];
            const uint32_t c = m_ast.b[decl];
            std::unordered_set<SymId> seen;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId item = listItem(s, i);
                if (m_ast.kinds[item] != NodeKind::FieldDecl) {
                    continue;
                }
                const SymId fname = m_ast.names[item];
                if (!seen.insert(fname).second) {
                    m_diags.error("E_SEMA_DUPLICATE_FIELD", m_ast.spans[item],
                                  "duplicate field '" + std::string(m_strings.view(fname)) + "'");
                    continue;
                }
                const TypeId fty = resolveType(m_ast.a[item]);
                if (!m_out.types.structInfo(result).isView && fty != kErrorType && containsNonEscapingView(fty)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", useSpan,
                                  "owning struct '" + m_out.types.format(result, m_strings)
                                      + "' cannot contain non-escaping closure or CStr field '"
                                      + std::string(m_strings.view(fname)) + "'");
                }
                if (!m_out.types.structInfo(result).isLinear && fty != kErrorType && m_out.types.isLinear(fty)) {
                    m_diags.error("E_SEMA_LINEAR_FIELD", useSpan,
                                  "struct '" + m_out.types.format(result, m_strings) + "' has linear field '"
                                      + std::string(m_strings.view(fname)) + "' and must be declared `linear struct`");
                }
                m_out.types.structInfo(result).fields.push_back(FieldInfo{fname, fty, false});
            }
            validateStructLayout(result, useSpan, /*useFieldSpans=*/false);
        } else if (dk == NodeKind::EnumDecl) {
            EnumInfo info;
            info.name = name;
            info.declNode = decl;
            info.moduleId = tmpl.moduleId;
            info.isPub = tmpl.isPub;
            info.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
            info.isFlat = hasAttr(decl, "flat");
            info.isGenericInst = true;
            info.genericArgs = displayArgs;
            result = m_out.types.addEnum(std::move(info));
            m_genericTypeInsts[key] = result;

            const uint32_t s = m_ast.a[decl];
            const uint32_t c = m_ast.b[decl];
            std::unordered_set<SymId> seen;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId item = listItem(s, i);
                if (m_ast.kinds[item] != NodeKind::Variant) {
                    continue;
                }
                const SymId vname = m_ast.names[item];
                if (!seen.insert(vname).second) {
                    m_diags.error("E_SEMA_DUPLICATE_VARIANT", m_ast.spans[item],
                                  "duplicate variant '" + std::string(m_strings.view(vname)) + "'");
                    continue;
                }
                VariantInfo vi;
                vi.name = vname;
                const uint32_t ps = m_ast.a[item];
                const uint32_t pc = m_ast.b[item];
                for (uint32_t j = 0; j < pc; ++j) {
                    const TypeId pty = resolveType(listItem(ps, j));
                    if (pty != kErrorType && containsNonEscapingView(pty)) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", useSpan,
                                      "enum '" + m_out.types.format(result, m_strings)
                                          + "' cannot contain non-escaping closure or CStr payload in variant '"
                                          + std::string(m_strings.view(vname)) + "'");
                    }
                    if (!m_out.types.enumInfo(result).isLinear && pty != kErrorType && m_out.types.isLinear(pty)) {
                        m_diags.error("E_SEMA_LINEAR_FIELD", useSpan,
                                      "enum '" + m_out.types.format(result, m_strings)
                                          + "' has linear payload in variant '" + std::string(m_strings.view(vname))
                                          + "' and must be declared `linear enum`");
                    }
                    vi.payloads.push_back(pty);
                }
                m_out.types.enumInfo(result).variants.push_back(std::move(vi));
            }
        } else if (dk == NodeKind::TypeDecl) {
            if ((m_ast.flags[decl] & kFlagDistinct) != 0) {
                DistinctInfo info;
                info.name = name;
                info.declNode = decl;
                info.moduleId = tmpl.moduleId;
                info.isPub = tmpl.isPub;
                info.isGenericInst = true;
                info.genericArgs = displayArgs;
                result = m_out.types.addDistinct(std::move(info));
                m_genericTypeInsts[key] = result;
                const TypeId und = resolveType(m_ast.c[decl]);
                if (und != kErrorType && containsNonEscapingView(und)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", useSpan,
                                  "distinct type cannot wrap non-escaping closure or CStr type '"
                                      + m_out.types.format(und, m_strings) + "'");
                }
                m_out.types.distinctInfo(result).underlying = und;
            } else {
                m_resolvingGenericAliases.insert(key);
                result = resolveType(m_ast.c[decl]);
                m_resolvingGenericAliases.erase(key);
                m_genericTypeInsts[key] = result;
            }
        }

        --m_instDepth;
        m_curMod = prevMod;
        m_typeParamSubst = std::move(prevTypes);
        m_constParamSubst = std::move(prevConsts);
        return result;
    }

    uint32_t instantiateGenericFn(const GenericTemplate& tmpl, const std::vector<TypeId>& typeArgs,
                                  const std::vector<uint64_t>& constArgs, Span useSpan)
    {
        const InstKey key{tmpl.declNode, typeArgs, constArgs};
        if (const auto it = m_genericFnInsts.find(key); it != m_genericFnInsts.end()) {
            return it->second;
        }
        if (m_instDepth >= kMaxInstDepth || m_genericFnInsts.size() >= kMaxGenericFnInsts) {
            m_diags.error("E_SEMA_GENERIC_RECURSION", useSpan,
                          "generic function instantiation depth limit exceeded for '"
                              + std::string(m_strings.view(m_ast.names[tmpl.declNode])) + "'");
            return std::numeric_limits<uint32_t>::max();
        }

        std::unordered_map<SymId, TypeId> newTypeSubst;
        std::unordered_map<SymId, uint64_t> newConstSubst;
        size_t ti = 0;
        size_t ci = 0;
        for (const auto& gp : tmpl.params) {
            if (gp.isConst) {
                if (ci < constArgs.size()) {
                    newConstSubst[gp.name] = constArgs[ci++];
                }
            } else {
                if (ti < typeArgs.size()) {
                    newTypeSubst[gp.name] = typeArgs[ti++];
                }
            }
        }

        const NodeId clonedDecl = cloneSubtree(m_ast, tmpl.declNode);
        ensureNodeCapacity();

        const uint32_t prevMod = m_curMod;
        auto prevTypes = std::move(m_typeParamSubst);
        auto prevConsts = std::move(m_constParamSubst);
        m_curMod = tmpl.moduleId;
        m_typeParamSubst = newTypeSubst;
        m_constParamSubst = newConstSubst;
        ++m_instDepth;

        FnDeclInfo fn;
        fn.name = m_ast.names[clonedDecl];
        fn.declNode = clonedDecl;
        fn.moduleId = tmpl.moduleId;
        fn.isPub = tmpl.isPub;
        fn.hasBody = m_ast.d[clonedDecl] != kInvalidNode;
        fn.isGenericInst = true;
        fn.returnType = (m_ast.c[clonedDecl] != kInvalidNode) ? resolveType(m_ast.c[clonedDecl]) : kUnitType;
        if (fn.returnType != kErrorType && containsNonEscapingView(fn.returnType)) {
            m_diags.error("E_SEMA_VIEW_ESCAPE", useSpan,
                          "function '" + std::string(m_strings.view(fn.name))
                              + "' cannot return non-escaping closure or CStr type '"
                              + m_out.types.format(fn.returnType, m_strings) + "'");
        }

        const uint32_t s = m_ast.a[clonedDecl];
        const uint32_t c = m_ast.b[clonedDecl];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (m_ast.kinds[item] != NodeKind::Param) {
                continue;
            }
            FnParamInfo pi;
            pi.name = m_ast.names[item];
            pi.type = resolveType(m_ast.a[item]);
            const uint32_t pf = m_ast.flags[item];
            if ((pf & kFlagInout) != 0) {
                pi.mode = ParamMode::Inout;
            } else if ((pf & kFlagMove) != 0) {
                pi.mode = ParamMode::Move;
            } else if ((pf & kFlagIn) != 0) {
                pi.mode = ParamMode::InBorrow;
            } else {
                pi.mode = ParamMode::In;
            }
            if (pi.mode == ParamMode::Inout && pi.type != kErrorType && containsScopeOrTask(pi.type)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[item],
                              "parameter '" + std::string(m_strings.view(pi.name))
                                  + "' cannot pass 'ScopeHandle' or 'Task' by 'inout'");
            }
            setNode(item, pi.type);
            fn.params.push_back(pi);
        }
        resolveFnEffects(clonedDecl, fn.needsCaps, fn.failTypes, fn.errorType);

        --m_instDepth;
        m_curMod = prevMod;
        m_typeParamSubst = std::move(prevTypes);
        m_constParamSubst = std::move(prevConsts);

        const auto fnIdx = static_cast<uint32_t>(m_out.fns.size());
        const TypeId retTy = fn.returnType;
        m_out.fns.push_back(std::move(fn));
        setNode(clonedDecl, retTy, TargetKind::Fn, fnIdx);
        m_genericFnInsts[key] = fnIdx;
        if (m_out.fns[fnIdx].hasBody) {
            m_pendingGenericFnBodies.push_back(PendingGenericFn{fnIdx, tmpl.moduleId, m_instDepth + 1,
                                                                std::move(newTypeSubst), std::move(newConstSubst)});
        }
        return fnIdx;
    }

    void unifyPatternType(NodeId patNode, TypeId actualTy, const GenericTemplate& tmpl,
                          std::unordered_map<SymId, TypeId>& inferredTypes,
                          std::unordered_map<SymId, uint64_t>& inferredConsts) const
    {
        if (patNode == kInvalidNode || actualTy == kErrorType || actualTy == kNeverType) {
            return;
        }
        auto isTypeParam = [&](SymId sym) {
            for (const auto& gp : tmpl.params) {
                if (!gp.isConst && gp.name == sym) {
                    return true;
                }
            }
            return false;
        };
        auto isConstParam = [&](SymId sym) {
            for (const auto& gp : tmpl.params) {
                if (gp.isConst && gp.name == sym) {
                    return true;
                }
            }
            return false;
        };

        switch (m_ast.kinds[patNode]) {
        case NodeKind::TypePath: {
            const SymId sym = m_ast.names[patNode];
            const uint32_t ac = m_ast.b[patNode];
            if (ac == 0 && isTypeParam(sym)) {
                if (!inferredTypes.contains(sym)) {
                    inferredTypes[sym] = actualTy;
                }
                return;
            }
            const std::string_view name = m_strings.view(sym);
            if (name == "Option" && ac == 1 && m_out.types.kindOf(actualTy) == TypeKind::Option) {
                unifyPatternType(listItem(m_ast.a[patNode], 0), m_out.types.optionInfo(actualTy).inner, tmpl,
                                 inferredTypes, inferredConsts);
                return;
            }
            if (name == "vec" && ac == 2 && m_out.types.kindOf(actualTy) == TypeKind::SimdVec) {
                const auto& sv = m_out.types.simdVecInfo(actualTy);
                unifyPatternType(listItem(m_ast.a[patNode], 0), sv.elem, tmpl, inferredTypes, inferredConsts);
                const NodeId lanesPat = listItem(m_ast.a[patNode], 1);
                if (lanesPat != kInvalidNode
                    && (m_ast.kinds[lanesPat] == NodeKind::TypePath || m_ast.kinds[lanesPat] == NodeKind::IdentExpr)
                    && isConstParam(m_ast.names[lanesPat]) && !inferredConsts.contains(m_ast.names[lanesPat])) {
                    inferredConsts[m_ast.names[lanesPat]] = sv.lanes;
                }
                return;
            }
            if (ac > 0) {
                const std::vector<GenericArgDisplay>* actualArgs = nullptr;
                if (m_out.types.kindOf(actualTy) == TypeKind::Struct) {
                    actualArgs = &m_out.types.structInfo(actualTy).genericArgs;
                } else if (m_out.types.kindOf(actualTy) == TypeKind::Enum) {
                    actualArgs = &m_out.types.enumInfo(actualTy).genericArgs;
                } else if (m_out.types.kindOf(actualTy) == TypeKind::Distinct) {
                    actualArgs = &m_out.types.distinctInfo(actualTy).genericArgs;
                }
                if (actualArgs && actualArgs->size() == ac) {
                    for (uint32_t i = 0; i < ac; ++i) {
                        const NodeId argPat = listItem(m_ast.a[patNode], i);
                        if ((*actualArgs)[i].isConst) {
                            if (argPat != kInvalidNode
                                && (m_ast.kinds[argPat] == NodeKind::TypePath
                                    || m_ast.kinds[argPat] == NodeKind::IdentExpr)
                                && isConstParam(m_ast.names[argPat]) && !inferredConsts.contains(m_ast.names[argPat])) {
                                inferredConsts[m_ast.names[argPat]] = (*actualArgs)[i].constVal;
                            }
                        } else {
                            unifyPatternType(argPat, (*actualArgs)[i].typeVal, tmpl, inferredTypes, inferredConsts);
                        }
                    }
                }
            }
            break;
        }
        case NodeKind::TypeTuple:
            if (m_out.types.kindOf(actualTy) == TypeKind::Tuple) {
                const auto& elems = m_out.types.tupleInfo(actualTy).elems;
                const uint32_t n = std::min(m_ast.b[patNode], static_cast<uint32_t>(elems.size()));
                for (uint32_t i = 0; i < n; ++i) {
                    unifyPatternType(listItem(m_ast.a[patNode], i), elems[i], tmpl, inferredTypes, inferredConsts);
                }
            }
            break;
        case NodeKind::TypeArray:
            if (m_out.types.kindOf(actualTy) == TypeKind::Array) {
                const auto& ai = m_out.types.arrayInfo(actualTy);
                unifyPatternType(m_ast.a[patNode], ai.elem, tmpl, inferredTypes, inferredConsts);
                const NodeId lenNode = m_ast.b[patNode];
                if (lenNode != kInvalidNode
                    && (m_ast.kinds[lenNode] == NodeKind::IdentExpr || m_ast.kinds[lenNode] == NodeKind::TypePath)
                    && isConstParam(m_ast.names[lenNode]) && !inferredConsts.contains(m_ast.names[lenNode])) {
                    inferredConsts[m_ast.names[lenNode]] = ai.length;
                }
            }
            break;
        case NodeKind::TypeView:
            if ((m_ast.flags[patNode] & kFlagSlice) != 0 && m_out.types.kindOf(actualTy) == TypeKind::ViewSlice) {
                unifyPatternType(m_ast.a[patNode], m_out.types.viewSliceInfo(actualTy).elem, tmpl, inferredTypes,
                                 inferredConsts);
            } else {
                unifyPatternType(m_ast.a[patNode], actualTy, tmpl, inferredTypes, inferredConsts);
            }
            break;
        case NodeKind::TypeFn:
            if (m_out.types.kindOf(actualTy) == TypeKind::FnType) {
                const auto& fti = m_out.types.fnTypeInfo(actualTy);
                const uint32_t ps = m_ast.a[patNode];
                const uint32_t pc = m_ast.b[patNode];
                size_t pi = 0;
                std::vector<NodeId> failNodes;
                for (uint32_t i = 0; i < pc; ++i) {
                    const NodeId item = listItem(ps, i);
                    if (item == kInvalidNode) {
                        continue;
                    }
                    if (m_ast.kinds[item] == NodeKind::Param) {
                        if (pi < fti.paramTypes.size()) {
                            unifyPatternType(m_ast.a[item], fti.paramTypes[pi], tmpl, inferredTypes, inferredConsts);
                        }
                        ++pi;
                    } else if (m_ast.kinds[item] == NodeKind::FailsItem) {
                        failNodes.push_back(m_ast.a[item]);
                    }
                }
                if (m_ast.c[patNode] != kInvalidNode) {
                    unifyPatternType(m_ast.c[patNode], fti.retType, tmpl, inferredTypes, inferredConsts);
                }
                if (fti.errorType != kErrorType && !failNodes.empty()) {
                    if (failNodes.size() == 1) {
                        unifyPatternType(failNodes[0], fti.errorType, tmpl, inferredTypes, inferredConsts);
                    } else if (m_out.types.kindOf(fti.errorType) == TypeKind::ErrorUnion) {
                        const auto& variants = m_out.types.errorUnionInfo(fti.errorType).variants;
                        if (variants.size() == failNodes.size()) {
                            for (size_t j = 0; j < failNodes.size(); ++j) {
                                unifyPatternType(failNodes[j], variants[j], tmpl, inferredTypes, inferredConsts);
                            }
                        }
                    }
                }
            }
            break;
        default:
            break;
        }
    }

    const GenericTemplate* lookupGenericTypeTemplate(uint32_t modId, std::string_view typeName, Span useSpan,
                                                     bool reportMissing)
    {
        auto& env = m_modules[modId];
        const auto sit = env.genericTypeSymByStr.find(typeName);
        if (sit == env.genericTypeSymByStr.end()) {
            if (reportMissing) {
                m_diags.error("E_SEMA_UNKNOWN_TYPE", useSpan,
                              "module '" + env.pathStr + "' has no generic type '" + std::string(typeName) + "'");
            }
            return nullptr;
        }
        const auto& tmpl = env.genericTypes.at(sit->second);
        if (modId != m_curMod && !tmpl.isPub) {
            m_diags.error("E_SEMA_PRIVATE_ITEM", useSpan,
                          "type '" + std::string(typeName) + "' in module '" + env.pathStr + "' is private",
                          "mark the declaration `pub` to export it");
        }
        return &tmpl;
    }

    TypeId resolveAliasInModule(uint32_t modId, SymId name)
    {
        auto& env = m_modules[modId];
        if (const auto it = env.typeByName.find(name); it != env.typeByName.end()) {
            return it->second;
        }
        const auto pit = env.pendingAliases.find(name);
        if (pit == env.pendingAliases.end()) {
            return kErrorType;
        }
        const NodeId decl = pit->second;
        if (!env.resolvingAliases.insert(name).second) {
            m_diags.error("E_SEMA_CYCLIC_TYPE", m_ast.spans[decl],
                          "cyclic type alias '" + std::string(m_strings.view(name)) + "'");
            registerModuleType(modId, name, kErrorType, env.typeIsPub[name]);
            return kErrorType;
        }
        const uint32_t prevMod = m_curMod;
        m_curMod = modId;
        const TypeId target = resolveType(m_ast.c[decl]);
        m_curMod = prevMod;
        env.resolvingAliases.erase(name);
        registerModuleType(modId, name, target, env.typeIsPub[name]);
        setNode(decl, target, TargetKind::TypeName, target);
        return target;
    }

    TypeId lookupImportedType(uint32_t targetModId, std::string_view typeName, Span useSpan)
    {
        auto& targetEnv = m_modules[targetModId];
        SymId sym = kInvalidSym;
        if (const auto sit = targetEnv.typeSymByStr.find(typeName); sit != targetEnv.typeSymByStr.end()) {
            sym = sit->second;
        } else if (const auto pit = targetEnv.pendingAliasByStr.find(typeName);
                   pit != targetEnv.pendingAliasByStr.end()) {
            sym = pit->second;
            (void)resolveAliasInModule(targetModId, sym);
        }
        if (sym == kInvalidSym) {
            m_diags.error("E_SEMA_UNKNOWN_TYPE", useSpan,
                          "module '" + targetEnv.pathStr + "' has no type '" + std::string(typeName) + "'");
            return kErrorType;
        }
        if (targetModId != m_curMod && !targetEnv.typeIsPub[sym]) {
            m_diags.error("E_SEMA_PRIVATE_ITEM", useSpan,
                          "type '" + std::string(typeName) + "' in module '" + targetEnv.pathStr + "' is private",
                          "mark the declaration `pub` to export it");
        }
        return targetEnv.typeByName[sym];
    }

    void checkTypeCycles(uint32_t minTypeId)
    {
        // 0 = unvisited, 1 = visiting, 2 = done
        std::vector<uint8_t> color(m_out.types.count(), 0);
        // Mark types already checked in earlier pass as done if starting an incremental pass?
        // Only skip starting roots < minTypeId; cycles among new types are still traced cleanly.
        auto dfs = [&](auto&& self, TypeId tid, Span originSpan) -> bool {
            if (tid == kErrorType || tid >= color.size()) {
                return false;
            }
            if (color[tid] == 2) {
                return false;
            }
            if (color[tid] == 1) {
                m_diags.error("E_SEMA_CYCLIC_TYPE", originSpan,
                              "recursive value type '" + m_out.types.format(tid, m_strings) + "' has infinite size",
                              "store recursive links as `Id[T]` handles inside a `table`");
                return true;
            }
            color[tid] = 1;
            switch (m_out.types.kindOf(tid)) {
            case TypeKind::Struct: {
                const auto& s = m_out.types.structInfo(tid);
                const Span sp = (s.declNode != kInvalidNode) ? m_ast.spans[s.declNode] : originSpan;
                for (const auto& f : s.fields) {
                    if (self(self, f.type, sp)) {
                        color[tid] = 2;
                        return true;
                    }
                }
                break;
            }
            case TypeKind::Enum: {
                const auto& e = m_out.types.enumInfo(tid);
                const Span sp = (e.declNode != kInvalidNode) ? m_ast.spans[e.declNode] : originSpan;
                for (const auto& v : e.variants) {
                    for (TypeId pt : v.payloads) {
                        if (self(self, pt, sp)) {
                            color[tid] = 2;
                            return true;
                        }
                    }
                }
                break;
            }
            case TypeKind::Table: {
                const auto& t = m_out.types.tableInfo(tid);
                const Span sp = (t.declNode != kInvalidNode) ? m_ast.spans[t.declNode] : originSpan;
                for (const auto& c : t.cols) {
                    if (self(self, c.type, sp)) {
                        color[tid] = 2;
                        return true;
                    }
                }
                break;
            }
            case TypeKind::TableRow:
                if (self(self, m_out.types.tableRowTarget(tid), originSpan)) {
                    color[tid] = 2;
                    return true;
                }
                break;
            case TypeKind::Tuple:
                for (TypeId elem : m_out.types.tupleInfo(tid).elems) {
                    if (self(self, elem, originSpan)) {
                        color[tid] = 2;
                        return true;
                    }
                }
                break;
            case TypeKind::Array:
                if (self(self, m_out.types.arrayInfo(tid).elem, originSpan)) {
                    color[tid] = 2;
                    return true;
                }
                break;
            case TypeKind::Option:
                if (self(self, m_out.types.optionInfo(tid).inner, originSpan)) {
                    color[tid] = 2;
                    return true;
                }
                break;
            case TypeKind::Distinct: {
                const auto& d = m_out.types.distinctInfo(tid);
                const Span sp = (d.declNode != kInvalidNode) ? m_ast.spans[d.declNode] : originSpan;
                if (self(self, d.underlying, sp)) {
                    color[tid] = 2;
                    return true;
                }
                break;
            }
            default:
                break;
            }
            color[tid] = 2;
            return false;
        };

        for (TypeId tid : m_out.types.allStructTypes()) {
            if (tid < minTypeId) {
                continue;
            }
            const NodeId dn = m_out.types.structInfo(tid).declNode;
            (void)dfs(dfs, tid, dn != kInvalidNode ? m_ast.spans[dn] : Span{});
        }
        for (TypeId tid : m_out.types.allEnumTypes()) {
            if (tid < minTypeId) {
                continue;
            }
            const NodeId dn = m_out.types.enumInfo(tid).declNode;
            (void)dfs(dfs, tid, dn != kInvalidNode ? m_ast.spans[dn] : Span{});
        }
        for (TypeId tid : m_out.types.allTableTypes()) {
            if (tid < minTypeId) {
                continue;
            }
            const NodeId dn = m_out.types.tableInfo(tid).declNode;
            (void)dfs(dfs, tid, dn != kInvalidNode ? m_ast.spans[dn] : Span{});
        }
        for (TypeId tid : m_out.types.allDistinctTypes()) {
            if (tid < minTypeId) {
                continue;
            }
            const NodeId dn = m_out.types.distinctInfo(tid).declNode;
            (void)dfs(dfs, tid, dn != kInvalidNode ? m_ast.spans[dn] : Span{});
        }
    }

    uint32_t intBitWidth(TypeId ty) const
    {
        switch (m_out.types.kindOf(ty)) {
        case TypeKind::I8:
        case TypeKind::U8:
            return 8;
        case TypeKind::I16:
        case TypeKind::U16:
            return 16;
        case TypeKind::I32:
        case TypeKind::U32:
            return 32;
        case TypeKind::I64:
        case TypeKind::U64:
            return 64;
        case TypeKind::ISize:
        case TypeKind::USize:
            return static_cast<uint32_t>(sizeof(size_t) * 8U);
        case TypeKind::BitUInt:
            return m_out.types.bitUIntBits(ty);
        default:
            return 64;
        }
    }

    static uint64_t maskForBits(uint32_t bits)
    {
        if (bits >= 64U) {
            return ~0ULL;
        }
        return (1ULL << bits) - 1ULL;
    }

    static int64_t signExtendBits(uint64_t u, uint32_t bits)
    {
        if (bits >= 64U) {
            return static_cast<int64_t>(u);
        }
        const uint64_t signBit = 1ULL << (bits - 1U);
        const uint64_t masked = u & maskForBits(bits);
        if ((masked & signBit) != 0ULL) {
            return static_cast<int64_t>(masked | ~maskForBits(bits));
        }
        return static_cast<int64_t>(masked);
    }

    static bool signedRangeForBits(uint32_t bits, int64_t& minOut, int64_t& maxOut)
    {
        if (bits == 8U) {
            minOut = -128;
            maxOut = 127;
            return true;
        }
        if (bits == 16U) {
            minOut = -32768;
            maxOut = 32767;
            return true;
        }
        if (bits == 32U) {
            minOut = -2147483648LL;
            maxOut = 2147483647LL;
            return true;
        }
        if (bits == 64U) {
            minOut = std::numeric_limits<int64_t>::min();
            maxOut = std::numeric_limits<int64_t>::max();
            return true;
        }
        return false;
    }

    bool makeZeroedConstValue(TypeId ty, ConstValue& out) const
    {
        out = ConstValue{};
        if (ty == kErrorType || ty == kNeverType) {
            return false;
        }
        switch (m_out.types.kindOf(ty)) {
        case TypeKind::Bool:
            out.kind = ConstValue::Kind::Bool;
            out.boolVal = false;
            return true;
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::I64:
        case TypeKind::ISize:
        case TypeKind::I16Le:
        case TypeKind::I32Le:
        case TypeKind::I64Le:
        case TypeKind::I16Be:
        case TypeKind::I32Be:
        case TypeKind::I64Be:
            out.kind = ConstValue::Kind::Signed;
            out.signedVal = 0;
            return true;
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
        case TypeKind::U64:
        case TypeKind::USize:
        case TypeKind::BitUInt:
        case TypeKind::U16Le:
        case TypeKind::U32Le:
        case TypeKind::U64Le:
        case TypeKind::U16Be:
        case TypeKind::U32Be:
        case TypeKind::U64Be:
            out.kind = ConstValue::Kind::Unsigned;
            out.unsignedVal = 0;
            return true;
        case TypeKind::F32:
        case TypeKind::F64:
            out.kind = ConstValue::Kind::Float;
            out.floatVal = 0.0;
            return true;
        case TypeKind::Id:
            out.kind = ConstValue::Kind::IdNull;
            return true;
        case TypeKind::Option:
            out.kind = ConstValue::Kind::Option;
            out.boolVal = false;
            return true;
        case TypeKind::Distinct: {
            ConstValue inner;
            if (!makeZeroedConstValue(m_out.types.distinctInfo(ty).underlying, inner)) {
                return false;
            }
            out.kind = ConstValue::Kind::Distinct;
            out.elements.push_back(std::move(inner));
            return true;
        }
        case TypeKind::Unit:
            out.kind = ConstValue::Kind::Zeroed;
            return true;
        case TypeKind::Array: {
            const auto& ai = m_out.types.arrayInfo(ty);
            if (!m_out.types.isZeroValid(ai.elem)) {
                return false;
            }
            out.kind = ConstValue::Kind::Zeroed;
            return true;
        }
        case TypeKind::Tuple: {
            const auto& ti = m_out.types.tupleInfo(ty);
            if (!m_out.types.isZeroValid(ty)) {
                return false;
            }
            out.kind = ConstValue::Kind::Tuple;
            out.elements.reserve(ti.elems.size());
            for (TypeId et : ti.elems) {
                ConstValue elem;
                if (!makeZeroedConstValue(et, elem)) {
                    return false;
                }
                out.elements.push_back(std::move(elem));
            }
            return true;
        }
        case TypeKind::Struct: {
            const auto& si = m_out.types.structInfo(ty);
            if (!m_out.types.isZeroValid(ty)) {
                return false;
            }
            if (si.isUnion || si.layoutKind == StructLayoutKind::Packed) {
                out.kind = ConstValue::Kind::Zeroed;
                return true;
            }
            out.kind = ConstValue::Kind::Zeroed;
            return true;
        }
        case TypeKind::Enum: {
            const auto& ei = m_out.types.enumInfo(ty);
            if (ei.isOpenExternC) {
                out.kind = ConstValue::Kind::Zeroed;
                return true;
            }
            return false;
        }
        default:
            return false;
        }
    }

    bool evalConstValue(NodeId id, ConstValue& out, std::unordered_set<uint32_t>& visiting) const
    {
        out = ConstValue{};
        if (id == kInvalidNode || id >= m_out.nodeTypes.size()) {
            return false;
        }
        const TypeId ty = m_out.nodeTypes[id];
        if (ty == kErrorType || ty == kNeverType) {
            return false;
        }

        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr: {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            if (tk == TokenKind::KwTrue || tk == TokenKind::KwFalse) {
                out.kind = ConstValue::Kind::Bool;
                out.boolVal = (tk == TokenKind::KwTrue);
                return true;
            }
            if (tk == TokenKind::ByteLit) {
                uint8_t bv = 0;
                if (decodeByteLit(m_strings.view(m_ast.names[id]), bv)) {
                    out.kind = ConstValue::Kind::Unsigned;
                    out.unsignedVal = bv;
                    return true;
                }
                return false;
            }
            if (tk == TokenKind::IntLit) {
                uint64_t mag = 0;
                if (!parseConstIntMagnitude(m_strings.view(m_ast.names[id]), mag)) {
                    return false;
                }
                if (m_out.types.isSignedInt(ty)) {
                    if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                        return false;
                    }
                    out.kind = ConstValue::Kind::Signed;
                    out.signedVal = static_cast<int64_t>(mag);
                    return true;
                }
                if (m_out.types.isUnsignedInt(ty) || m_out.types.isBitUInt(ty)) {
                    out.kind = ConstValue::Kind::Unsigned;
                    out.unsignedVal = mag & maskForBits(intBitWidth(ty));
                    return true;
                }
            }
            if (tk == TokenKind::FloatLit) {
                double fv = 0.0;
                if (!parseConstFloat(m_strings.view(m_ast.names[id]), fv)) {
                    return false;
                }
                out.kind = ConstValue::Kind::Float;
                out.floatVal = (ty == kF32Type) ? static_cast<double>(static_cast<float>(fv)) : fv;
                return true;
            }
            if (tk == TokenKind::StringLit) {
                std::string s;
                if (!unquoteStringLit(m_strings.view(m_ast.names[id]), s)) {
                    return false;
                }
                out.kind = ConstValue::Kind::Str;
                out.strVal = std::move(s);
                return true;
            }
            return false;
        }
        case NodeKind::DotVariantExpr: {
            const TargetKind tk = m_out.nodeTargetKinds[id];
            if (tk == TargetKind::OptionNone) {
                out.kind = ConstValue::Kind::Option;
                out.boolVal = false;
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                out.kind = ConstValue::Kind::Enum;
                out.unsignedVal = m_out.nodeTargets[id];
                return true;
            }
            return false;
        }
        case NodeKind::IdentExpr:
        case NodeKind::FieldExpr: {
            const TargetKind tk = m_out.nodeTargetKinds[id];
            if (tk == TargetKind::ConstParam) {
                out.kind = ConstValue::Kind::Unsigned;
                out.unsignedVal = m_out.constParamValues[m_out.nodeTargets[id]];
                return true;
            }
            if (tk == TargetKind::IdNull) {
                out.kind = ConstValue::Kind::IdNull;
                return true;
            }
            if (tk == TargetKind::OptionNone) {
                out.kind = ConstValue::Kind::Option;
                out.boolVal = false;
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                out.kind = ConstValue::Kind::Enum;
                out.unsignedVal = m_out.nodeTargets[id];
                return true;
            }
            if (tk == TargetKind::Const) {
                const uint32_t cid = m_out.nodeTargets[id];
                const auto& ci = m_out.consts[cid];
                if (ci.foldedValue.kind != ConstValue::Kind::Invalid) {
                    out = ci.foldedValue;
                    return true;
                }
                if (ci.isSynthetic) {
                    if (ci.type == kStrType || ci.type == kCStrType) {
                        out.kind = ConstValue::Kind::Str;
                        out.strVal = ci.stringVal;
                        return true;
                    }
                    return false;
                }
                if (!visiting.insert(cid).second) {
                    return false;
                }
                const bool ok = evalConstValue(m_ast.b[ci.declNode], out, visiting);
                visiting.erase(cid);
                return ok;
            }
            if (m_ast.kinds[id] == NodeKind::FieldExpr) {
                const NodeId base = m_ast.a[id];
                const TypeId bt = m_out.nodeTypes[base];
                if (m_out.types.kindOf(bt) == TypeKind::Struct) {
                    ConstValue bv;
                    if (!evalConstValue(base, bv, visiting)) {
                        return false;
                    }
                    const auto& si = m_out.types.structInfo(bt);
                    const SymId fieldSym = m_ast.names[id];
                    if (bv.kind == ConstValue::Kind::Zeroed) {
                        for (const auto& f : si.fields) {
                            if (f.name == fieldSym) {
                                return makeZeroedConstValue(f.type, out);
                            }
                        }
                        return false;
                    }
                    if (bv.kind != ConstValue::Kind::Struct) {
                        return false;
                    }
                    for (size_t fi = 0; fi < si.fields.size() && fi < bv.elements.size(); ++fi) {
                        if (si.fields[fi].name == fieldSym) {
                            out = bv.elements[fi];
                            return true;
                        }
                    }
                }
            }
            return false;
        }
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            uint64_t tidx = 0;
            if (!parseDecimalU64(m_strings.view(m_ast.names[id]), tidx)) {
                return false;
            }
            ConstValue bv;
            if (!evalConstValue(base, bv, visiting)) {
                return false;
            }
            if (bv.kind == ConstValue::Kind::Zeroed && m_out.types.kindOf(m_out.nodeTypes[base]) == TypeKind::Tuple) {
                const auto& elems = m_out.types.tupleInfo(m_out.nodeTypes[base]).elems;
                if (tidx < elems.size()) {
                    return makeZeroedConstValue(elems[static_cast<size_t>(tidx)], out);
                }
                return false;
            }
            if (bv.kind != ConstValue::Kind::Tuple || tidx >= bv.elements.size()) {
                return false;
            }
            out = bv.elements[static_cast<size_t>(tidx)];
            return true;
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            ConstValue bv;
            ConstValue iv;
            if (!evalConstValue(base, bv, visiting) || !evalConstValue(idxNode, iv, visiting)) {
                return false;
            }
            uint64_t idx = 0;
            if (iv.kind == ConstValue::Kind::Unsigned) {
                idx = iv.unsignedVal;
            } else if (iv.kind == ConstValue::Kind::Signed && iv.signedVal >= 0) {
                idx = static_cast<uint64_t>(iv.signedVal);
            } else {
                return false;
            }
            if (bv.kind == ConstValue::Kind::Zeroed && m_out.types.kindOf(m_out.nodeTypes[base]) == TypeKind::Array) {
                const auto& ai = m_out.types.arrayInfo(m_out.nodeTypes[base]);
                if (idx < ai.length) {
                    return makeZeroedConstValue(ai.elem, out);
                }
                return false;
            }
            if (bv.kind == ConstValue::Kind::Array && idx < bv.elements.size()) {
                out = bv.elements[static_cast<size_t>(idx)];
                return true;
            }
            return false;
        }
        case NodeKind::ArrayExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            out.kind = ConstValue::Kind::Array;
            out.elements.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                ConstValue ev;
                if (!evalConstValue(listItem(s, i), ev, visiting)) {
                    return false;
                }
                out.elements.push_back(std::move(ev));
            }
            return true;
        }
        case NodeKind::TupleExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            out.kind = ConstValue::Kind::Tuple;
            out.elements.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                ConstValue ev;
                if (!evalConstValue(listItem(s, i), ev, visiting)) {
                    return false;
                }
                out.elements.push_back(std::move(ev));
            }
            return true;
        }
        case NodeKind::StructLitExpr: {
            if (m_out.types.kindOf(ty) != TypeKind::Struct) {
                return false;
            }
            const auto& si = m_out.types.structInfo(ty);
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            const bool hasZeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
            if (hasZeroed && c == 0) {
                if (!m_out.types.isZeroValid(ty)) {
                    return false;
                }
                out.kind = ConstValue::Kind::Zeroed;
                return true;
            }
            if (si.isUnion || si.layoutKind == StructLayoutKind::Packed) {
                return false;
            }
            out.kind = ConstValue::Kind::Struct;
            out.elements.resize(si.fields.size());
            std::vector<bool> initialized(si.fields.size(), false);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fiNode = listItem(s, i);
                if (fiNode == kInvalidNode || m_ast.kinds[fiNode] != NodeKind::FieldInit) {
                    continue;
                }
                const SymId fname = m_ast.names[fiNode];
                for (size_t fi = 0; fi < si.fields.size(); ++fi) {
                    if (si.fields[fi].name == fname) {
                        ConstValue fv;
                        if (!evalConstValue(m_ast.a[fiNode], fv, visiting)) {
                            return false;
                        }
                        out.elements[fi] = std::move(fv);
                        initialized[fi] = true;
                        break;
                    }
                }
            }
            for (size_t fi = 0; fi < si.fields.size(); ++fi) {
                if (!initialized[fi]) {
                    if (!hasZeroed || !makeZeroedConstValue(si.fields[fi].type, out.elements[fi])) {
                        return false;
                    }
                }
            }
            return true;
        }
        case NodeKind::CallExpr: {
            const TargetKind tk = m_out.nodeTargetKinds[id];
            if (tk == TargetKind::BuiltinSizeOf) {
                const TypeLayout lay = m_out.types.layoutOf(static_cast<TypeId>(m_out.nodeTargets[id]));
                if (!lay.valid) {
                    return false;
                }
                out.kind = ConstValue::Kind::Unsigned;
                out.unsignedVal = lay.size;
                return true;
            }
            if (tk == TargetKind::BuiltinAlignOf) {
                const TypeLayout lay = m_out.types.layoutOf(static_cast<TypeId>(m_out.nodeTargets[id]));
                if (!lay.valid) {
                    return false;
                }
                out.kind = ConstValue::Kind::Unsigned;
                out.unsignedVal = lay.align;
                return true;
            }
            if (tk == TargetKind::BuiltinOffsetOf || tk == TargetKind::BuiltinAbiHash) {
                out.kind = ConstValue::Kind::Unsigned;
                out.unsignedVal = m_out.constBuiltinValues[m_out.nodeTargets[id]];
                return true;
            }
            if (tk == TargetKind::OptionSome && m_ast.b[id] == 1) {
                ConstValue inner;
                if (!evalConstValue(m_ast.a[listItem(m_ast.a[id], 0)], inner, visiting)) {
                    return false;
                }
                out.kind = ConstValue::Kind::Option;
                out.boolVal = true;
                out.elements.push_back(std::move(inner));
                return true;
            }
            if (tk == TargetKind::DistinctNew && m_ast.b[id] == 1) {
                ConstValue inner;
                if (!evalConstValue(m_ast.a[listItem(m_ast.a[id], 0)], inner, visiting)) {
                    return false;
                }
                out.kind = ConstValue::Kind::Distinct;
                out.elements.push_back(std::move(inner));
                return true;
            }
            if (tk == TargetKind::DistinctRaw && m_ast.b[id] == 1) {
                ConstValue inner;
                if (!evalConstValue(m_ast.a[listItem(m_ast.a[id], 0)], inner, visiting)
                    || inner.kind != ConstValue::Kind::Distinct || inner.elements.empty()) {
                    return false;
                }
                out = inner.elements[0];
                return true;
            }
            if (tk == TargetKind::EnumVariant) {
                out.kind = ConstValue::Kind::Enum;
                out.unsignedVal = m_out.nodeTargets[id];
                const uint32_t as = m_ast.a[id];
                const uint32_t ac = m_ast.b[id];
                out.elements.reserve(ac);
                for (uint32_t i = 0; i < ac; ++i) {
                    ConstValue pv;
                    if (!evalConstValue(m_ast.a[listItem(as, i)], pv, visiting)) {
                        return false;
                    }
                    out.elements.push_back(std::move(pv));
                }
                return true;
            }
            if ((tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc) && m_ast.b[id] == 1) {
                ConstValue inner;
                if (!evalConstValue(m_ast.a[listItem(m_ast.a[id], 0)], inner, visiting)) {
                    return false;
                }
                uint64_t raw = 0;
                if (inner.kind == ConstValue::Kind::Bool) {
                    raw = inner.boolVal ? 1ULL : 0ULL;
                } else if (inner.kind == ConstValue::Kind::Unsigned) {
                    raw = inner.unsignedVal;
                } else if (inner.kind == ConstValue::Kind::Signed) {
                    raw = static_cast<uint64_t>(inner.signedVal);
                } else {
                    return false;
                }
                const uint32_t bw = intBitWidth(ty);
                if (m_out.types.isSignedInt(ty)) {
                    out.kind = ConstValue::Kind::Signed;
                    out.signedVal = signExtendBits(raw, bw);
                    return true;
                }
                if (m_out.types.isUnsignedInt(ty) || m_out.types.isBitUInt(ty)) {
                    out.kind = ConstValue::Kind::Unsigned;
                    out.unsignedVal = raw & maskForBits(bw);
                    return true;
                }
                return false;
            }
            return false;
        }
        case NodeKind::UnaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && m_out.types.isSignedInt(ty)) {
                uint64_t mag = 0;
                if (!parseConstIntMagnitude(m_strings.view(m_ast.names[inner]), mag)) {
                    return false;
                }
                if (mag == 9223372036854775808ULL) {
                    out.kind = ConstValue::Kind::Signed;
                    out.signedVal = std::numeric_limits<int64_t>::min();
                    return true;
                }
                if (mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                    out.kind = ConstValue::Kind::Signed;
                    out.signedVal = -static_cast<int64_t>(mag);
                    return true;
                }
                return false;
            }
            ConstValue v;
            if (!evalConstValue(inner, v, visiting)) {
                return false;
            }
            if (op == TokenKind::Bang && v.kind == ConstValue::Kind::Bool) {
                out.kind = ConstValue::Kind::Bool;
                out.boolVal = !v.boolVal;
                return true;
            }
            if (op == TokenKind::Minus && v.kind == ConstValue::Kind::Float) {
                out.kind = ConstValue::Kind::Float;
                out.floatVal = -v.floatVal;
                return true;
            }
            if (op == TokenKind::Minus && v.kind == ConstValue::Kind::Signed) {
                int64_t minV = 0;
                int64_t maxV = 0;
                if (signedRangeForBits(intBitWidth(ty), minV, maxV) && v.signedVal <= minV) {
                    return false;
                }
                out.kind = ConstValue::Kind::Signed;
                out.signedVal = -v.signedVal;
                return true;
            }
            if (op == TokenKind::Tilde) {
                const uint32_t bw = intBitWidth(ty);
                if (v.kind == ConstValue::Kind::Unsigned) {
                    out.kind = ConstValue::Kind::Unsigned;
                    out.unsignedVal = (~v.unsignedVal) & maskForBits(bw);
                    return true;
                }
                if (v.kind == ConstValue::Kind::Signed) {
                    out.kind = ConstValue::Kind::Signed;
                    out.signedVal = signExtendBits(~static_cast<uint64_t>(v.signedVal), bw);
                    return true;
                }
            }
            return false;
        }
        case NodeKind::BinaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId lhs = m_ast.a[id];
            const NodeId rhs = m_ast.b[id];
            ConstValue lv;
            if (!evalConstValue(lhs, lv, visiting)) {
                return false;
            }
            if (op == TokenKind::KwAnd || op == TokenKind::KwOr) {
                if (lv.kind != ConstValue::Kind::Bool) {
                    return false;
                }
                if (op == TokenKind::KwAnd && !lv.boolVal) {
                    out.kind = ConstValue::Kind::Bool;
                    out.boolVal = false;
                    return true;
                }
                if (op == TokenKind::KwOr && lv.boolVal) {
                    out.kind = ConstValue::Kind::Bool;
                    out.boolVal = true;
                    return true;
                }
                ConstValue rv;
                if (!evalConstValue(rhs, rv, visiting) || rv.kind != ConstValue::Kind::Bool) {
                    return false;
                }
                out.kind = ConstValue::Kind::Bool;
                out.boolVal = rv.boolVal;
                return true;
            }
            ConstValue rv;
            if (!evalConstValue(rhs, rv, visiting)) {
                return false;
            }
            if (op == TokenKind::EqEq || op == TokenKind::BangEq || op == TokenKind::Lt || op == TokenKind::LtEq
                || op == TokenKind::Gt || op == TokenKind::GtEq) {
                if (lv.kind != rv.kind) {
                    return false;
                }
                out.kind = ConstValue::Kind::Bool;
                if (lv.kind == ConstValue::Kind::Float) {
                    switch (op) {
                    case TokenKind::EqEq:
                        out.boolVal = lv.floatVal == rv.floatVal;
                        return true;
                    case TokenKind::BangEq:
                        out.boolVal = lv.floatVal != rv.floatVal;
                        return true;
                    case TokenKind::Lt:
                        out.boolVal = lv.floatVal < rv.floatVal;
                        return true;
                    case TokenKind::LtEq:
                        out.boolVal = lv.floatVal <= rv.floatVal;
                        return true;
                    case TokenKind::Gt:
                        out.boolVal = lv.floatVal > rv.floatVal;
                        return true;
                    case TokenKind::GtEq:
                        out.boolVal = lv.floatVal >= rv.floatVal;
                        return true;
                    default:
                        return false;
                    }
                }
                if (lv.kind == ConstValue::Kind::Str) {
                    if (op == TokenKind::EqEq) {
                        out.boolVal = lv.strVal == rv.strVal;
                        return true;
                    }
                    if (op == TokenKind::BangEq) {
                        out.boolVal = lv.strVal != rv.strVal;
                        return true;
                    }
                    return false;
                }
                if (lv.kind == ConstValue::Kind::Enum && lv.elements.empty() && rv.elements.empty()) {
                    if (op == TokenKind::EqEq) {
                        out.boolVal = lv.unsignedVal == rv.unsignedVal;
                        return true;
                    }
                    if (op == TokenKind::BangEq) {
                        out.boolVal = lv.unsignedVal != rv.unsignedVal;
                        return true;
                    }
                    return false;
                }
                if (lv.kind == ConstValue::Kind::Bool) {
                    if (op == TokenKind::EqEq) {
                        out.boolVal = (lv.boolVal == rv.boolVal);
                        return true;
                    }
                    if (op == TokenKind::BangEq) {
                        out.boolVal = (lv.boolVal != rv.boolVal);
                        return true;
                    }
                    return false;
                }
                if (lv.kind == ConstValue::Kind::Unsigned) {
                    switch (op) {
                    case TokenKind::EqEq:
                        out.boolVal = lv.unsignedVal == rv.unsignedVal;
                        return true;
                    case TokenKind::BangEq:
                        out.boolVal = lv.unsignedVal != rv.unsignedVal;
                        return true;
                    case TokenKind::Lt:
                        out.boolVal = lv.unsignedVal < rv.unsignedVal;
                        return true;
                    case TokenKind::LtEq:
                        out.boolVal = lv.unsignedVal <= rv.unsignedVal;
                        return true;
                    case TokenKind::Gt:
                        out.boolVal = lv.unsignedVal > rv.unsignedVal;
                        return true;
                    case TokenKind::GtEq:
                        out.boolVal = lv.unsignedVal >= rv.unsignedVal;
                        return true;
                    default:
                        return false;
                    }
                }
                if (lv.kind == ConstValue::Kind::Signed) {
                    switch (op) {
                    case TokenKind::EqEq:
                        out.boolVal = lv.signedVal == rv.signedVal;
                        return true;
                    case TokenKind::BangEq:
                        out.boolVal = lv.signedVal != rv.signedVal;
                        return true;
                    case TokenKind::Lt:
                        out.boolVal = lv.signedVal < rv.signedVal;
                        return true;
                    case TokenKind::LtEq:
                        out.boolVal = lv.signedVal <= rv.signedVal;
                        return true;
                    case TokenKind::Gt:
                        out.boolVal = lv.signedVal > rv.signedVal;
                        return true;
                    case TokenKind::GtEq:
                        out.boolVal = lv.signedVal >= rv.signedVal;
                        return true;
                    default:
                        return false;
                    }
                }
                return false;
            }
            const uint32_t bw = intBitWidth(ty);
            const uint64_t mask = maskForBits(bw);
            if (op == TokenKind::Shl || op == TokenKind::Shr) {
                const uint64_t rawShift =
                    (rv.kind == ConstValue::Kind::Unsigned) ? rv.unsignedVal : static_cast<uint64_t>(rv.signedVal);
                const uint32_t sh = static_cast<uint32_t>(rawShift % bw);
                if (lv.kind == ConstValue::Kind::Unsigned) {
                    out.kind = ConstValue::Kind::Unsigned;
                    out.unsignedVal = (op == TokenKind::Shl) ? ((lv.unsignedVal << sh) & mask) : (lv.unsignedVal >> sh);
                    return true;
                }
                if (lv.kind == ConstValue::Kind::Signed) {
                    out.kind = ConstValue::Kind::Signed;
                    if (op == TokenKind::Shl) {
                        out.signedVal = signExtendBits(static_cast<uint64_t>(lv.signedVal) << sh, bw);
                    } else {
                        out.signedVal = lv.signedVal >> sh;
                    }
                    return true;
                }
                return false;
            }
            if (lv.kind == ConstValue::Kind::Unsigned && rv.kind == ConstValue::Kind::Unsigned) {
                out.kind = ConstValue::Kind::Unsigned;
                const uint64_t a = lv.unsignedVal;
                const uint64_t b = rv.unsignedVal;
                switch (op) {
                case TokenKind::Plus:
                    if (a > mask - b) {
                        return false;
                    }
                    out.unsignedVal = a + b;
                    return true;
                case TokenKind::Minus:
                    if (a < b) {
                        return false;
                    }
                    out.unsignedVal = a - b;
                    return true;
                case TokenKind::Star:
                    if (a != 0 && b > mask / a) {
                        return false;
                    }
                    out.unsignedVal = a * b;
                    return true;
                case TokenKind::Slash:
                    if (b == 0) {
                        return false;
                    }
                    out.unsignedVal = a / b;
                    return true;
                case TokenKind::Percent:
                    if (b == 0) {
                        return false;
                    }
                    out.unsignedVal = a % b;
                    return true;
                case TokenKind::PlusPercent:
                    out.unsignedVal = (a + b) & mask;
                    return true;
                case TokenKind::MinusPercent:
                    out.unsignedVal = (a - b) & mask;
                    return true;
                case TokenKind::StarPercent:
                    out.unsignedVal = (a * b) & mask;
                    return true;
                case TokenKind::PlusPipe:
                    out.unsignedVal = (a > mask - b) ? mask : (a + b);
                    return true;
                case TokenKind::MinusPipe:
                    out.unsignedVal = (a < b) ? 0ULL : (a - b);
                    return true;
                case TokenKind::Amp:
                    out.unsignedVal = (a & b) & mask;
                    return true;
                case TokenKind::Pipe:
                    out.unsignedVal = (a | b) & mask;
                    return true;
                case TokenKind::Caret:
                    out.unsignedVal = (a ^ b) & mask;
                    return true;
                default:
                    return false;
                }
            }
            if (lv.kind == ConstValue::Kind::Signed && rv.kind == ConstValue::Kind::Signed) {
                out.kind = ConstValue::Kind::Signed;
                const int64_t a = lv.signedVal;
                const int64_t b = rv.signedVal;
                int64_t minV = 0;
                int64_t maxV = 0;
                if (!signedRangeForBits(bw, minV, maxV)) {
                    return false;
                }
                switch (op) {
                case TokenKind::Plus: {
                    if ((b > 0 && a > maxV - b) || (b < 0 && a < minV - b)) {
                        return false;
                    }
                    out.signedVal = a + b;
                    return true;
                }
                case TokenKind::Minus: {
                    if ((b < 0 && a > maxV + b) || (b > 0 && a < minV + b)) {
                        return false;
                    }
                    out.signedVal = a - b;
                    return true;
                }
                case TokenKind::Star: {
                    int64_t prod = 0;
                    if (__builtin_mul_overflow(a, b, &prod) || prod < minV || prod > maxV) {
                        return false;
                    }
                    out.signedVal = prod;
                    return true;
                }
                case TokenKind::Slash:
                    if (b == 0 || (a == minV && b == -1)) {
                        return false;
                    }
                    out.signedVal = a / b;
                    return true;
                case TokenKind::Percent:
                    if (b == 0 || (a == minV && b == -1)) {
                        return false;
                    }
                    out.signedVal = a % b;
                    return true;
                case TokenKind::PlusPercent:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) + static_cast<uint64_t>(b), bw);
                    return true;
                case TokenKind::MinusPercent:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) - static_cast<uint64_t>(b), bw);
                    return true;
                case TokenKind::StarPercent:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) * static_cast<uint64_t>(b), bw);
                    return true;
                case TokenKind::PlusPipe: {
                    if (b > 0 && a > maxV - b) {
                        out.signedVal = maxV;
                    } else if (b < 0 && a < minV - b) {
                        out.signedVal = minV;
                    } else {
                        out.signedVal = a + b;
                    }
                    return true;
                }
                case TokenKind::MinusPipe: {
                    if (b < 0 && a > maxV + b) {
                        out.signedVal = maxV;
                    } else if (b > 0 && a < minV + b) {
                        out.signedVal = minV;
                    } else {
                        out.signedVal = a - b;
                    }
                    return true;
                }
                case TokenKind::Amp:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) & static_cast<uint64_t>(b), bw);
                    return true;
                case TokenKind::Pipe:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) | static_cast<uint64_t>(b), bw);
                    return true;
                case TokenKind::Caret:
                    out.signedVal = signExtendBits(static_cast<uint64_t>(a) ^ static_cast<uint64_t>(b), bw);
                    return true;
                default:
                    return false;
                }
            }
            if (lv.kind == ConstValue::Kind::Float && rv.kind == ConstValue::Kind::Float) {
                out.kind = ConstValue::Kind::Float;
                double r = 0.0;
                switch (op) {
                case TokenKind::Plus:
                    r = lv.floatVal + rv.floatVal;
                    break;
                case TokenKind::Minus:
                    r = lv.floatVal - rv.floatVal;
                    break;
                case TokenKind::Star:
                    r = lv.floatVal * rv.floatVal;
                    break;
                case TokenKind::Slash:
                    if (rv.floatVal == 0.0) {
                        return false;
                    }
                    r = lv.floatVal / rv.floatVal;
                    break;
                default:
                    return false;
                }
                out.floatVal = (ty == kF32Type) ? static_cast<double>(static_cast<float>(r)) : r;
                return std::isfinite(out.floatVal);
            }
            return false;
        }
        case NodeKind::IfExpr: {
            ConstValue cond;
            if (!evalConstValue(m_ast.a[id], cond, visiting) || cond.kind != ConstValue::Kind::Bool) {
                return false;
            }
            return evalConstValue(cond.boolVal ? m_ast.b[id] : m_ast.c[id], out, visiting);
        }
        case NodeKind::Block: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            if (c == 1) {
                const NodeId st = listItem(s, 0);
                if (st != kInvalidNode && m_ast.kinds[st] == NodeKind::ExprStmt) {
                    return evalConstValue(m_ast.a[st], out, visiting);
                }
            }
            return false;
        }
        default:
            return false;
        }
    }

    void checkStaticAssertCond(NodeId condNode, Span assertSpan)
    {
        const TypeId ct = checkExpr(condNode, kBoolType);
        checkAssignable(kBoolType, ct, m_ast.spans[condNode], "'static_assert' condition");
        if (ct == kNeverType) {
            m_diags.error("E_SEMA_NOT_CONST", m_ast.spans[condNode],
                          "'static_assert' condition must be a compile-time constant expression");
            return;
        }
        if (ct == kErrorType || ct != kBoolType) {
            return;
        }
        std::unordered_set<uint32_t> visiting;
        ConstValue cv;
        if (!evalConstValue(condNode, cv, visiting) || cv.kind != ConstValue::Kind::Bool) {
            m_diags.error("E_SEMA_NOT_CONST", m_ast.spans[condNode],
                          "'static_assert' condition must be a compile-time constant expression");
            return;
        }
        if (!cv.boolVal) {
            m_diags.error("E_SEMA_STATIC_ASSERT", assertSpan, "static assertion failed");
        }
    }

    void validateConstExpr(NodeId id, std::unordered_set<uint32_t>& visiting, int64_t& signedOut, bool& hasSigned)
    {
        hasSigned = false;
        if (id == kInvalidNode) {
            return;
        }
        const TypeId ty = m_out.nodeTypes[id];
        if (ty == kErrorType) {
            return;
        }
        if (m_ast.kinds[id] == NodeKind::LiteralExpr) {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            if (tk == TokenKind::IntLit && m_out.types.isSignedInt(ty)) {
                uint64_t mag = 0;
                if (parseConstIntMagnitude(m_strings.view(m_ast.names[id]), mag)
                    && mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                    signedOut = static_cast<int64_t>(mag);
                    hasSigned = true;
                }
            }
            return;
        }
        if ((m_ast.kinds[id] == NodeKind::IdentExpr || m_ast.kinds[id] == NodeKind::FieldExpr)
            && m_out.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t targetCid = m_out.nodeTargets[id];
            const auto& ci = m_out.consts[targetCid];
            if (ci.isSynthetic) {
                if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                    signedOut = ci.foldedValue.signedVal;
                    hasSigned = true;
                }
                return;
            }
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_SEMA_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                return;
            }
            validateConstExpr(m_ast.b[ci.declNode], visiting, signedOut, hasSigned);
            visiting.erase(targetCid);
            return;
        }
        if (m_ast.kinds[id] == NodeKind::UnaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus) {
                if (inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && m_out.types.isSignedInt(ty)) {
                    uint64_t mag = 0;
                    if (parseConstIntMagnitude(m_strings.view(m_ast.names[inner]), mag)) {
                        if (mag == 9223372036854775808ULL) {
                            signedOut = std::numeric_limits<int64_t>::min();
                            hasSigned = true;
                        } else if (mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                            signedOut = -static_cast<int64_t>(mag);
                            hasSigned = true;
                        }
                    }
                    return;
                }
                int64_t innerVal = 0;
                bool innerHasSigned = false;
                validateConstExpr(inner, visiting, innerVal, innerHasSigned);
                if (innerHasSigned && m_out.types.isSignedInt(ty)) {
                    int64_t minVal = 0;
                    if (signedMinValueForType(m_out.types.kindOf(ty), minVal) && innerVal <= minVal) {
                        m_diags.error("E_SEMA_CONST_OVERFLOW", m_ast.spans[id],
                                      "signed constant negation overflows type '" + m_out.types.format(ty, m_strings)
                                          + "'");
                        return;
                    }
                    signedOut = -innerVal;
                    hasSigned = true;
                }
                return;
            }
            if (op == TokenKind::Bang || op == TokenKind::Tilde) {
                int64_t unusedVal = 0;
                bool unusedSigned = false;
                validateConstExpr(inner, visiting, unusedVal, unusedSigned);
                return;
            }
        }
        if (m_ast.kinds[id] == NodeKind::ArrayExpr || m_ast.kinds[id] == NodeKind::TupleExpr) {
            const size_t errBefore = m_diags.diagnostics().size();
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                int64_t unusedVal = 0;
                bool unusedSigned = false;
                validateConstExpr(listItem(s, i), visiting, unusedVal, unusedSigned);
            }
            if (m_diags.diagnostics().size() == errBefore) {
                std::unordered_set<uint32_t> evalVisiting = visiting;
                ConstValue cv;
                if (!evalConstValue(id, cv, evalVisiting)) {
                    m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                                  "constant aggregate initializer must be a compile-time constant expression");
                }
            }
            return;
        }
        if (m_ast.kinds[id] == NodeKind::StructLitExpr) {
            const size_t errBefore = m_diags.diagnostics().size();
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fiNode = listItem(s, i);
                if (fiNode != kInvalidNode && m_ast.kinds[fiNode] == NodeKind::FieldInit) {
                    int64_t unusedVal = 0;
                    bool unusedSigned = false;
                    validateConstExpr(m_ast.a[fiNode], visiting, unusedVal, unusedSigned);
                }
            }
            if (m_diags.diagnostics().size() == errBefore) {
                std::unordered_set<uint32_t> evalVisiting = visiting;
                ConstValue cv;
                if (!evalConstValue(id, cv, evalVisiting)) {
                    m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                                  "constant struct initializer is not supported as a compile-time constant");
                }
            }
            return;
        }
        if (m_ast.kinds[id] == NodeKind::IndexExpr) {
            int64_t unusedVal = 0;
            bool unusedSigned = false;
            validateConstExpr(m_ast.a[id], visiting, unusedVal, unusedSigned);
            validateConstExpr(m_ast.b[id], visiting, unusedVal, unusedSigned);
            std::unordered_set<uint32_t> evalVisiting = visiting;
            ConstValue cv;
            if (!evalConstValue(id, cv, evalVisiting)) {
                m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                              "constant array index must be compile-time constant and within bounds");
            } else if (cv.kind == ConstValue::Kind::Signed) {
                signedOut = cv.signedVal;
                hasSigned = true;
            }
            return;
        }
        if (m_ast.kinds[id] == NodeKind::FieldExpr || m_ast.kinds[id] == NodeKind::TupleIndexExpr) {
            const TargetKind tk = m_out.nodeTargetKinds[id];
            if (tk == TargetKind::IdNull || tk == TargetKind::OptionNone || tk == TargetKind::EnumVariant) {
                return;
            }
            const size_t errBefore = m_diags.diagnostics().size();
            int64_t unusedVal = 0;
            bool unusedSigned = false;
            validateConstExpr(m_ast.a[id], visiting, unusedVal, unusedSigned);
            std::unordered_set<uint32_t> evalVisiting = visiting;
            ConstValue cv;
            if (!evalConstValue(id, cv, evalVisiting)) {
                if (m_diags.diagnostics().size() == errBefore) {
                    m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                                  "constant field or tuple access must evaluate at compile time");
                }
            } else if (cv.kind == ConstValue::Kind::Signed) {
                signedOut = cv.signedVal;
                hasSigned = true;
            }
            return;
        }
        std::unordered_set<uint32_t> evalVisiting = visiting;
        ConstValue cv;
        if (evalConstValue(id, cv, evalVisiting)) {
            if (cv.kind == ConstValue::Kind::Signed) {
                signedOut = cv.signedVal;
                hasSigned = true;
            }
            return;
        }
        m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                      "constant initializer must be a compile-time constant expression");
    }

    uint32_t addLocal(SymId name, TypeId type, Span sp, bool isMut, bool isInoutParam, bool isParam,
                      bool isExplicitIn = false)
    {
        const auto id = static_cast<uint32_t>(m_out.locals.size());
        const ParamMode mode = isInoutParam ? ParamMode::Inout
            : (!isParam || isMut)           ? ParamMode::Move
            : isExplicitIn                  ? ParamMode::InBorrow
                                            : ParamMode::In;
        const bool byPtr = isInoutParam || (isParam && !isMut && isParamPassedByPtr(m_out.types, type, mode));
        const bool inBorrow = isParam && !isMut && isExplicitIn;
        m_out.locals.push_back(LocalInfo{name, type, sp, isMut, isInoutParam, isParam, byPtr, inBorrow});
        m_moved.resize(m_out.locals.size(), false);
        m_moved[id] = false;
        m_localScopeDepth.resize(m_out.locals.size(), 0);
        m_localScopeDepth[id] = m_scopes.size();
        m_localClosureCapDepth.resize(m_out.locals.size(), 0);
        m_localClosureCapDepth[id] = 0;
        m_borrowInvalidated.resize(m_out.locals.size());
        m_borrowInvalidated[id] = BorrowInvalidation{};
        m_localScratchRegion.resize(m_out.locals.size(), 0);
        m_localScratchRegion[id] = 0;
        if (!m_scopes.empty()) {
            m_scopes.back().declaredLocals.push_back(id);
            if (name != kInvalidSym && m_strings.view(name) != "_") {
                m_scopes.back().locals[name] = id;
            }
        }
        return id;
    }

    bool isOwnedLinearLocal(uint32_t lid) const
    {
        if (lid == 0 || lid >= m_out.locals.size()) {
            return false;
        }
        const auto& li = m_out.locals[lid];
        if (!m_out.types.isLinear(li.type)) {
            return false;
        }
        if (li.isInoutParam) {
            return false;
        }
        // For parameters, only `move` parameters (isParam && isMut && !isInoutParam) own a linear value.
        if (li.isParam && !li.isMut) {
            return false;
        }
        return true;
    }

    void checkLinearBranchAgreement(const std::vector<bool>& stateA, const std::vector<bool>& stateB, size_t localLimit,
                                    Span sp, std::string_view context)
    {
        const size_t n = std::min({localLimit, stateA.size(), stateB.size(), m_out.locals.size()});
        for (size_t i = 1; i < n; ++i) {
            if (!isOwnedLinearLocal(static_cast<uint32_t>(i))) {
                continue;
            }
            if (stateA[i] != stateB[i]) {
                m_diags.error("E_SEMA_LINEAR_BRANCH_MISMATCH", sp,
                              "linear value '" + std::string(m_strings.view(m_out.locals[i].name))
                                  + "' is consumed on one branch of " + std::string(context) + " but not another");
            }
        }
    }

    std::vector<bool> checkExitEdge(size_t targetScopeDepth, bool isErrorExit, Span exitSpan,
                                    std::vector<BorrowInvalidation>* invOut = nullptr)
    {
        for (size_t d : m_liveLinearTempScopes) {
            if (d > targetScopeDepth) {
                m_diags.error("E_SEMA_LINEAR_UNCONSUMED", exitSpan,
                              "linear temporary value would leak on early exit while evaluating sibling expressions",
                              "bind the linear value to a local variable with an `errdefer` before evaluating "
                              "expressions that can exit early");
                break;
            }
        }
        std::vector<bool> sim = m_moved;
        sim.resize(m_out.locals.size(), false);
        std::vector<BorrowInvalidation> simInv = m_borrowInvalidated;
        simInv.resize(m_out.locals.size());
        auto checkDeferBorrowValid = [&](uint32_t lid, Span dsp) {
            if (lid < simInv.size() && simInv[lid].invalidated) {
                const auto& inv = simInv[lid];
                const std::string oname = (inv.ownerLocalId != 0 && inv.ownerLocalId < m_out.locals.size())
                    ? std::string(m_strings.view(m_out.locals[inv.ownerLocalId].name))
                    : std::string("owner");
                m_diags.error("E_SEMA_ALIAS_CONFLICT", dsp,
                              "deferred action uses borrowed view '"
                                  + std::string(m_strings.view(m_out.locals[lid].name)) + "' after '" + oname + "' was "
                                  + inv.reason);
            }
        };
        for (size_t si = m_scopes.size(); si > targetScopeDepth; --si) {
            const Scope& sc = m_scopes[si - 1];
            for (auto dit = sc.defers.rbegin(); dit != sc.defers.rend(); ++dit) {
                if (!isErrorExit && dit->isErrOnly) {
                    continue;
                }
                for (uint32_t rl : dit->readLocals) {
                    if (rl < sim.size() && sim[rl]) {
                        m_diags.error("E_SEMA_DEFER_USE_AFTER_MOVE", dit->span,
                                      "deferred action uses '" + std::string(m_strings.view(m_out.locals[rl].name))
                                          + "' after it was moved");
                    } else {
                        checkDeferBorrowValid(rl, dit->span);
                    }
                }
                for (uint32_t ml : dit->mutLocals) {
                    if (ml < sim.size() && sim[ml]
                        && std::find(dit->readLocals.begin(), dit->readLocals.end(), ml) == dit->readLocals.end()) {
                        m_diags.error("E_SEMA_DEFER_USE_AFTER_MOVE", dit->span,
                                      "deferred action mutates '" + std::string(m_strings.view(m_out.locals[ml].name))
                                          + "' after it was moved");
                    } else {
                        checkDeferBorrowValid(ml, dit->span);
                    }
                }
                for (uint32_t ml : dit->movedLocals) {
                    if (ml < sim.size() && sim[ml]) {
                        m_diags.error("E_SEMA_DEFER_USE_AFTER_MOVE", dit->span,
                                      "deferred action moves '" + std::string(m_strings.view(m_out.locals[ml].name))
                                          + "' after it was already moved");
                    } else {
                        checkDeferBorrowValid(ml, dit->span);
                        if (ml < sim.size()) {
                            sim[ml] = true;
                        }
                    }
                }
                // Simulate LIFO borrow invalidations produced by this defer for earlier-registered defers.
                for (uint32_t rl : dit->readLocals) {
                    markBorrowsInvalidatedIn(simInv, rl, std::numeric_limits<uint32_t>::max(), /*isMutAccess=*/false,
                                             dit->span, /*skipBorrowLid=*/rl, "read in defer");
                }
                for (uint32_t ml : dit->mutLocals) {
                    markBorrowsInvalidatedIn(simInv, ml, std::numeric_limits<uint32_t>::max(), /*isMutAccess=*/true,
                                             dit->span, /*skipBorrowLid=*/ml, "mutated in defer");
                }
                for (uint32_t rl : dit->rebindLocals) {
                    markBorrowsInvalidatedIn(simInv, rl, std::numeric_limits<uint32_t>::max(), /*isMutAccess=*/true,
                                             dit->span, /*skipBorrowLid=*/rl, "mutated in defer",
                                             /*walkOrigins=*/false);
                }
                for (uint32_t ml : dit->movedLocals) {
                    markBorrowsInvalidatedIn(simInv, ml, std::numeric_limits<uint32_t>::max(), /*isMutAccess=*/true,
                                             dit->span, /*skipBorrowLid=*/ml, "moved in defer");
                }
            }
            for (uint32_t lid : sc.declaredLocals) {
                if (isOwnedLinearLocal(lid) && !sim[lid]) {
                    m_diags.error("E_SEMA_LINEAR_UNCONSUMED", exitSpan,
                                  "linear value '" + std::string(m_strings.view(m_out.locals[lid].name))
                                      + "' must be consumed before scope exit",
                                  "consume it with `move " + std::string(m_strings.view(m_out.locals[lid].name))
                                      + "` or register an `errdefer` for error exits");
                }
            }
        }
        if (invOut != nullptr) {
            *invOut = std::move(simInv);
        }
        return sim;
    }

    bool checkForbiddenCap(CapId capId, Span sp, std::string_view calleeDesc)
    {
        for (auto it = m_forbiddenCapStack.rbegin(); it != m_forbiddenCapStack.rend(); ++it) {
            const bool isForbidden = it->caps.contains(capId)
                || (it->forbidMutUserCaps && capId < m_out.caps.size()
                    && (!m_out.caps[capId].isPar || m_out.caps[capId].hasMutMethod));
            if (isForbidden) {
                const std::string& capName = m_out.caps[capId].nameStr;
                m_diags.error(it->diagCode, sp,
                              "capability '" + capName + "' used by '" + std::string(calleeDesc) + "' is forbidden "
                                  + it->context);
                return true;
            }
        }
        return false;
    }

    void checkNeedsSatisfied(const std::vector<CapId>& required, Span callSpan, std::string_view calleeDesc)
    {
        for (CapId capId : required) {
            if (checkForbiddenCap(capId, callSpan, calleeDesc)) {
                continue;
            }
            if (!m_activeCaps.contains(capId)) {
                const std::string& capName = m_out.caps[capId].nameStr;
                m_diags.error("E_SEMA_MISSING_CAP", callSpan,
                              "call to '" + std::string(calleeDesc) + "' requires capability '" + capName + "'",
                              "add `needs " + capName + "` to the enclosing function or bind it with `with " + capName
                                  + " = ... { ... }`");
            } else {
                recordLambdaCapCapture(capId, callSpan);
            }
        }
    }

    // Restore only the existing prefix without shrinking m_moved below m_out.locals.size().
    void restoreMovedPrefix(const std::vector<bool>& saved)
    {
        m_moved.resize(m_out.locals.size(), false);
        const size_t n = std::min(saved.size(), m_moved.size());
        for (size_t i = 0; i < n; ++i) {
            m_moved[i] = saved[i];
        }
    }

    void mergeMovedIntoPrefix(std::vector<bool>& dst, const std::vector<bool>& branch)
    {
        if (dst.size() < m_out.locals.size()) {
            dst.resize(m_out.locals.size(), false);
        }
        const size_t n = std::min(dst.size(), branch.size());
        for (size_t i = 0; i < n; ++i) {
            dst[i] = dst[i] || branch[i];
        }
    }

    void checkLoopBackEdgeMoves(const LoopFrame& frame, const std::vector<bool>& state, Span sp)
    {
        const size_t n = std::min(frame.movedBefore.size(), state.size());
        for (size_t i = 1; i < n; ++i) {
            if (!frame.movedBefore[i] && state[i]) {
                m_diags.error("E_SEMA_MOVE_IN_LOOP", sp,
                              "cannot move outer affine value '" + std::string(m_strings.view(m_out.locals[i].name))
                                  + "' across loop iterations");
            } else if (isOwnedLinearLocal(static_cast<uint32_t>(i)) && frame.movedBefore[i] && !state[i]) {
                m_diags.error("E_SEMA_LINEAR_UNCONSUMED", sp,
                              "linear variable '" + std::string(m_strings.view(m_out.locals[i].name))
                                  + "' was re-initialized inside loop without being consumed before next iteration");
            }
        }
        // Reject loop back-edge borrow invalidation of outer views. A later iteration would read an invalidated borrow.
        std::unordered_set<uint32_t> reported;
        for (const auto& [usedLid, useSpan] : frame.usedOuterLocals) {
            if (usedLid == 0 || usedLid >= m_borrowInvalidated.size()) {
                continue;
            }
            const bool wasInvBefore =
                (usedLid < frame.borrowInvalidatedBefore.size() && frame.borrowInvalidatedBefore[usedLid]);
            if (!wasInvBefore && m_borrowInvalidated[usedLid].invalidated && reported.insert(usedLid).second) {
                const auto& inv = m_borrowInvalidated[usedLid];
                const std::string bname(m_strings.view(m_out.locals[usedLid].name));
                const std::string oname = (inv.ownerLocalId != 0 && inv.ownerLocalId < m_out.locals.size())
                    ? std::string(m_strings.view(m_out.locals[inv.ownerLocalId].name))
                    : std::string("owner");
                m_diags.error("E_SEMA_ALIAS_CONFLICT", useSpan,
                              "cannot use borrowed view '" + bname + "' across loop iterations after '" + oname
                                  + "' is " + inv.reason);
            }
        }
    }

    uint32_t lookupLocal(SymId name) const
    {
        for (auto it = m_scopes.rbegin(); it != m_scopes.rend(); ++it) {
            const auto found = it->locals.find(name);
            if (found != it->locals.end()) {
                return found->second;
            }
        }
        return 0;
    }

    void pushScope()
    {
        m_scopes.emplace_back();
    }
    void popScope(Span exitSpan = Span{}, bool checkNormalExit = false)
    {
        if (checkNormalExit && !m_scopes.empty()) {
            std::vector<BorrowInvalidation> afterInv;
            restoreMovedPrefix(checkExitEdge(m_scopes.size() - 1, /*isErrorExit=*/false, exitSpan, &afterInv));
            restoreBorrowInvalidatedPrefix(afterInv);
        }
        m_scopes.pop_back();
    }

    TypeId resolveType(NodeId node, bool allowTypeArgMut = false)
    {
        if (node == kInvalidNode) {
            return kErrorType;
        }
        if (!allowTypeArgMut && (m_ast.flags[node] & kFlagTypeArgMut) != 0) {
            m_diags.error("E_SEMA_INVALID_TYPE_ARG", m_ast.spans[node],
                          "'mut' type argument modifier is only allowed in 'CPtr[mut T]' or 'CPtr.null.[mut T]()'");
            return kErrorType;
        }
        switch (m_ast.kinds[node]) {
        case NodeKind::TypePath: {
            const SymId sym = m_ast.names[node];
            const std::string_view name = m_strings.view(sym);
            const uint32_t argStart = m_ast.a[node];
            const uint32_t argCount = m_ast.b[node];
            if (const auto tpit = m_typeParamSubst.find(sym); tpit != m_typeParamSubst.end()) {
                if (argCount > 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "type parameter '" + std::string(name) + "' takes no generic arguments");
                }
                setNode(node, tpit->second, TargetKind::TypeName, tpit->second);
                return tpit->second;
            }
            const TypeId prim = resolveBuiltinTypeName(name);
            if (prim != kErrorType) {
                if (argCount > 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "primitive type '" + std::string(name) + "' takes no generic arguments");
                }
                setNode(node, prim);
                return prim;
            }
            if (name == "Kernel.Push") {
                const TypeId pt = resolveKernelPushType(node, argStart, argCount, /*reportErrors=*/true);
                setNode(node, pt, TargetKind::TypeName, pt);
                return pt;
            }
            if (name == "vec") {
                const TypeId vt = resolveSimdVecType(node, argStart, argCount, /*reportErrors=*/true);
                setNode(node, vt);
                return vt;
            }
            if (name == "Option") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Option' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                const TypeId opt = (inner == kErrorType) ? kErrorType : m_out.types.internOption(inner);
                setNode(node, opt);
                return opt;
            }
            if (name == "Table") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Table' requires 1 table type argument");
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                if (inner != kErrorType && m_out.types.kindOf(inner) != TypeKind::Table) {
                    m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[node],
                                  "'Table[T]' expects a table type, got '" + m_out.types.format(inner, m_strings)
                                      + "'");
                    return kErrorType;
                }
                setNode(node, inner, TargetKind::TypeName, inner);
                return inner;
            }
            if (name == "Id") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Id' requires 1 table type argument");
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                if (inner != kErrorType && m_out.types.kindOf(inner) != TypeKind::Table) {
                    m_diags.error("E_SEMA_ID_ARG", m_ast.spans[node],
                                  "'Id[T]' expects a table type, got '" + m_out.types.format(inner, m_strings) + "'");
                    return kErrorType;
                }
                const TypeId idTy = (inner == kErrorType) ? kErrorType : m_out.types.internId(inner);
                setNode(node, idTy, TargetKind::TypeName, idTy);
                return idTy;
            }
            if (name == "Vec") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Vec' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isAffine(elem)) {
                    m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[node],
                                  "'Vec[T]' requires an Affine element type (!view and !linear), got '"
                                      + m_out.types.format(elem, m_strings) + "'");
                    return kErrorType;
                }
                const TypeId vt = (elem == kErrorType) ? kErrorType : m_out.types.internVec(elem);
                setNode(node, vt, TargetKind::TypeName, vt);
                return vt;
            }
            if (name == "TempVec") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'TempVec' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isArenaSafe(elem)) {
                    m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[node],
                                  "'TempVec[T]' requires an ArenaSafe element type (!NeedsDrop, !linear, !view), got '"
                                      + m_out.types.format(elem, m_strings) + "'");
                    return kErrorType;
                }
                const TypeId tv = (elem == kErrorType) ? kErrorType : m_out.types.internTempVec(elem);
                setNode(node, tv, TargetKind::TypeName, tv);
                return tv;
            }
            if (name == "Atomic") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Atomic' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isValidAtomicElem(elem)) {
                    m_diags.error("E_SEMA_ATOMIC_INVALID", m_ast.spans[node],
                                  "'Atomic[T]' requires a lock-free scalar type (bool, i8..i64, isize, u8..u64, "
                                  "usize), got '"
                                      + m_out.types.format(elem, m_strings) + "'");
                    return kErrorType;
                }
                m_out.usesAtomics = true;
                const TypeId at = (elem == kErrorType) ? kErrorType : m_out.types.internAtomic(elem);
                setNode(node, at);
                return at;
            }
            if (name == "WeakLock") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'WeakLock' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                if (inner != kErrorType
                    && (m_out.types.isView(inner) || m_out.types.isLinear(inner) || !m_out.types.isSend(inner))) {
                    m_diags.error("E_SEMA_WEAKLOCK_INVALID", m_ast.spans[node],
                                  "'WeakLock[T]' requires a non-view, non-linear Send type, got '"
                                      + m_out.types.format(inner, m_strings) + "'");
                    return kErrorType;
                }
                m_out.usesConcurrency = true;
                const TypeId wl = (inner == kErrorType) ? kErrorType : m_out.types.internWeakLock(inner);
                setNode(node, wl);
                return wl;
            }
            if (name == "ScopeHandle") {
                if (argCount != 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "'ScopeHandle' takes no generic arguments");
                }
                m_out.usesConcurrency = true;
                setNode(node, kScopeHandleType);
                return kScopeHandleType;
            }
            if (name == "CError") {
                if (argCount != 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'CError' takes no generic arguments");
                }
                setNode(node, m_out.cErrorType, TargetKind::TypeName, m_out.cErrorType);
                return m_out.cErrorType;
            }
            if (name == "CppError") {
                if (argCount != 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'CppError' takes no generic arguments");
                }
                setNode(node, m_out.cppErrorType, TargetKind::TypeName, m_out.cppErrorType);
                return m_out.cppErrorType;
            }
            if (name == "CPtr" || name == "CPtrMut") {
                (void)checkFfiAccess(m_curMod, m_ast.spans[node], "'CPtr' raw pointer type");
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "'" + std::string(name) + "' requires 1 type argument");
                    return kErrorType;
                }
                const NodeId argNode = listItem(argStart, 0);
                const bool isMut = (name == "CPtrMut") || ((m_ast.flags[argNode] & kFlagTypeArgMut) != 0);
                const TypeId pointee = resolveType(argNode, /*allowTypeArgMut=*/true);
                const TypeId cp = (pointee == kErrorType) ? kErrorType : m_out.types.internCPtr(pointee, isMut);
                setNode(node, cp);
                return cp;
            }
            if (name == "Task") {
                if (argCount != 1) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node], "'Task' requires 1 type argument");
                    return kErrorType;
                }
                const TypeId ret = resolveType(listItem(argStart, 0));
                if (ret != kErrorType
                    && (m_out.types.isView(ret) || m_out.types.isLinear(ret) || !m_out.types.isSend(ret))) {
                    m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[node],
                                  "'Task[T]' requires a non-view, non-linear Send type, got '"
                                      + m_out.types.format(ret, m_strings) + "'");
                    return kErrorType;
                }
                m_out.usesConcurrency = true;
                const TypeId tt = (ret == kErrorType) ? kErrorType : m_out.types.internTask(ret);
                setNode(node, tt);
                return tt;
            }
            if (const size_t dot = name.find('.'); dot != std::string_view::npos) {
                const std::string_view alias = name.substr(0, dot);
                const std::string_view tname = name.substr(dot + 1);
                if (const auto ait = curMod().importAliasByStr.find(alias); ait != curMod().importAliasByStr.end()) {
                    const uint32_t targetModId = ait->second;
                    if (const GenericTemplate* tmpl =
                            lookupGenericTypeTemplate(targetModId, tname, m_ast.spans[node], /*reportMissing=*/false)) {
                        std::vector<TypeId> tArgs;
                        std::vector<uint64_t> cArgs;
                        std::vector<GenericArgDisplay> disp;
                        if (!resolveGenericArgList(*tmpl, argStart, argCount, m_ast.spans[node], tArgs, cArgs, disp)) {
                            return kErrorType;
                        }
                        const TypeId tid = instantiateGenericType(*tmpl, tArgs, cArgs, disp, m_ast.spans[node]);
                        setNode(node, tid, TargetKind::TypeName, tid);
                        return tid;
                    }
                    const TypeId tid = lookupImportedType(targetModId, tname, m_ast.spans[node]);
                    if (tid != kErrorType && argCount > 0) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                      "type '" + std::string(name) + "' takes no generic arguments");
                    }
                    setNode(node, tid, TargetKind::TypeName, tid);
                    return tid;
                }
                m_diags.error("E_SEMA_UNKNOWN_TYPE", m_ast.spans[node], "unknown type '" + std::string(name) + "'");
                return kErrorType;
            }
            if (const auto git = curMod().genericTypes.find(sym); git != curMod().genericTypes.end()) {
                std::vector<TypeId> tArgs;
                std::vector<uint64_t> cArgs;
                std::vector<GenericArgDisplay> disp;
                if (!resolveGenericArgList(git->second, argStart, argCount, m_ast.spans[node], tArgs, cArgs, disp)) {
                    return kErrorType;
                }
                const TypeId tid = instantiateGenericType(git->second, tArgs, cArgs, disp, m_ast.spans[node]);
                setNode(node, tid, TargetKind::TypeName, tid);
                return tid;
            }
            if (const auto it = curMod().typeByName.find(sym); it != curMod().typeByName.end()) {
                if (argCount > 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "type '" + std::string(name) + "' takes no generic arguments");
                }
                setNode(node, it->second, TargetKind::TypeName, it->second);
                return it->second;
            }
            if (curMod().pendingAliases.contains(sym)) {
                const TypeId tid = resolveAliasInModule(m_curMod, sym);
                if (tid != kErrorType && argCount > 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "type '" + std::string(name) + "' takes no generic arguments");
                }
                setNode(node, tid, TargetKind::TypeName, tid);
                return tid;
            }
            m_diags.error("E_SEMA_UNKNOWN_TYPE", m_ast.spans[node], "unknown type '" + std::string(name) + "'");
            return kErrorType;
        }
        case NodeKind::TypeTuple: {
            const uint32_t s = m_ast.a[node];
            const uint32_t c = m_ast.b[node];
            std::vector<TypeId> elems;
            elems.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const TypeId et = resolveType(listItem(s, i));
                if (et == kErrorType) {
                    return kErrorType;
                }
                elems.push_back(et);
            }
            const TypeId tid = m_out.types.internTuple(elems);
            setNode(node, tid);
            return tid;
        }
        case NodeKind::TypeArray: {
            const TypeId elem = resolveType(m_ast.a[node]);
            if (elem != kErrorType && containsNonEscapingView(elem)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[node],
                              "array element type '" + m_out.types.format(elem, m_strings)
                                  + "' cannot contain a non-escaping closure or CStr view");
            }
            if (elem != kErrorType && m_out.types.isLinear(elem)) {
                m_diags.error("E_SEMA_LINEAR_IN_CONTAINER", m_ast.spans[node],
                              "array element type '" + m_out.types.format(elem, m_strings) + "' cannot be linear");
            }
            const NodeId lenNode = m_ast.b[node];
            uint64_t len = 0;
            if (evalConstGenericArg(lenNode, len)) {
                const TypeId tid = (elem == kErrorType) ? kErrorType : m_out.types.internArray(elem, len);
                setNode(node, tid);
                return tid;
            }
            m_diags.error("E_SEMA_ARRAY_LENGTH", m_ast.spans[node],
                          "array length must be a constant non-negative integer");
            return kErrorType;
        }
        case NodeKind::TypeView: {
            const TypeId inner = resolveType(m_ast.a[node]);
            const bool isMut = (m_ast.flags[node] & kFlagMut) != 0;
            const bool isSlice = (m_ast.flags[node] & kFlagSlice) != 0;
            if (isSlice) {
                if (!isMut && inner == kU8Type) {
                    setNode(node, kStrType);
                    return kStrType;
                }
                const TypeId tid = (inner == kErrorType) ? kErrorType : m_out.types.internViewSlice(inner, isMut);
                setNode(node, tid);
                return tid;
            }
            setNode(node, inner);
            return inner;
        }
        case NodeKind::TypeFn: {
            const uint32_t f = m_ast.flags[node];
            if ((f & kFlagOwn) != 0) {
                m_diags.error("E_SEMA_UNSUPPORTED", m_ast.spans[node],
                              "escaping 'own fn' heap closures are not yet supported");
                return kErrorType;
            }
            FnTypeInfo info;
            if ((f & kFlagPar) != 0) {
                info.kind = ((f & kFlagOnce) != 0) ? ClosureKind::ParFnOnce : ClosureKind::ParFn;
            } else {
                info.kind = ((f & kFlagMut) != 0) ? ClosureKind::FnMut : ClosureKind::Fn;
            }
            const uint32_t s = m_ast.a[node];
            const uint32_t c = m_ast.b[node];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId item = listItem(s, i);
                if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::Param) {
                    continue;
                }
                const TypeId pty = resolveType(m_ast.a[item]);
                const uint32_t pf = m_ast.flags[item];
                ParamMode mode = ParamMode::In;
                if ((pf & kFlagInout) != 0) {
                    mode = ParamMode::Inout;
                } else if ((pf & kFlagMove) != 0) {
                    mode = ParamMode::Move;
                } else if ((pf & kFlagIn) != 0) {
                    mode = ParamMode::InBorrow;
                }
                if (pty != kErrorType && containsScopeOrTask(pty)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[item],
                                  "closure type parameter cannot contain 'ScopeHandle' or 'Task' type '"
                                      + m_out.types.format(pty, m_strings) + "'");
                }
                info.paramTypes.push_back(pty);
                info.paramModes.push_back(mode);
            }
            info.retType = (m_ast.c[node] != kInvalidNode) ? resolveType(m_ast.c[node]) : kUnitType;
            if (info.retType != kErrorType && containsNonEscapingView(info.retType)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[node],
                              "closure type cannot return non-escaping closure or CStr type '"
                                  + m_out.types.format(info.retType, m_strings) + "'");
            }
            std::vector<TypeId> failTypes;
            resolveFnEffects(node, info.needsCaps, failTypes, info.errorType);
            const TypeId tid = m_out.types.internFnType(std::move(info));
            setNode(node, tid);
            return tid;
        }
        default:
            m_diags.error("E_SEMA_UNSUPPORTED_TYPE", m_ast.spans[node], "type form is not yet supported");
            return kErrorType;
        }
    }

    bool paramModesAbiCompatible(TypeId ty, ParamMode a, ParamMode b) const
    {
        if (a == b) {
            return true;
        }
        const bool bothIn =
            (a == ParamMode::In || a == ParamMode::InBorrow) && (b == ParamMode::In || b == ParamMode::InBorrow);
        return bothIn && isParamPassedByPtr(m_out.types, ty, a) == isParamPassedByPtr(m_out.types, ty, b);
    }

    bool paramModeListsAbiCompatible(const std::vector<TypeId>& paramTypes, const std::vector<ParamMode>& a,
                                     const std::vector<ParamMode>& b) const
    {
        if (a.size() != b.size() || a.size() != paramTypes.size()) {
            return false;
        }
        for (size_t i = 0; i < a.size(); ++i) {
            if (!paramModesAbiCompatible(paramTypes[i], a[i], b[i])) {
                return false;
            }
        }
        return true;
    }

    bool typesCompatible(TypeId expected, TypeId actual) const
    {
        if (expected == kErrorType || actual == kErrorType) {
            return true;
        }
        if (actual == kNeverType) {
            return true;
        }
        if (expected == actual) {
            return true;
        }
        if (m_out.types.kindOf(expected) == TypeKind::FnType && m_out.types.kindOf(actual) == TypeKind::FnType) {
            const auto& exp = m_out.types.fnTypeInfo(expected);
            const auto& act = m_out.types.fnTypeInfo(actual);
            return canCoerceClosureKind(act.kind, exp.kind) && act.paramTypes == exp.paramTypes
                && paramModeListsAbiCompatible(act.paramTypes, act.paramModes, exp.paramModes)
                && act.retType == exp.retType && act.needsCaps == exp.needsCaps && act.errorType == exp.errorType;
        }
        if (m_out.types.kindOf(expected) == TypeKind::CPtr && m_out.types.kindOf(actual) == TypeKind::CPtr) {
            const auto& exp = m_out.types.cPtrInfo(expected);
            const auto& act = m_out.types.cPtrInfo(actual);
            if (exp.isMut && !act.isMut) {
                return false;
            }
            return exp.pointee == act.pointee || exp.pointee == kUnitType;
        }
        return false;
    }

    void checkAssignable(TypeId expected, TypeId actual, Span sp, std::string_view context)
    {
        if (typesCompatible(expected, actual)) {
            return;
        }
        std::string hint;
        if (m_out.types.isNumeric(expected) && m_out.types.isNumeric(actual)) {
            const std::string targetName = m_out.types.format(expected, m_strings);
            hint = "Stria forbids implicit numeric conversions; use `" + targetName + ".from(x)` or `" + targetName
                + ".trunc(x)`";
        }
        m_diags.error("E_SEMA_TYPE_MISMATCH", sp,
                      "type mismatch in " + std::string(context) + ": expected '"
                          + m_out.types.format(expected, m_strings) + "', got '" + m_out.types.format(actual, m_strings)
                          + "'",
                      std::move(hint));
    }

    void checkInoutAssignable(TypeId expected, TypeId actual, Span sp, std::string_view context)
    {
        if (expected == kErrorType || actual == kErrorType || actual == kNeverType || expected == actual) {
            return;
        }
        m_diags.error("E_SEMA_TYPE_MISMATCH", sp,
                      "type mismatch in " + std::string(context) + ": 'inout' parameter requires exact type '"
                          + m_out.types.format(expected, m_strings) + "', got '" + m_out.types.format(actual, m_strings)
                          + "'");
    }

    void checkFnBody(uint32_t fnIdx)
    {
        m_curFnIdx = fnIdx;
        m_inKernel = m_out.fns[fnIdx].isKernel;
        m_curReturnType = m_out.fns[fnIdx].returnType;
        m_curFailTypes = m_out.fns[fnIdx].failTypes;
        m_curErrorType = m_out.fns[fnIdx].errorType;
        m_activeCaps.clear();
        m_capScopeDepth.clear();
        for (CapId cid : m_out.fns[fnIdx].needsCaps) {
            m_activeCaps.insert(cid);
        }
        m_loops.clear();
        m_liveLinearTempScopes.clear();
        m_scopeBlocks.clear();
        m_indForStack.clear();
        m_indForControlFlowStack.clear();
        m_forbiddenCapStack.clear();
        m_activeWeakLocks.clear();
        m_localClosureCaptures.clear();
        m_nodeBorrowOrigins.clear();
        m_localBorrowOrigins.clear();
        m_activePins.clear();
        m_checkingWithScratchTarget = false;
        m_activeScratchRegion = 0;
        m_scratchRegionScopeDepth.clear();
        m_nodeScratchRegion.clear();
        if (m_activeCaps.contains(kCapScratch)) {
            m_activeScratchRegion = ++m_nextScratchRegion;
            m_scratchRegionScopeDepth[m_activeScratchRegion] = 1;
        }
        m_suppressIdentCaptureAndPinCheck = false;
        m_deferDepth = 0;
        m_deferLoopFloor = 0;
        m_fnScopeFloor = 0;
        pushScope();

        const NodeId decl = m_out.fns[fnIdx].declNode;
        const uint32_t s = m_ast.a[decl];
        const uint32_t c = m_ast.b[decl];
        uint32_t pIdx = 0;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (m_ast.kinds[item] != NodeKind::Param) {
                continue;
            }
            auto& p = m_out.fns[fnIdx].params[pIdx++];
            const bool isMut = (p.mode == ParamMode::Inout || p.mode == ParamMode::Move);
            const uint32_t lid = addLocal(p.name, p.type, m_ast.spans[item], isMut, p.mode == ParamMode::Inout, true,
                                          p.mode == ParamMode::InBorrow);
            if (m_activeScratchRegion != 0 && containsTempArena(p.type) && lid < m_localScratchRegion.size()) {
                m_localScratchRegion[lid] = m_activeScratchRegion;
            }
            p.localId = lid;
            setNode(item, p.type, TargetKind::Local, lid);
        }

        const NodeId body = m_ast.d[decl];
        const TypeId bodyTy = checkBlock(body, m_curReturnType);
        if (m_curReturnType != kUnitType) {
            checkAssignable(m_curReturnType, bodyTy, m_ast.spans[body], "function return");
            checkReturnedValueBorrowsAndScratch(body, bodyTy, m_ast.spans[body], /*isFail=*/false);
        }
        popScope(m_ast.spans[body], /*checkNormalExit=*/bodyTy != kNeverType);
        m_curFnIdx = std::numeric_limits<uint32_t>::max();
        m_inKernel = false;
        m_curFailTypes.clear();
        m_curErrorType = kErrorType;
        m_activeCaps.clear();
    }

    void checkTestBody(uint32_t testIdx)
    {
        m_curFnIdx = std::numeric_limits<uint32_t>::max();
        m_curReturnType = kUnitType;
        m_curFailTypes.clear();
        m_curErrorType = kErrorType;
        m_activeCaps = {kCapAlloc, kCapTasks, kCapThreads, kCapBlocking, kCapClock, kCapRng};
        m_capScopeDepth.clear();
        m_loops.clear();
        m_liveLinearTempScopes.clear();
        m_scopeBlocks.clear();
        m_indForStack.clear();
        m_indForControlFlowStack.clear();
        m_forbiddenCapStack.clear();
        m_activeWeakLocks.clear();
        m_localClosureCaptures.clear();
        m_nodeBorrowOrigins.clear();
        m_localBorrowOrigins.clear();
        m_activePins.clear();
        m_checkingWithScratchTarget = false;
        m_activeScratchRegion = 0;
        m_scratchRegionScopeDepth.clear();
        m_nodeScratchRegion.clear();
        m_suppressIdentCaptureAndPinCheck = false;
        m_deferDepth = 0;
        m_deferLoopFloor = 0;
        m_fnScopeFloor = 0;
        pushScope();

        const NodeId decl = m_out.tests[testIdx].declNode;
        const NodeId body = m_ast.a[decl];
        const TypeId bodyTy = checkBlock(body, kUnitType);
        if (bodyTy != kUnitType && bodyTy != kNeverType && bodyTy != kErrorType) {
            checkAssignable(kUnitType, bodyTy, m_ast.spans[body], "test block");
        }
        popScope(m_ast.spans[body], /*checkNormalExit=*/bodyTy != kNeverType);
        m_activeCaps.clear();
    }

    TypeId checkBlock(NodeId blk, TypeId expected)
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return kErrorType;
        }
        pushScope();
        const size_t blockDepth = m_scopes.size();
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        TypeId result = kUnitType;
        bool diverged = false;
        NodeId lastStmt = kInvalidNode;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            const bool isLast = (i + 1 == c);
            const TypeId stTy = checkStmt(st, isLast ? expected : kUnitType, isLast);
            if (stTy == kNeverType) {
                diverged = true;
            }
            result = stTy;
            lastStmt = st;
        }
        if (diverged) {
            result = kNeverType;
        }
        size_t tailDepth = 0;
        uint32_t tailScratchRegion = 0;
        if (!diverged && lastStmt != kInvalidNode && result != kErrorType) {
            if (containsNonEscapingFn(result)) {
                tailDepth = nodeClosureDepth(lastStmt);
                if (tailDepth >= blockDepth) {
                    m_diags.error(
                        "E_SEMA_VIEW_ESCAPE", m_ast.spans[lastStmt],
                        "non-escaping closure captures a local or capability that does not outlive this block");
                    tailDepth = 0;
                }
            }
            const NodeId tailExpr = (m_ast.kinds[lastStmt] == NodeKind::ExprStmt) ? m_ast.a[lastStmt] : lastStmt;
            tailScratchRegion = nodeScratchRegion(tailExpr);
            if (tailScratchRegion == 0) {
                tailScratchRegion = nodeScratchRegion(lastStmt);
            }
            appendNodeBorrowOrigins(blk, tailExpr);
            if (tailExpr != lastStmt) {
                appendNodeBorrowOrigins(blk, lastStmt);
            }
        }
        popScope(m_ast.spans[blk], /*checkNormalExit=*/!diverged);
        setNode(blk, result);
        setNodeClosureDepth(blk, tailDepth);
        setNodeScratchRegion(blk, tailScratchRegion);
        return result;
    }

    bool extractStaticPlacePath(NodeId expr, uint32_t& rootOut, std::vector<std::pair<bool, uint32_t>>& pathOut) const
    {
        if (expr == kInvalidNode) {
            return false;
        }
        switch (m_ast.kinds[expr]) {
        case NodeKind::IdentExpr: {
            const uint32_t lid = lookupLocal(m_ast.names[expr]);
            if (lid == 0) {
                return false;
            }
            rootOut = lid;
            return true;
        }
        case NodeKind::FieldExpr:
            if (!extractStaticPlacePath(m_ast.a[expr], rootOut, pathOut)) {
                return false;
            }
            pathOut.emplace_back(false, m_ast.names[expr]);
            return true;
        case NodeKind::TupleIndexExpr:
            if (!extractStaticPlacePath(m_ast.a[expr], rootOut, pathOut)) {
                return false;
            }
            pathOut.emplace_back(true, m_ast.names[expr]);
            return true;
        default:
            return false;
        }
    }

    bool collectClosureCapturesFromExpr(NodeId expr, std::vector<LambdaCapture>& out) const
    {
        if (expr == kInvalidNode) {
            return false;
        }
        NodeId cur = expr;
        while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::MoveExpr) {
            cur = m_ast.a[cur];
        }
        if (cur == kInvalidNode) {
            return false;
        }
        if (m_out.nodeTargetKinds[cur] == TargetKind::Lambda) {
            out = m_out.lambdas[m_out.nodeTargets[cur]].captures;
            return true;
        }
        if (m_out.nodeTargetKinds[cur] == TargetKind::FnValue) {
            out.clear();
            return true;
        }
        if (m_ast.kinds[cur] == NodeKind::IdentExpr && m_out.nodeTargetKinds[cur] == TargetKind::Local) {
            const uint32_t lid = m_out.nodeTargets[cur];
            if (const auto it = m_localClosureCaptures.find(lid); it != m_localClosureCaptures.end()) {
                out = it->second;
                return true;
            }
        }
        return false;
    }

    TypeId checkStmt(NodeId st, TypeId expected, bool isTail)
    {
        if (st == kInvalidNode) {
            return kErrorType;
        }
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId tyNode = m_ast.b[st];
            const NodeId init = m_ast.c[st];
            const TypeId annot = (tyNode != kInvalidNode) ? resolveType(tyNode) : kErrorType;
            const TypeId initTy = checkExpr(init, annot);
            if (annot != kErrorType) {
                checkAssignable(annot, initTy, m_ast.spans[init], "'let' binding");
            }
            const TypeId bindTy = (annot != kErrorType) ? annot : initTy;
            if (m_inKernel) {
                checkKernelLocalType(bindTy, m_ast.spans[st]);
            }
            consumeValueIfAffine(init);
            bindPattern(pat, bindTy, false);
            if (const auto bit = m_nodeBorrowOrigins.find(init); bit != m_nodeBorrowOrigins.end()) {
                propagatePatternBorrowOrigins(pat, bit->second);
            }
            if (const uint32_t sreg = nodeScratchRegion(init); sreg != 0) {
                propagatePatternScratchRegion(pat, sreg);
            }
            if (bindTy != kErrorType && bindTy != kNeverType && containsNonEscapingFn(bindTy)) {
                propagatePatternClosureDepth(pat, nodeClosureDepth(init));
                if (m_ast.kinds[pat] == NodeKind::PatternPath && m_out.nodeTargetKinds[pat] == TargetKind::Local) {
                    std::vector<LambdaCapture> caps;
                    if (collectClosureCapturesFromExpr(init, caps)) {
                        m_localClosureCaptures[m_out.nodeTargets[pat]] = std::move(caps);
                    }
                }
            }
            const TypeId stmtTy = (initTy == kNeverType) ? kNeverType : kUnitType;
            setNode(st, stmtTy);
            return stmtTy;
        }
        case NodeKind::VarStmt: {
            const SymId name = m_ast.names[st];
            const NodeId tyNode = m_ast.a[st];
            const NodeId init = m_ast.b[st];
            const TypeId annot = (tyNode != kInvalidNode) ? resolveType(tyNode) : kErrorType;
            const TypeId initTy = checkExpr(init, annot);
            if (annot != kErrorType) {
                checkAssignable(annot, initTy, m_ast.spans[init], "'var' binding");
            }
            const TypeId bindTy = (annot != kErrorType) ? annot : initTy;
            if (m_inKernel) {
                checkKernelLocalType(bindTy, m_ast.spans[st]);
            }
            consumeValueIfAffine(init);
            const uint32_t lid = addLocal(name, bindTy, m_ast.spans[st], true, false, false);
            if (const auto bit = m_nodeBorrowOrigins.find(init); bit != m_nodeBorrowOrigins.end()) {
                m_localBorrowOrigins[lid] = bit->second;
            }
            if (const uint32_t sreg = nodeScratchRegion(init); sreg != 0 && lid < m_localScratchRegion.size()) {
                m_localScratchRegion[lid] = sreg;
            }
            if (bindTy != kErrorType && bindTy != kNeverType && containsNonEscapingFn(bindTy)
                && lid < m_localClosureCapDepth.size()) {
                m_localClosureCapDepth[lid] = nodeClosureDepth(init);
                std::vector<LambdaCapture> caps;
                if (collectClosureCapturesFromExpr(init, caps)) {
                    m_localClosureCaptures[lid] = std::move(caps);
                }
            }
            setNode(st, (initTy == kNeverType) ? kNeverType : bindTy, TargetKind::Local, lid);
            return (initTy == kNeverType) ? kNeverType : kUnitType;
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const bool isBareIdent = (m_ast.kinds[lhs] == NodeKind::IdentExpr);
            const bool prevSuppressRead = m_suppressIdentReadTrack;
            m_suppressIdentReadTrack = isBareIdent;
            const TypeId lhsTy = checkExpr(lhs, kErrorType, /*forPlaceWrite=*/true);
            m_suppressIdentReadTrack = prevSuppressRead;
            const uint32_t rootLocal = checkMutablePlace(lhs);
            const bool lhsRootWasMoved = (rootLocal != 0 && rootLocal < m_moved.size() && m_moved[rootLocal]);

            // Runtime evaluates LHS place first, then RHS; forbid mutating/moving a projected LHS root during RHS.
            m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId rhsHint = (lhsTy == kNeverType) ? kErrorType : lhsTy;
            const TypeId rhsTy = checkExpr(rhs, rhsHint);
            if (lhsTy != kNeverType) {
                checkAssignable(lhsTy, rhsTy, m_ast.spans[rhs], "assignment");
            }
            consumeValueIfAffine(rhs);
            const auto rhsMutated = std::move(m_mutatedTrackers.back().locals);
            m_mutatedTrackers.pop_back();

            if (rhsTy != kErrorType && rhsTy != kNeverType && containsNonEscapingFn(rhsTy) && rootLocal != 0
                && rootLocal < m_localScopeDepth.size()) {
                const size_t rhsDepth = nodeClosureDepth(rhs);
                const size_t destDepth = m_out.locals[rootLocal].isInoutParam ? 0 : m_localScopeDepth[rootLocal];
                if (rhsDepth > destDepth) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[rhs],
                                  "cannot assign non-escaping closure to outer variable '"
                                      + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                      + "' because it captures a shorter-lived local or capability");
                } else if (rootLocal < m_localClosureCapDepth.size()) {
                    m_localClosureCapDepth[rootLocal] = std::max(m_localClosureCapDepth[rootLocal], rhsDepth);
                    if (isBareIdent) {
                        std::vector<LambdaCapture> caps;
                        if (collectClosureCapturesFromExpr(rhs, caps)) {
                            auto& dst = m_localClosureCaptures[rootLocal];
                            dst.insert(dst.end(), caps.begin(), caps.end());
                        } else {
                            m_localClosureCaptures.erase(rootLocal);
                        }
                    } else {
                        std::vector<LambdaCapture> caps;
                        if (collectClosureCapturesFromExpr(rhs, caps)) {
                            auto& dst = m_localClosureCaptures[rootLocal];
                            dst.insert(dst.end(), caps.begin(), caps.end());
                        }
                    }
                }
            }

            if (!isBareIdent && rootLocal != 0 && rhsMutated.contains(rootLocal)) {
                if (!lhsRootWasMoved && rootLocal < m_moved.size() && m_moved[rootLocal]) {
                    m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[lhs],
                                  "use of moved value '" + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                      + "'");
                } else {
                    m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[rhs],
                                  "cannot mutate '" + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                      + "' while assigning to one of its elements or fields");
                }
            }

            if (rhsTy != kErrorType && rhsTy != kNeverType && containsScopeOrTask(rhsTy) && rootLocal != 0
                && rootLocal < m_localScopeDepth.size() && !m_scopeBlocks.empty()
                && m_localScopeDepth[rootLocal] < m_scopeBlocks.back().scopeBlockDepth) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[rhs],
                              "cannot assign 'ScopeHandle' or 'Task' to variable '"
                                  + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                  + "' outside its defining 'scope' block");
            }

            if (rhsTy != kErrorType && rhsTy != kNeverType && rootLocal != 0 && rootLocal < m_localScopeDepth.size()) {
                const uint32_t rhsReg = nodeScratchRegion(rhs);
                if (rhsReg != 0) {
                    const auto dit = m_scratchRegionScopeDepth.find(rhsReg);
                    const size_t regDepth = (dit != m_scratchRegionScopeDepth.end()) ? dit->second : 0;
                    const size_t destDepth = m_out.locals[rootLocal].isInoutParam ? 0 : m_localScopeDepth[rootLocal];
                    if (destDepth < regDepth) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[rhs],
                                      "cannot assign scratch arena value to outer variable '"
                                          + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                          + "' outside its 'with Scratch' block");
                    } else if (rootLocal < m_localScratchRegion.size()) {
                        if (isBareIdent) {
                            m_localScratchRegion[rootLocal] = rhsReg;
                        } else {
                            mergeLocalScratchRegion(rootLocal, rhsReg);
                        }
                    }
                } else if (isBareIdent && rootLocal < m_localScratchRegion.size()) {
                    m_localScratchRegion[rootLocal] = 0;
                }
            }

            checkPinnedBorrowConflict(rootLocal, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                      m_ast.spans[lhs]);
            const bool isRefAliasBinding = rootLocal != 0 && rootLocal < m_out.locals.size()
                && m_out.locals[rootLocal].isInoutParam && !m_out.locals[rootLocal].isParam;
            recordMutatedLocal(rootLocal, m_ast.spans[lhs], std::numeric_limits<uint32_t>::max(), "mutated",
                               /*walkOrigins=*/!isBareIdent || isRefAliasBinding);
            recordLambdaCapture(rootLocal, CaptureMode::Inout, m_ast.spans[lhs]);
            if (rhsTy != kNeverType && rootLocal != 0) {
                if (isBareIdent && !isRefAliasBinding) {
                    if (const auto bit = m_nodeBorrowOrigins.find(rhs); bit != m_nodeBorrowOrigins.end()) {
                        m_localBorrowOrigins[rootLocal] = bit->second;
                    } else {
                        m_localBorrowOrigins.erase(rootLocal);
                    }
                    if (rootLocal < m_borrowInvalidated.size()) {
                        m_borrowInvalidated[rootLocal] = BorrowInvalidation{};
                    }
                } else if (const auto bit = m_nodeBorrowOrigins.find(rhs); bit != m_nodeBorrowOrigins.end()) {
                    unionLocalBorrowOrigins(rootLocal, bit->second);
                }
            }
            if (!isBareIdent && lhsTy != kErrorType && lhsTy != kNeverType && m_out.types.isLinear(lhsTy)) {
                m_diags.error("E_SEMA_LINEAR_OVERWRITE", m_ast.spans[lhs],
                              "cannot overwrite live linear field or element of type '"
                                  + m_out.types.format(lhsTy, m_strings) + "'");
            }
            if (isBareIdent && rhsTy != kNeverType && rootLocal != 0 && rootLocal < m_moved.size()) {
                if (m_out.types.isLinear(m_out.locals[rootLocal].type) && !lhsRootWasMoved && !m_moved[rootLocal]) {
                    m_diags.error("E_SEMA_LINEAR_OVERWRITE", m_ast.spans[lhs],
                                  "cannot overwrite live linear variable '"
                                      + std::string(m_strings.view(m_out.locals[rootLocal].name))
                                      + "' before consuming it");
                }
                m_moved[rootLocal] = false;
            }
            const TypeId stmtTy = (lhsTy == kNeverType || rhsTy == kNeverType) ? kNeverType : kUnitType;
            setNode(st, stmtTy);
            return stmtTy;
        }
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt: {
            if (m_inKernel) {
                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[st],
                              "'@kernel' functions forbid 'defer' and 'errdefer' statements");
            }
            const bool isErrOnly = (m_ast.kinds[st] == NodeKind::ErrDeferStmt);
            const size_t outerLocalLimit = m_out.locals.size();
            const std::vector<bool> savedMoved = m_moved;
            const auto savedBorrowOrigins = m_localBorrowOrigins;
            const size_t prevLoopFloor = m_deferLoopFloor;
            if (m_deferDepth == 0) {
                m_deferLoopFloor = m_loops.size();
            }
            ++m_deferDepth;
            m_callArgTrackers.push_back(CallArgTracker{outerLocalLimit, {}, {}, {}, true});
            m_mutatedTrackers.push_back(CallArgTracker{outerLocalLimit, {}, {}, {}, false});
            const NodeId expr = m_ast.a[st];
            const TypeId ty = checkExpr(expr, kUnitType);
            if (ty != kErrorType && ty != kNeverType && m_out.types.isLinear(ty)) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[expr],
                              "cannot discard linear value of type '" + m_out.types.format(ty, m_strings)
                                  + "' in deferred expression");
            }
            if (ty != kUnitType && ty != kNeverType) {
                consumeValueIfAffine(expr);
            }
            auto touchedReads = std::move(m_callArgTrackers.back().locals);
            auto touchedMuts = std::move(m_callArgTrackers.back().mutLocals);
            m_callArgTrackers.pop_back();
            for (uint32_t ml : m_mutatedTrackers.back().mutLocals) {
                touchedMuts.insert(ml);
            }
            auto touchedRebinds = std::move(m_mutatedTrackers.back().rebindLocals);
            m_mutatedTrackers.pop_back();
            --m_deferDepth;
            m_deferLoopFloor = prevLoopFloor;
            m_localBorrowOrigins = savedBorrowOrigins;

            DeferEntry entry;
            entry.expr = expr;
            entry.span = m_ast.spans[st];
            entry.isErrOnly = isErrOnly;
            for (size_t lid = 1; lid < outerLocalLimit && lid < m_moved.size(); ++lid) {
                if (!savedMoved[lid] && m_moved[lid]) {
                    entry.movedLocals.push_back(static_cast<uint32_t>(lid));
                }
            }
            for (uint32_t ml : touchedMuts) {
                if (std::find(entry.movedLocals.begin(), entry.movedLocals.end(), ml) == entry.movedLocals.end()) {
                    entry.mutLocals.push_back(ml);
                }
            }
            for (uint32_t rl : touchedRebinds) {
                if (std::find(entry.movedLocals.begin(), entry.movedLocals.end(), rl) == entry.movedLocals.end()
                    && std::find(entry.mutLocals.begin(), entry.mutLocals.end(), rl) == entry.mutLocals.end()) {
                    entry.rebindLocals.push_back(rl);
                }
            }
            for (uint32_t rl : touchedReads) {
                if (std::find(entry.movedLocals.begin(), entry.movedLocals.end(), rl) == entry.movedLocals.end()
                    && std::find(entry.mutLocals.begin(), entry.mutLocals.end(), rl) == entry.mutLocals.end()) {
                    entry.readLocals.push_back(rl);
                }
            }
            restoreMovedPrefix(savedMoved);
            if (!m_scopes.empty()) {
                m_scopes.back().defers.push_back(std::move(entry));
            }
            setNode(st, kUnitType);
            return kUnitType;
        }
        case NodeKind::WithStmt: {
            if (m_inKernel) {
                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[st],
                              "'@kernel' functions forbid 'with' capability blocks");
            }
            const uint32_t bs = m_ast.a[st];
            const uint32_t bc = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            std::vector<CapId> boundCaps;
            bool diverged = false;
            uint32_t newScratchRegion = 0;
            size_t pushedPins = 0;
            for (uint32_t i = 0; i < bc; ++i) {
                const NodeId bind = listItem(bs, i);
                if (bind == kInvalidNode || m_ast.kinds[bind] != NodeKind::CapBind) {
                    continue;
                }
                const std::string_view capPath = m_strings.view(m_ast.names[bind]);
                const CapId cid = lookupCapByPath(capPath, m_ast.spans[bind], /*reportUnknown=*/true);
                const NodeId valNode = m_ast.a[bind];
                if (cid == kInvalidCap) {
                    (void)checkExpr(valNode, kErrorType);
                    continue;
                }
                if (cid == kCapScratch) {
                    if ((m_ast.flags[bind] & kFlagInout) == 0) {
                        m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[bind],
                                      "'with Scratch = inout arena' requires `inout` on the BumpArena binding");
                    }
                    uint32_t staticRoot = 0;
                    std::vector<std::pair<bool, uint32_t>> staticPath;
                    const bool isPurePlace = extractStaticPlacePath(valNode, staticRoot, staticPath);
                    const bool prevCheckingScratch = m_checkingWithScratchTarget;
                    if (isPurePlace) {
                        m_checkingWithScratchTarget = true;
                    }
                    const TypeId valTy = checkExpr(valNode, kBumpArenaType);
                    m_checkingWithScratchTarget = prevCheckingScratch;
                    if (valTy == kNeverType) {
                        diverged = true;
                    }
                    checkAssignable(kBumpArenaType, valTy, m_ast.spans[valNode], "'with Scratch' arena binding");
                    const uint32_t arenaLid = checkMutablePlace(valNode);
                    checkPinnedBorrowConflict(arenaLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                              m_ast.spans[valNode]);
                    m_checkingWithScratchTarget = true;
                    recordMutatedLocal(arenaLid, m_ast.spans[valNode], std::numeric_limits<uint32_t>::max(),
                                       "borrowed by 'with Scratch'");
                    m_checkingWithScratchTarget = prevCheckingScratch;
                    recordLambdaCapture(arenaLid, CaptureMode::Inout, m_ast.spans[valNode]);
                    if (arenaLid != 0) {
                        m_activePins.push_back(ActivePin{arenaLid, true, "'with Scratch'", 0});
                        ++pushedPins;
                    }
                    newScratchRegion = ++m_nextScratchRegion;
                    setNode(bind, kBumpArenaType, TargetKind::CapHandlerLit, cid);
                    boundCaps.push_back(cid);
                    continue;
                }
                const TypeId expectedHandler = m_out.caps[cid].handlerType;
                const TypeId valTy = checkExpr(valNode, expectedHandler);
                if (valTy == kNeverType) {
                    diverged = true;
                }
                checkAssignable(expectedHandler, valTy, m_ast.spans[valNode],
                                "'with " + m_out.caps[cid].nameStr + "' capability binding");
                if (const auto bit = m_nodeBorrowOrigins.find(valNode); bit != m_nodeBorrowOrigins.end()) {
                    const std::string pinCtx = "'with " + m_out.caps[cid].nameStr + "'";
                    std::unordered_set<uint32_t> pinnedMut;
                    std::unordered_set<uint32_t> pinnedRead;
                    for (const auto& orig : bit->second) {
                        std::vector<std::pair<uint32_t, uint32_t>> owners;
                        std::unordered_set<uint32_t> vis;
                        collectAffectedOwners(orig.ownerLocalId, orig.colIndex, owners, vis);
                        for (const auto& [oLid, oCol] : owners) {
                            if (oLid == 0) {
                                continue;
                            }
                            const bool isMutPin = orig.isMut;
                            if (isMutPin) {
                                if (!pinnedMut.insert(oLid).second) {
                                    continue;
                                }
                            } else {
                                if (pinnedMut.contains(oLid) || !pinnedRead.insert(oLid).second) {
                                    continue;
                                }
                            }
                            checkPinnedBorrowConflict(oLid, oCol, isMutPin, m_ast.spans[valNode]);
                            if (isMutPin) {
                                recordMutatedLocal(oLid, m_ast.spans[valNode], oCol, "borrowed by " + pinCtx);
                            }
                            m_activePins.push_back(ActivePin{oLid, isMutPin, pinCtx, 0});
                            ++pushedPins;
                        }
                    }
                }
                setNode(bind, expectedHandler, TargetKind::CapHandlerLit, cid);
                boundCaps.push_back(cid);
            }
            const auto savedCaps = m_activeCaps;
            const auto savedCapDepth = m_capScopeDepth;
            const uint32_t savedScratchRegion = m_activeScratchRegion;
            std::unordered_set<CapId> savedLocalCaps;
            if (!m_lambdaStack.empty()) {
                savedLocalCaps = m_lambdaStack.back().locallyProvidedCaps;
            }
            const size_t withBlockDepth = m_scopes.size() + 1;
            for (CapId cid : boundCaps) {
                m_activeCaps.insert(cid);
                m_capScopeDepth[cid] = withBlockDepth;
                if (!m_lambdaStack.empty()) {
                    m_lambdaStack.back().locallyProvidedCaps.insert(cid);
                }
            }
            if (newScratchRegion != 0) {
                m_activeScratchRegion = newScratchRegion;
                m_scratchRegionScopeDepth[newScratchRegion] = withBlockDepth;
            }
            const TypeId bodyTy = checkBlock(body, isTail ? expected : kUnitType);
            if (newScratchRegion != 0 && isTail && bodyTy != kNeverType && bodyTy != kErrorType) {
                const uint32_t bodyReg = nodeScratchRegion(body);
                if (bodyReg == newScratchRegion || containsTempArena(bodyTy)) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[body],
                                  "scratch arena value of type '" + m_out.types.format(bodyTy, m_strings)
                                      + "' cannot escape its 'with Scratch' block");
                }
            }
            m_activeCaps = savedCaps;
            m_capScopeDepth = savedCapDepth;
            m_activeScratchRegion = savedScratchRegion;
            while (pushedPins > 0) {
                m_activePins.pop_back();
                --pushedPins;
            }
            if (!m_lambdaStack.empty()) {
                m_lambdaStack.back().locallyProvidedCaps = std::move(savedLocalCaps);
            }
            const TypeId resTy = (diverged || bodyTy == kNeverType) ? kNeverType : (isTail ? bodyTy : kUnitType);
            setNode(st, resTy);
            if (isTail) {
                setNodeClosureDepth(st, nodeClosureDepth(body));
                setNodeScratchRegion(st, nodeScratchRegion(body));
                appendNodeBorrowOrigins(st, body);
            }
            return resTy;
        }
        case NodeKind::ScopeStmt: {
            if (m_inKernel) {
                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[st],
                              "'@kernel' functions forbid 'scope' blocks");
            }
            checkNeedsSatisfied({kCapTasks}, m_ast.spans[st], "scope");
            m_out.usesConcurrency = true;
            const SymId handleName = m_ast.names[st];
            const NodeId body = m_ast.a[st];

            pushScope();
            const size_t scopeBlockDepth = m_scopes.size();
            const uint32_t handleLid = addLocal(handleName, kScopeHandleType, m_ast.spans[st], /*isMut=*/true,
                                                /*isInoutParam=*/false, /*isParam=*/false);
            m_scopeBlocks.push_back(ScopeBlockFrame{handleLid, scopeBlockDepth, {}});

            const TypeId bodyTy = checkBlock(body, isTail ? expected : kUnitType);
            if (bodyTy != kErrorType && bodyTy != kNeverType && containsScopeOrTask(bodyTy)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[body],
                              "'scope' block cannot return 'ScopeHandle' or 'Task' value of type '"
                                  + m_out.types.format(bodyTy, m_strings) + "'");
            }
            if (isTail && bodyTy != kErrorType && bodyTy != kNeverType && containsNonEscapingFn(bodyTy)
                && nodeClosureDepth(body) >= scopeBlockDepth) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[body],
                              "non-escaping closure cannot escape its enclosing 'scope' block");
            }

            m_scopeBlocks.pop_back();
            popScope(m_ast.spans[body], /*checkNormalExit=*/bodyTy != kNeverType);

            const auto scopeIdx = static_cast<uint32_t>(m_out.scopeStmts.size());
            m_out.scopeStmts.push_back(ScopeStmtInfo{handleLid});
            const TypeId resTy = (bodyTy == kNeverType) ? kNeverType : (isTail ? bodyTy : kUnitType);
            setNode(st, resTy);
            m_out.nodeTargets[st] = scopeIdx;
            if (isTail) {
                setNodeClosureDepth(st, nodeClosureDepth(body));
            }
            return resTy;
        }
        case NodeKind::WeakStmt: {
            if (m_inKernel) {
                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[st],
                              "'@kernel' functions forbid 'weak_section' blocks");
            }
            m_out.usesConcurrency = true;
            const SymId dataName = m_ast.names[st];
            const NodeId lockExpr = m_ast.a[st];
            const NodeId fastBlock = m_ast.b[st];
            const NodeId upgBlock = m_ast.c[st];

            if (lockExpr != kInvalidNode && m_ast.kinds[lockExpr] == NodeKind::MoveExpr) {
                m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[lockExpr],
                              "cannot 'move' WeakLock into 'weak_section'; it borrows the lock");
            }
            const TypeId lockTy = checkExpr(lockExpr, kErrorType);
            TypeId innerTy = kErrorType;
            if (lockTy != kErrorType && lockTy != kNeverType) {
                if (m_out.types.kindOf(lockTy) == TypeKind::WeakLock) {
                    innerTy = m_out.types.weakLockInfo(lockTy).inner;
                } else {
                    m_diags.error("E_SEMA_WEAKLOCK_INVALID", m_ast.spans[lockExpr],
                                  "'weak_section' expects a WeakLock[T], got '" + m_out.types.format(lockTy, m_strings)
                                      + "'");
                }
            }
            const uint32_t lockRoot = rootLocalOf(lockExpr);
            const bool lockWasMoved = (lockRoot != 0 && lockRoot < m_moved.size() && m_moved[lockRoot]);
            if (lockRoot != 0
                && std::find(m_activeWeakLocks.begin(), m_activeWeakLocks.end(), lockRoot) != m_activeWeakLocks.end()) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[lockExpr],
                              "WeakLock '" + std::string(m_strings.view(m_out.locals[lockRoot].name))
                                  + "' is non-reentrant and already locked in an enclosing 'weak_section'");
            }

            if (lockRoot != 0) {
                m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            }
            const TypeId fastTy = checkBlock(fastBlock, kUnitType);

            pushScope();
            const uint32_t dataLid = addLocal(dataName, innerTy, m_ast.spans[st], /*isMut=*/true,
                                              /*isInoutParam=*/true, /*isParam=*/false);
            if (lockRoot != 0) {
                m_activeWeakLocks.push_back(lockRoot);
            }
            const TypeId upgTy = checkBlock(upgBlock, isTail ? expected : kUnitType);
            if (lockRoot != 0) {
                m_activeWeakLocks.pop_back();
            }
            popScope(m_ast.spans[upgBlock], /*checkNormalExit=*/upgTy != kNeverType);

            if (lockRoot != 0) {
                const auto mutated = std::move(m_mutatedTrackers.back().locals);
                m_mutatedTrackers.pop_back();
                if (!lockWasMoved && lockRoot < m_moved.size() && m_moved[lockRoot]) {
                    m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[st],
                                  "cannot move WeakLock '" + std::string(m_strings.view(m_out.locals[lockRoot].name))
                                      + "' inside its own 'weak_section'");
                } else if (mutated.contains(lockRoot)) {
                    m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[st],
                                  "cannot mutate WeakLock '" + std::string(m_strings.view(m_out.locals[lockRoot].name))
                                      + "' inside its own 'weak_section'");
                }
            }

            const auto weakIdx = static_cast<uint32_t>(m_out.weakStmts.size());
            m_out.weakStmts.push_back(WeakStmtInfo{lockTy, dataLid});
            const bool diverged = (lockTy == kNeverType || fastTy == kNeverType || upgTy == kNeverType);
            const TypeId resTy = diverged ? kNeverType : (isTail ? upgTy : kUnitType);
            setNode(st, resTy);
            m_out.nodeTargets[st] = weakIdx;
            if (isTail && !diverged) {
                setNodeClosureDepth(st, nodeClosureDepth(upgBlock));
            }
            return resTy;
        }
        case NodeKind::ReturnStmt: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[st],
                              "'return' is forbidden inside a 'defer' or 'errdefer' statement");
            }
            if (!m_indForControlFlowStack.empty()) {
                m_diags.error("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW", m_ast.spans[st],
                              "'return' is forbidden inside an 'independent for' loop");
            }
            const NodeId val = m_ast.a[st];
            TypeId valTy = kUnitType;
            if (m_curReturnType == kErrorType && !m_lambdaStack.empty()) {
                const TypeId hint =
                    m_lambdaStack.back().hasInferredRet ? m_lambdaStack.back().inferredRetType : kErrorType;
                if (val != kInvalidNode) {
                    valTy = checkExpr(val, hint);
                    checkReturnedValueBorrowsAndScratch(val, valTy, m_ast.spans[val], /*isFail=*/false);
                    consumeValueIfAffine(val);
                }
                if (valTy != kNeverType && valTy != kErrorType) {
                    auto& frame = m_lambdaStack.back();
                    if (!frame.hasInferredRet) {
                        frame.inferredRetType = valTy;
                        frame.hasInferredRet = true;
                    } else {
                        checkAssignable(frame.inferredRetType, valTy, m_ast.spans[val != kInvalidNode ? val : st],
                                        "return statement");
                    }
                }
            } else if (val != kInvalidNode) {
                valTy = checkExpr(val, m_curReturnType);
                checkAssignable(m_curReturnType, valTy, m_ast.spans[val], "return statement");
                checkReturnedValueBorrowsAndScratch(val, valTy, m_ast.spans[val], /*isFail=*/false);
                consumeValueIfAffine(val);
            } else if (m_curReturnType != kUnitType && m_curReturnType != kErrorType) {
                m_diags.error("E_SEMA_MISSING_RETURN_VALUE", m_ast.spans[st],
                              "expected return value of type '" + m_out.types.format(m_curReturnType, m_strings) + "'");
            }
            if (valTy != kNeverType) {
                (void)checkExitEdge(m_fnScopeFloor, /*isErrorExit=*/false, m_ast.spans[st]);
            }
            setNode(st, kNeverType);
            return kNeverType;
        }
        case NodeKind::BreakStmt: {
            const SymId label = m_ast.names[st];
            bool hasLoop = false;
            size_t lfIdx = 0;
            if (m_loops.empty()) {
                m_diags.error("E_SEMA_OUTSIDE_LOOP", m_ast.spans[st], "'break' is only valid inside a loop");
            } else {
                const LoopFrame* lf = findLoopFrame(label, &lfIdx);
                if (lf == nullptr) {
                    m_diags.error("E_SEMA_UNKNOWN_LABEL", m_ast.spans[st],
                                  "unknown loop label '@" + std::string(m_strings.view(label)) + "'");
                } else {
                    hasLoop = true;
                    if (m_deferDepth > 0 && lfIdx < m_deferLoopFloor) {
                        m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[st],
                                      "'break' cannot escape a 'defer' or 'errdefer' statement");
                    }
                    if (!m_indForControlFlowStack.empty() && lfIdx <= m_indForControlFlowStack.back()) {
                        m_diags.error("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW", m_ast.spans[st],
                                      "'break' is forbidden inside an 'independent for' loop");
                    }
                }
            }
            TypeId brkValTy = kUnitType;
            if (m_ast.a[st] != kInvalidNode) {
                brkValTy = checkExpr(m_ast.a[st], kErrorType);
            }
            if (hasLoop && brkValTy != kNeverType) {
                const size_t targetDepth = m_loops[lfIdx].scopeDepth;
                std::vector<BorrowInvalidation> afterBreakInv;
                const std::vector<bool> afterBreak =
                    checkExitEdge(targetDepth, /*isErrorExit=*/false, m_ast.spans[st], &afterBreakInv);
                LoopFrame& frame = m_loops[lfIdx];
                if (!frame.sawBreak) {
                    frame.movedAtBreak = afterBreak;
                    frame.borrowInvalidatedAtBreak = std::move(afterBreakInv);
                    frame.sawBreak = true;
                } else {
                    checkLinearBranchAgreement(frame.movedAtBreak, afterBreak, frame.movedBefore.size(),
                                               m_ast.spans[st], "'break' paths");
                    mergeMovedIntoPrefix(frame.movedAtBreak, afterBreak);
                    mergeBorrowInvalidatedIntoPrefix(frame.borrowInvalidatedAtBreak, afterBreakInv);
                }
            }
            setNode(st, kNeverType);
            return kNeverType;
        }
        case NodeKind::ContinueStmt: {
            const SymId label = m_ast.names[st];
            if (m_loops.empty()) {
                m_diags.error("E_SEMA_OUTSIDE_LOOP", m_ast.spans[st], "'continue' is only valid inside a loop");
            } else {
                size_t lfIdx = 0;
                if (const LoopFrame* lf = findLoopFrame(label, &lfIdx)) {
                    if (m_deferDepth > 0 && lfIdx < m_deferLoopFloor) {
                        m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[st],
                                      "'continue' cannot escape a 'defer' or 'errdefer' statement");
                    }
                    if (!m_indForControlFlowStack.empty() && lfIdx < m_indForControlFlowStack.back()) {
                        m_diags.error("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW", m_ast.spans[st],
                                      "'continue' cannot escape an 'independent for' loop");
                    }
                    std::vector<BorrowInvalidation> afterContInv;
                    const std::vector<bool> afterCont =
                        checkExitEdge(lf->scopeDepth, /*isErrorExit=*/false, m_ast.spans[st], &afterContInv);
                    LoopFrame& frame = m_loops[lfIdx];
                    if (!frame.sawContinue) {
                        frame.borrowInvalidatedAtContinue = std::move(afterContInv);
                        frame.sawContinue = true;
                    } else {
                        mergeBorrowInvalidatedIntoPrefix(frame.borrowInvalidatedAtContinue, afterContInv);
                    }
                    const auto savedCurInv = m_borrowInvalidated;
                    restoreBorrowInvalidatedPrefix(frame.borrowInvalidatedAtContinue);
                    checkLoopBackEdgeMoves(frame, afterCont, m_ast.spans[st]);
                    restoreBorrowInvalidatedPrefix(savedCurInv);
                } else {
                    m_diags.error("E_SEMA_UNKNOWN_LABEL", m_ast.spans[st],
                                  "unknown loop label '@" + std::string(m_strings.view(label)) + "'");
                }
            }
            setNode(st, kNeverType);
            return kNeverType;
        }
        case NodeKind::ForStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId iter = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            const bool isInoutFor = (m_ast.flags[st] & kFlagInout) != 0;
            const bool isIndependent = (m_ast.flags[st] & kFlagIndependent) != 0;
            TypeId elemTy = kErrorType;
            bool iterDiverged = false;
            uint32_t iterInoutGuardRoot = 0;
            if (iter != kInvalidNode && m_ast.kinds[iter] == NodeKind::RangeExpr) {
                elemTy = checkRangeExpr(iter);
                if (m_inKernel) {
                    checkKernelLocalType(elemTy, m_ast.spans[iter]);
                }
                if (elemTy == kNeverType) {
                    iterDiverged = true;
                }
                if (isInoutFor) {
                    m_diags.error("E_SEMA_NOT_ITERABLE", m_ast.spans[iter], "'for inout' cannot iterate over a range");
                }
            } else {
                if (m_inKernel) {
                    m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[st],
                                  "'@kernel' functions forbid non-range 'for' loops");
                }
                const TypeId iterTy = checkExpr(iter, kErrorType);
                if (iterTy == kNeverType) {
                    iterDiverged = true;
                    elemTy = kNeverType;
                } else if (m_out.types.kindOf(iterTy) == TypeKind::Array) {
                    elemTy = m_out.types.arrayInfo(iterTy).elem;
                    if (isInoutFor) {
                        if (isPackedFieldProjection(iter)) {
                            m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[iter],
                                          "cannot take 'inout' borrow of field inside '@packed' struct");
                        } else if (isStridedStd140ArrayField(iter)) {
                            m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[iter],
                                          "cannot take contiguous 'inout' borrow of strided '@layout(std140)' array");
                        }
                        const uint32_t arrLid = checkMutablePlace(iter);
                        iterInoutGuardRoot = arrLid;
                        checkPinnedBorrowConflict(arrLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                                  m_ast.spans[iter]);
                        recordMutatedLocal(arrLid, m_ast.spans[iter]);
                        recordLambdaCapture(arrLid, CaptureMode::Inout, m_ast.spans[iter]);
                    } else if (elemTy != kErrorType && !m_out.types.isPlain(elemTy)) {
                        m_diags.error("E_SEMA_FOR_NON_PLAIN", m_ast.spans[iter],
                                      "cannot iterate by value over array of non-Plain type '"
                                          + m_out.types.format(elemTy, m_strings) + "'");
                    }
                } else if (m_out.types.kindOf(iterTy) == TypeKind::ViewSlice) {
                    const auto& vs = m_out.types.viewSliceInfo(iterTy);
                    elemTy = vs.elem;
                    if (isInoutFor) {
                        if (!vs.isMut) {
                            m_diags.error("E_SEMA_IMMUTABLE_ASSIGN", m_ast.spans[iter],
                                          "'for inout' requires a mutable slice (`view mut [T]`)");
                        }
                        const uint32_t sliceRoot = rootLocalOf(iter);
                        iterInoutGuardRoot = sliceRoot;
                        if (sliceRoot != 0) {
                            checkPinnedBorrowConflict(sliceRoot, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                                      m_ast.spans[iter]);
                            recordMutatedLocal(sliceRoot, m_ast.spans[iter]);
                            recordLambdaCapture(sliceRoot, CaptureMode::Inout, m_ast.spans[iter]);
                        } else {
                            const auto origins =
                                collectExprBorrowOrigins(iter, /*forceMut=*/true, /*forceImmut=*/false);
                            for (const auto& orig : origins) {
                                if (orig.ownerLocalId != 0) {
                                    checkPinnedBorrowConflict(orig.ownerLocalId, orig.colIndex, /*isMut=*/true,
                                                              m_ast.spans[iter]);
                                    recordMutatedLocal(orig.ownerLocalId, m_ast.spans[iter], orig.colIndex);
                                    recordLambdaCapture(orig.ownerLocalId, CaptureMode::Inout, m_ast.spans[iter]);
                                }
                            }
                        }
                    } else if (elemTy != kErrorType && !m_out.types.isPlain(elemTy)) {
                        m_diags.error("E_SEMA_FOR_NON_PLAIN", m_ast.spans[iter],
                                      "cannot iterate by value over slice of non-Plain type '"
                                          + m_out.types.format(elemTy, m_strings) + "'");
                    }
                } else if (iterTy == kStrType) {
                    elemTy = kU8Type;
                    if (isInoutFor) {
                        m_diags.error("E_SEMA_IMMUTABLE_ASSIGN", m_ast.spans[iter],
                                      "'for inout' cannot mutate immutable 'Str'");
                    }
                } else if (iterTy != kErrorType) {
                    m_diags.error("E_SEMA_NOT_ITERABLE", m_ast.spans[iter],
                                  "type '" + m_out.types.format(iterTy, m_strings) + "' is not iterable in 'for' loop");
                }
            }
            if (isIndependent && elemTy != kErrorType && elemTy != kNeverType) {
                if (isInoutFor && !m_out.types.isSend(elemTy)) {
                    m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[iter],
                                  "'independent for inout' requires Send element type, got '"
                                      + m_out.types.format(elemTy, m_strings) + "'");
                } else if (!isInoutFor && !m_out.types.isShare(elemTy)) {
                    m_diags.error("E_SEMA_NOT_SHARE", m_ast.spans[iter],
                                  "'independent for' requires Share element type, got '"
                                      + m_out.types.format(elemTy, m_strings) + "'");
                }
            }
            NodeId iterUnwrapped = iter;
            while (iterUnwrapped != kInvalidNode && m_ast.kinds[iterUnwrapped] == NodeKind::MoveExpr) {
                iterUnwrapped = m_ast.a[iterUnwrapped];
            }
            const uint32_t iterColRoot =
                (iterUnwrapped != kInvalidNode && m_out.nodeTargetKinds[iterUnwrapped] == TargetKind::TableColField)
                ? rootLocalOf(iterUnwrapped)
                : 0;
            const uint32_t iterGuardRoot = (iterColRoot != 0) ? iterColRoot : iterInoutGuardRoot;
            const bool iterGuardWasMoved =
                (iterGuardRoot != 0 && iterGuardRoot < m_moved.size() && m_moved[iterGuardRoot]);
            const size_t outerLocalLimit = m_out.locals.size();
            const TypeId checkedIterTy =
                (iter != kInvalidNode && iter < m_out.nodeTypes.size()) ? m_out.nodeTypes[iter] : kErrorType;
            const bool shouldPinIterOwners = isInoutFor
                || (iterUnwrapped != kInvalidNode && m_out.nodeTargetKinds[iterUnwrapped] == TargetKind::TableColField)
                || (checkedIterTy != kErrorType
                    && (m_out.types.kindOf(checkedIterTy) == TypeKind::ViewSlice || checkedIterTy == kStrType));
            std::vector<BorrowOrigin> iterBorrowOrigins;
            if (shouldPinIterOwners && iter != kInvalidNode && m_ast.kinds[iter] != NodeKind::RangeExpr) {
                iterBorrowOrigins = collectExprBorrowOrigins(iter, /*forceMut=*/isInoutFor, /*forceImmut=*/!isInoutFor);
            }
            pushScope();
            uint32_t forBindLid = 0;
            if (isInoutFor) {
                if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternPath && m_ast.b[pat] == 0
                    && m_strings.view(m_ast.names[pat]).find('.') == std::string_view::npos) {
                    const uint32_t lid = addLocal(m_ast.names[pat], elemTy, m_ast.spans[pat], /*isMut=*/true,
                                                  /*isInoutParam=*/true, /*isParam=*/false);
                    forBindLid = lid;
                    if (!iterBorrowOrigins.empty()) {
                        m_localBorrowOrigins[lid] = iterBorrowOrigins;
                    }
                    setNode(pat, elemTy, TargetKind::Local, lid);
                } else if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternWild) {
                    setNode(pat, elemTy);
                } else {
                    m_diags.error("E_SEMA_UNSUPPORTED_PATTERN", m_ast.spans[pat],
                                  "'for inout' requires a single variable binding or '_'");
                    setNode(pat, elemTy);
                }
            } else {
                bindPattern(pat, elemTy, false);
            }
            size_t pushedForPins = 0;
            if (shouldPinIterOwners) {
                std::unordered_set<uint32_t> pinnedOwners;
                auto addPinTransitive = [&](uint32_t lid) {
                    std::vector<std::pair<uint32_t, uint32_t>> affected;
                    std::unordered_set<uint32_t> vis;
                    collectAffectedOwners(lid, std::numeric_limits<uint32_t>::max(), affected, vis);
                    for (const auto& [affLid, affCol] : affected) {
                        (void)affCol;
                        if (affLid != 0 && affLid != forBindLid && pinnedOwners.insert(affLid).second) {
                            m_activePins.push_back(ActivePin{
                                affLid, isInoutFor, isInoutFor ? "'for inout' loop" : "'for' loop", forBindLid});
                            ++pushedForPins;
                        }
                    }
                };
                for (const auto& bo : iterBorrowOrigins) {
                    addPinTransitive(bo.ownerLocalId);
                }
                if (iterGuardRoot != 0) {
                    addPinTransitive(iterGuardRoot);
                }
            }
            const std::vector<bool> saved = m_moved;
            const std::vector<BorrowInvalidation> savedInvFull = m_borrowInvalidated;
            std::vector<bool> savedInv(m_borrowInvalidated.size(), false);
            for (size_t bi = 0; bi < m_borrowInvalidated.size(); ++bi) {
                savedInv[bi] = m_borrowInvalidated[bi].invalidated;
            }
            const size_t loopIdx = m_loops.size();
            m_loops.push_back(LoopFrame{kInvalidSym,
                                        m_scopes.size(),
                                        /*isForLoop=*/true,
                                        saved,
                                        {},
                                        false,
                                        {},
                                        {},
                                        savedInv,
                                        {},
                                        {},
                                        false});
            if (iterGuardRoot != 0) {
                m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            }
            if (isIndependent) {
                m_indForStack.push_back(IndependentForFrame{outerLocalLimit, loopIdx, {}, {}});
                m_indForControlFlowStack.push_back(loopIdx);
                m_forbiddenCapStack.push_back(ForbiddenCapFrame{{kCapScratch, kCapRng, kCapFfi, kCapBlocking},
                                                                "E_SEMA_INDEPENDENT_FOR_CAP",
                                                                "inside an 'independent for' loop",
                                                                /*forbidMutUserCaps=*/true});
            }
            const TypeId bodyTy = checkBlock(body, kUnitType);
            while (pushedForPins > 0) {
                m_activePins.pop_back();
                --pushedForPins;
            }
            if (isIndependent) {
                m_forbiddenCapStack.pop_back();
                m_indForControlFlowStack.pop_back();
                m_indForStack.pop_back();
            }
            if (iterGuardRoot != 0) {
                const auto bodyMutated = std::move(m_mutatedTrackers.back().locals);
                m_mutatedTrackers.pop_back();
                if (bodyMutated.contains(iterGuardRoot)) {
                    if (!iterGuardWasMoved && iterGuardRoot < m_moved.size() && m_moved[iterGuardRoot]) {
                        m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[body],
                                      "cannot move '" + std::string(m_strings.view(m_out.locals[iterGuardRoot].name))
                                          + "' while iterating over it");
                    } else {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[body],
                                      "cannot mutate '" + std::string(m_strings.view(m_out.locals[iterGuardRoot].name))
                                          + "' while iterating over it");
                    }
                }
            }
            if (m_loops.back().sawContinue) {
                mergeBorrowInvalidatedIntoPrefix(m_borrowInvalidated, m_loops.back().borrowInvalidatedAtContinue);
            }
            if (bodyTy != kNeverType || m_loops.back().sawContinue) {
                checkLoopBackEdgeMoves(m_loops.back(), m_moved, m_ast.spans[body]);
            }
            if (m_loops.back().sawBreak) {
                checkLinearBranchAgreement(saved, m_loops.back().movedAtBreak, saved.size(), m_ast.spans[body],
                                           "'for' loop exit");
            }
            std::vector<bool> afterFor = saved;
            std::vector<BorrowInvalidation> afterForInv = savedInvFull;
            if (bodyTy != kNeverType) {
                mergeMovedIntoPrefix(afterFor, m_moved);
                mergeBorrowInvalidatedIntoPrefix(afterForInv, m_borrowInvalidated);
            }
            if (m_loops.back().sawBreak) {
                mergeMovedIntoPrefix(afterFor, m_loops.back().movedAtBreak);
                mergeBorrowInvalidatedIntoPrefix(afterForInv, m_loops.back().borrowInvalidatedAtBreak);
            }
            m_loops.pop_back();
            popScope(m_ast.spans[body], /*checkNormalExit=*/false);
            restoreMovedPrefix(afterFor);
            restoreBorrowInvalidatedPrefix(afterForInv);
            const TypeId forTy = iterDiverged ? kNeverType : kUnitType;
            setNode(st, forTy);
            return forTy;
        }
        case NodeKind::ExprStmt: {
            const NodeId expr = m_ast.a[st];
            const TypeId ty = checkExpr(expr, isTail ? expected : kErrorType);
            if ((!isTail || expected == kUnitType) && ty != kErrorType && ty != kNeverType
                && m_out.types.isLinear(ty)) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[expr],
                              "cannot discard linear value of type '" + m_out.types.format(ty, m_strings) + "'",
                              "bind the value to a variable and consume it explicitly");
            }
            if (ty != kUnitType && ty != kNeverType) {
                consumeValueIfAffine(expr);
            }
            setNode(st, ty);
            if (isTail) {
                setNodeClosureDepth(st, nodeClosureDepth(expr));
            }
            return (ty == kNeverType) ? kNeverType : (isTail ? ty : kUnitType);
        }
        default:
            setNode(st, kUnitType);
            return kUnitType;
        }
    }

    LoopFrame* findLoopFrame(SymId label, size_t* indexOut = nullptr)
    {
        if (m_loops.empty()) {
            return nullptr;
        }
        if (label == kInvalidSym) {
            if (indexOut != nullptr) {
                *indexOut = m_loops.size() - 1;
            }
            return &m_loops.back();
        }
        for (size_t i = m_loops.size(); i > 0; --i) {
            if (m_loops[i - 1].label == label) {
                if (indexOut != nullptr) {
                    *indexOut = i - 1;
                }
                return &m_loops[i - 1];
            }
        }
        return nullptr;
    }

    TypeId checkRangeExpr(NodeId range)
    {
        const NodeId lhs = m_ast.a[range];
        const NodeId rhs = m_ast.b[range];
        const bool lhsUntyped = isUnsuffixedIntLit(lhs);
        const bool rhsUntyped = isUnsuffixedIntLit(rhs);
        auto checkBoundInt = [&](TypeId bt, NodeId node) -> bool {
            if (bt != kErrorType && bt != kNeverType && !m_out.types.isInt(bt)) {
                m_diags.error("E_SEMA_RANGE_TYPE", m_ast.spans[node],
                              "range bounds must be integers, got '" + m_out.types.format(bt, m_strings) + "'");
                return false;
            }
            return true;
        };
        TypeId elemTy = kErrorType;
        bool diverged = false;
        if (lhsUntyped && !rhsUntyped) {
            elemTy = checkExpr(rhs, kErrorType);
            (void)checkExpr(lhs, (elemTy == kNeverType) ? kI32Type : elemTy);
            if (!checkBoundInt(elemTy, rhs)) {
                elemTy = kErrorType;
            } else if (elemTy == kNeverType) {
                diverged = true;
            }
        } else if (!lhsUntyped && rhsUntyped) {
            elemTy = checkExpr(lhs, kErrorType);
            (void)checkExpr(rhs, (elemTy == kNeverType) ? kI32Type : elemTy);
            if (!checkBoundInt(elemTy, lhs)) {
                elemTy = kErrorType;
            } else if (elemTy == kNeverType) {
                diverged = true;
            }
        } else if (lhsUntyped && rhsUntyped) {
            elemTy = kI32Type;
            (void)checkExpr(lhs, elemTy);
            (void)checkExpr(rhs, elemTy);
        } else {
            const TypeId lt = checkExpr(lhs, kErrorType);
            const TypeId rt = checkExpr(rhs, (lt == kNeverType) ? kErrorType : lt);
            const bool lok = checkBoundInt(lt, lhs);
            const bool rok = checkBoundInt(rt, rhs);
            if (lt == kNeverType || rt == kNeverType) {
                diverged = true;
            } else if (lok && rok) {
                checkAssignable(lt, rt, m_ast.spans[rhs], "range bounds");
            }
            elemTy = (lok && rok) ? lt : kErrorType;
        }
        if (diverged) {
            setNode(range, kNeverType);
            return kNeverType;
        }
        setNode(range, elemTy);
        return elemTy;
    }

    uint32_t rootLocalOf(NodeId place) const
    {
        NodeId cur = place;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IdentExpr:
                return lookupLocal(m_ast.names[cur]);
            case NodeKind::MoveExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::IndexExpr:
                cur = m_ast.a[cur];
                break;
            default:
                return 0;
            }
        }
        return 0;
    }

    PlaceMutInfo inspectPlaceMutability(NodeId place) const
    {
        // Walk projections downward: the first ViewSlice indirection governs mutability
        // (e.g., `in s: view mut [Box]; s[0].x = 1` is allowed, while `var s: view [Box]; s[0].x = 1` is rejected).
        NodeId cur = place;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IndexExpr: {
                const NodeId base = m_ast.a[cur];
                if (m_out.nodeTargetKinds[base] == TargetKind::TableColField) {
                    // Column element's place & mutability come from the owning table expression.
                    cur = m_ast.a[m_ast.a[base]];
                    break;
                }
                const TypeId bt = m_out.nodeTypes[base];
                if (m_out.types.kindOf(bt) == TypeKind::ViewSlice) {
                    return PlaceMutInfo{true, m_out.types.viewSliceInfo(bt).isMut, true, rootLocalOf(base)};
                }
                if (bt == kStrType) {
                    return PlaceMutInfo{true, false, true, rootLocalOf(base)};
                }
                cur = base;
                break;
            }
            case NodeKind::FieldExpr:
                if (m_out.nodeTargetKinds[cur] == TargetKind::OptionNone
                    || m_out.nodeTargetKinds[cur] == TargetKind::EnumVariant
                    || m_out.nodeTargetKinds[cur] == TargetKind::TableColField
                    || m_out.nodeTargetKinds[cur] == TargetKind::Const) {
                    return PlaceMutInfo{};
                }
                cur = m_ast.a[cur];
                break;
            case NodeKind::TupleIndexExpr:
                cur = m_ast.a[cur];
                break;
            case NodeKind::IdentExpr: {
                const uint32_t lid = lookupLocal(m_ast.names[cur]);
                if (lid != 0) {
                    return PlaceMutInfo{true, m_out.locals[lid].isMut, false, lid};
                }
                return PlaceMutInfo{};
            }
            default:
                return PlaceMutInfo{};
            }
        }
        return PlaceMutInfo{};
    }

    uint32_t checkMutablePlace(NodeId place)
    {
        const PlaceMutInfo info = inspectPlaceMutability(place);
        if (!info.isPlace) {
            m_diags.error("E_SEMA_INVALID_PLACE", m_ast.spans[place], "left-hand side is not an assignable place");
            return 0;
        }
        if (!info.isMut) {
            if (info.crossedViewSlice) {
                m_diags.error("E_SEMA_IMMUTABLE_ASSIGN", m_ast.spans[place],
                              "cannot mutate element through immutable 'view' slice");
            } else {
                m_diags.error("E_SEMA_IMMUTABLE_ASSIGN", m_ast.spans[place],
                              "cannot mutate immutable binding '"
                                  + std::string(m_strings.view(m_out.locals[info.rootLocal].name)) + "'",
                              "declare the variable with `var` or pass the parameter as `inout`");
            }
        }
        return info.rootLocal;
    }

    void consumeValueIfAffine(NodeId expr)
    {
        if (expr == kInvalidNode) {
            return;
        }
        const TypeId ty = m_out.nodeTypes[expr];
        if (ty == kErrorType || m_out.types.isPlain(ty) || isCopyableView(ty)) {
            return;
        }
        NodeId target = expr;
        if (m_ast.kinds[target] == NodeKind::MoveExpr) {
            target = m_ast.a[target];
        }
        if (m_ast.kinds[target] == NodeKind::IdentExpr) {
            const uint32_t lid = lookupLocal(m_ast.names[target]);
            if (lid != 0 && lid < m_moved.size()) {
                if (m_out.locals[lid].type == kScopeHandleType) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[expr],
                                  "'ScopeHandle' '" + std::string(m_strings.view(m_out.locals[lid].name))
                                      + "' cannot be moved or copied out of its 'scope' block");
                } else if (m_out.locals[lid].isInoutParam) {
                    m_diags.error("E_SEMA_MOVE_FROM_INOUT", m_ast.spans[expr],
                                  "cannot move out of 'inout' parameter '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "'");
                } else if ((m_out.types.isLinear(m_out.locals[lid].type) || m_out.locals[lid].isPassedByPtr
                            || m_out.locals[lid].isInBorrow)
                           && m_out.locals[lid].isParam && !m_out.locals[lid].isMut) {
                    m_diags.error("E_SEMA_MOVE_FROM_IN", m_ast.spans[expr],
                                  "cannot move out of borrowed 'in' parameter '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "'",
                                  "declare the parameter as `move "
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + ": ...`");
                } else {
                    checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                              m_ast.spans[expr]);
                    m_moved[lid] = true;
                    recordMutatedLocal(lid, m_ast.spans[expr], std::numeric_limits<uint32_t>::max(), "moved");
                    recordLambdaCapture(lid, CaptureMode::Move, m_ast.spans[expr]);
                }
            }
            return;
        }
        const TargetKind tk = m_out.nodeTargetKinds[target];
        if (tk == TargetKind::EnumVariant || tk == TargetKind::OptionNone || tk == TargetKind::TableColField) {
            return; // Rvalue constructor or column view slice, not a place projection.
        }
        if (m_ast.kinds[target] == NodeKind::FieldExpr || m_ast.kinds[target] == NodeKind::TupleIndexExpr
            || m_ast.kinds[target] == NodeKind::IndexExpr) {
            m_diags.error("E_SEMA_PARTIAL_MOVE", m_ast.spans[expr],
                          "cannot move affine value out of a struct field, tuple element or indexed slot",
                          "move the whole owning value instead");
        }
    }

    void bindPattern(NodeId pat, TypeId ty, bool isMut)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (ty != kErrorType && ty != kNeverType && m_out.types.isLinear(ty)) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[pat],
                              "cannot discard linear value of type '" + m_out.types.format(ty, m_strings)
                                  + "' with wildcard '_'");
            }
            setNode(pat, ty);
            break;
        case NodeKind::PatternPath: {
            const SymId sym = m_ast.names[pat];
            const std::string_view name = m_strings.view(sym);
            const uint32_t c = m_ast.b[pat];
            if (c == 0 && name.find('.') == std::string_view::npos) {
                const uint32_t lid = addLocal(sym, ty, m_ast.spans[pat], isMut, false, false);
                setNode(pat, ty, TargetKind::Local, lid);
                break;
            }
            m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                          "invalid binding pattern '" + std::string(name) + "'");
            setNode(pat, ty);
            break;
        }
        case NodeKind::PatternTuple: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            if (m_out.types.kindOf(ty) == TypeKind::Tuple && m_out.types.tupleInfo(ty).elems.size() == c) {
                for (uint32_t i = 0; i < c; ++i) {
                    bindPattern(listItem(s, i), m_out.types.tupleInfo(ty).elems[i], isMut);
                }
            } else if (ty == kNeverType) {
                for (uint32_t i = 0; i < c; ++i) {
                    bindPattern(listItem(s, i), kNeverType, isMut);
                }
            } else if (ty != kErrorType) {
                m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                              "cannot destructure '" + m_out.types.format(ty, m_strings) + "' as a tuple of "
                                  + std::to_string(c) + " elements");
            }
            setNode(pat, ty);
            break;
        }
        default:
            m_diags.error("E_SEMA_UNSUPPORTED_PATTERN", m_ast.spans[pat], "unsupported binding pattern");
            setNode(pat, ty);
            break;
        }
    }

    bool isUnsuffixedIntLit(NodeId id) const
    {
        if (id == kInvalidNode || m_ast.kinds[id] != NodeKind::LiteralExpr) {
            return false;
        }
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        if (tk != TokenKind::IntLit) {
            return false;
        }
        return parseNumericSuffixType(m_strings.view(m_ast.names[id])) == kErrorType;
    }

    bool isUnsuffixedFloatLit(NodeId id) const
    {
        if (id == kInvalidNode || m_ast.kinds[id] != NodeKind::LiteralExpr) {
            return false;
        }
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        if (tk != TokenKind::FloatLit) {
            return false;
        }
        return parseNumericSuffixType(m_strings.view(m_ast.names[id])) == kErrorType;
    }

    bool enumHasPayload(TypeId et) const
    {
        if (m_out.types.kindOf(et) != TypeKind::Enum) {
            return false;
        }
        for (const auto& v : m_out.types.enumInfo(et).variants) {
            if (!v.payloads.empty()) {
                return true;
            }
        }
        return false;
    }

    TypeId checkExpr(NodeId id, TypeId expected, bool forPlaceWrite = false, bool allowTableColAccess = false,
                     bool allowTempTableCol = false, bool allowFallible = false, bool allowFnValue = false,
                     const FnTypeInfo* partialFnHint = nullptr)
    {
        if (id == kInvalidNode) {
            return kErrorType;
        }
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr: {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            const std::string_view text = m_strings.view(m_ast.names[id]);
            TypeId ty = kErrorType;
            switch (tk) {
            case TokenKind::KwTrue:
            case TokenKind::KwFalse:
                ty = kBoolType;
                break;
            case TokenKind::StringLit:
                if (expected == kCStrType) {
                    if (stringLitHasInteriorNul(text)) {
                        m_diags.error("E_SEMA_CSTR_INTERIOR_NUL", m_ast.spans[id],
                                      "CStr string literal cannot contain an interior NUL byte");
                    }
                    ty = kCStrType;
                } else {
                    ty = kStrType;
                }
                break;
            case TokenKind::ByteLit:
                ty = kU8Type;
                break;
            case TokenKind::IntLit: {
                const TypeId suf = parseNumericSuffixType(text, &m_out.types);
                if (suf != kErrorType) {
                    ty = suf;
                } else if (m_out.types.isInt(expected) || m_out.types.isBitUInt(expected)) {
                    ty = expected;
                } else {
                    ty = kI32Type;
                }
                if (m_out.types.isBitUInt(ty)) {
                    const uint8_t bits = m_out.types.bitUIntBits(ty);
                    const uint64_t maxVal = (1ULL << bits) - 1ULL;
                    uint64_t mag = 0;
                    if (!parseConstIntMagnitude(text, mag) || mag > maxVal) {
                        m_diags.error("E_SEMA_INT_RANGE", m_ast.spans[id],
                                      "integer literal '" + std::string(text) + "' is out of range for 'u"
                                          + std::to_string(bits) + "' (0.." + std::to_string(maxVal) + ")");
                    }
                }
                break;
            }
            case TokenKind::FloatLit: {
                const TypeId suf = parseNumericSuffixType(text);
                if (suf != kErrorType) {
                    ty = suf;
                } else if (m_out.types.isFloat(expected)) {
                    ty = expected;
                } else {
                    ty = kF64Type;
                }
                break;
            }
            default:
                ty = kErrorType;
                break;
            }
            setNode(id, ty);
            return ty;
        }
        case NodeKind::IdentExpr: {
            const SymId name = m_ast.names[id];
            const uint32_t lid = lookupLocal(name);
            if (lid != 0) {
                for (auto& tr : m_callArgTrackers) {
                    if (lid >= tr.outerLocalLimit) {
                        continue;
                    }
                    if (m_suppressIdentReadTrack) {
                        if (tr.isDeferTracker) {
                            continue;
                        }
                        tr.mutLocals.insert(lid);
                        if (lid < m_out.locals.size() && m_out.locals[lid].isInoutParam && !m_out.locals[lid].isParam) {
                            expandTrackedOrigins(lid, /*asMut=*/true, tr);
                        }
                    } else {
                        tr.locals.insert(lid);
                        expandTrackedOrigins(lid, /*asMut=*/false, tr);
                    }
                }
                recordLambdaCapture(lid, CaptureMode::In, m_ast.spans[id]);
                if (!forPlaceWrite && !m_suppressIdentCaptureAndPinCheck) {
                    checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/false,
                                              m_ast.spans[id]);
                    checkBorrowStillValid(lid, m_ast.spans[id]);
                    invalidateBorrowsForAccess(lid, std::numeric_limits<uint32_t>::max(), /*isMutAccess=*/false,
                                               m_ast.spans[id], /*skipBorrowLid=*/lid, "read",
                                               /*markInvalidations=*/m_deferDepth == 0);
                }
                if (!forPlaceWrite && lid < m_moved.size() && m_moved[lid]) {
                    m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[id],
                                  "use of moved value '" + std::string(m_strings.view(name)) + "'");
                }
                setNode(id, m_out.locals[lid].type, TargetKind::Local, lid);
                if (lid < m_localClosureCapDepth.size()) {
                    setNodeClosureDepth(id, m_localClosureCapDepth[lid]);
                }
                if (lid < m_localScratchRegion.size() && m_localScratchRegion[lid] != 0) {
                    setNodeScratchRegion(id, m_localScratchRegion[lid]);
                }
                if (const auto bit = m_localBorrowOrigins.find(lid); bit != m_localBorrowOrigins.end()) {
                    setNodeBorrowOrigins(id, bit->second);
                }
                return m_out.locals[lid].type;
            }
            if (const auto cpit = m_constParamSubst.find(name); cpit != m_constParamSubst.end()) {
                const auto idx = static_cast<uint32_t>(m_out.constParamValues.size());
                m_out.constParamValues.push_back(cpit->second);
                setNode(id, kUSizeType, TargetKind::ConstParam, idx);
                return kUSizeType;
            }
            if (const auto cit = curMod().constByName.find(name); cit != curMod().constByName.end()) {
                const TypeId ty = m_out.consts[cit->second].type;
                setNode(id, ty, TargetKind::Const, cit->second);
                return ty;
            }
            if ((allowFnValue || m_out.types.kindOf(expected) == TypeKind::FnType)
                && curMod().fnByName.contains(name)) {
                const uint32_t fnIdx = curMod().fnByName.at(name);
                if (m_out.fns[fnIdx].isKernel) {
                    m_diags.error("E_SEMA_KERNEL_DIRECT_CALL", m_ast.spans[id],
                                  "cannot use '@kernel' function '" + std::string(m_strings.view(name))
                                      + "' as a function value",
                                  "invoke kernels through Kernel.dispatch_cpu or inspect SPIR-V via Kernel.spirv");
                    return kErrorType;
                }
                if (!m_out.fns[fnIdx].hasBody && !m_out.fns[fnIdx].isExternC) {
                    m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[id],
                                  "function '" + std::string(m_strings.view(name)) + "' has no body");
                }
                const TypeId fty = fnToFnType(fnIdx);
                recordCoercedFnValue(fnIdx);
                setNode(id, fty, TargetKind::FnValue, fnIdx);
                return fty;
            }
            const std::string_view sv = m_strings.view(name);
            if (curMod().fnByName.contains(name) || curMod().genericFns.contains(name)
                || curMod().typeByName.contains(name) || curMod().genericTypes.contains(name)
                || curMod().capByName.contains(name) || curMod().capsetByName.contains(name)
                || curMod().importAliasToModId.contains(name) || sv == "io" || sv == "Table" || sv == "Option"
                || sv == "Slice" || sv == "ErrorTrace" || sv == "vec" || sv == "Atomic" || sv == "WeakLock"
                || sv == "Scope" || sv == "Task" || sv == "CPtr" || sv == "CError" || sv == "CppError" || sv == "Vec"
                || sv == "String" || sv == "BumpArena" || sv == "TempVec" || sv == "TempStr" || sv == "Id"
                || sv == "fmt" || sv == "Kernel" || sv == "Sys" || lookupBuiltinCap(sv) != kInvalidCap
                || resolveBuiltinTypeName(sv) != kErrorType) {
                m_diags.error("E_SEMA_NOT_A_VALUE", m_ast.spans[id],
                              "'" + std::string(sv) + "' is a type, module or function, not a value");
                return kErrorType;
            }
            m_diags.error("E_SEMA_UNKNOWN_IDENT", m_ast.spans[id], "unknown identifier '" + std::string(sv) + "'");
            return kErrorType;
        }
        case NodeKind::DotVariantExpr: {
            const SymId vname = m_ast.names[id];
            const std::string_view vs = m_strings.view(vname);
            if (m_out.types.kindOf(expected) == TypeKind::Option) {
                if (vs == "None") {
                    setNode(id, expected, TargetKind::OptionNone, expected);
                    return expected;
                }
                m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[id],
                              "Option has no unit variant '." + std::string(vs) + "'");
                return kErrorType;
            }
            if (m_out.types.kindOf(expected) == TypeKind::Enum) {
                const auto& ei = m_out.types.enumInfo(expected);
                for (uint32_t i = 0; i < ei.variants.size(); ++i) {
                    if (ei.variants[i].name == vname) {
                        if (!ei.variants[i].payloads.empty()) {
                            m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id],
                                          "variant '." + std::string(vs) + "' expects "
                                              + std::to_string(ei.variants[i].payloads.size()) + " arguments");
                        }
                        setNode(id, expected, TargetKind::EnumVariant, i);
                        return expected;
                    }
                }
                m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[id],
                              "enum '" + std::string(m_strings.view(ei.name)) + "' has no variant '." + std::string(vs)
                                  + "'");
                return kErrorType;
            }
            m_diags.error("E_SEMA_AMBIGUOUS_VARIANT", m_ast.spans[id],
                          "cannot infer enum type for '." + std::string(vs) + "' without type context");
            return kErrorType;
        }
        case NodeKind::UnaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId operand = m_ast.a[id];
            const TypeId ot = checkExpr(operand, (op == TokenKind::Bang) ? kBoolType : expected);
            if (ot == kErrorType) {
                return kErrorType;
            }
            if (ot == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (op == TokenKind::Bang) {
                checkAssignable(kBoolType, ot, m_ast.spans[operand], "logical negation");
                setNode(id, kBoolType);
                return kBoolType;
            }
            if (op == TokenKind::Minus) {
                if (m_out.types.isSimdVec(ot)) {
                    const TypeId elem = m_out.types.simdVecInfo(ot).elem;
                    if (m_out.types.isFloat(elem)) {
                        setNode(id, ot);
                        return ot;
                    }
                    m_diags.error("E_SEMA_SIMD_TRAPPING_OP", m_ast.spans[id],
                                  "trapping unary '-' is forbidden on integer SIMD vector '"
                                      + m_out.types.format(ot, m_strings) + "'",
                                  "use wrapping `-%` or saturating `-|` subtraction from a zero vector");
                    return kErrorType;
                }
                const bool isNegIntLit = (m_ast.kinds[operand] == NodeKind::LiteralExpr
                                          && static_cast<TokenKind>(m_ast.c[operand]) == TokenKind::IntLit);
                if (m_inKernel && m_out.types.isSignedInt(ot) && !isNegIntLit) {
                    m_diags.error("E_SEMA_KERNEL_TRAPPING_OP", m_ast.spans[id],
                                  "'@kernel' functions forbid trapping unary '-' on integer '"
                                      + m_out.types.format(ot, m_strings) + "'",
                                  "use '0 -% x' or '0 -| x' instead");
                    return kErrorType;
                }
                if (!m_out.types.isSignedInt(ot) && !m_out.types.isFloat(ot)) {
                    m_diags.error("E_SEMA_UNARY_OP", m_ast.spans[id],
                                  "unary '-' requires a signed integer or float, got '"
                                      + m_out.types.format(ot, m_strings) + "'");
                    return kErrorType;
                }
                setNode(id, ot);
                return ot;
            }
            if (op == TokenKind::Tilde) {
                if (m_out.types.kindOf(ot) == TypeKind::Enum && m_out.types.enumInfo(ot).isBitflags) {
                    setNode(id, ot);
                    return ot;
                }
                if (m_out.types.isSimdVec(ot)) {
                    const TypeId elem = m_out.types.simdVecInfo(ot).elem;
                    if (m_out.types.isInt(elem)) {
                        setNode(id, ot);
                        return ot;
                    }
                    m_diags.error("E_SEMA_UNARY_OP", m_ast.spans[id],
                                  "bitwise '~' requires an integer or integer SIMD vector, got '"
                                      + m_out.types.format(ot, m_strings) + "'");
                    return kErrorType;
                }
                if (!m_out.types.isInt(ot)) {
                    m_diags.error("E_SEMA_UNARY_OP", m_ast.spans[id],
                                  "bitwise '~' requires an integer, got '" + m_out.types.format(ot, m_strings) + "'");
                    return kErrorType;
                }
                setNode(id, ot);
                return ot;
            }
            setNode(id, ot);
            return ot;
        }
        case NodeKind::MoveExpr: {
            const NodeId operand = m_ast.a[id];
            const TypeId ot = checkExpr(operand, expected);
            consumeValueIfAffine(operand);
            setNode(id, ot);
            setNodeClosureDepth(id, nodeClosureDepth(operand));
            appendNodeBorrowOrigins(id, operand);
            mergeNodeScratchRegion(id, nodeScratchRegion(operand));
            return ot;
        }
        case NodeKind::BinaryExpr:
            return checkBinaryExpr(id, expected);
        case NodeKind::FailExpr: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[id],
                              "'fail' is forbidden inside a 'defer' or 'errdefer' statement");
            }
            if (!m_indForControlFlowStack.empty()) {
                m_diags.error("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW", m_ast.spans[id],
                              "'fail' is forbidden inside an 'independent for' loop");
            }
            const NodeId valNode = m_ast.a[id];
            const TypeId errHint = (m_curFailTypes.size() == 1) ? m_curFailTypes[0] : kErrorType;
            const TypeId et = checkExpr(valNode, errHint);
            checkReturnedValueBorrowsAndScratch(valNode, et, m_ast.spans[valNode], /*isFail=*/true);
            consumeValueIfAffine(valNode);
            if (m_curFailTypes.empty()) {
                m_diags.error("E_SEMA_FAIL_IN_INFALLIBLE", m_ast.spans[id],
                              "'fail' used in a function without a 'fails' clause",
                              "add `fails <ErrorType>` to the function signature");
            } else if (et != kErrorType && et != kNeverType) {
                auto isAllowedErr = [&](TypeId candidate) {
                    return std::find(m_curFailTypes.begin(), m_curFailTypes.end(), candidate) != m_curFailTypes.end();
                };
                if (m_out.types.kindOf(et) == TypeKind::ErrorUnion) {
                    for (TypeId v : m_out.types.errorUnionInfo(et).variants) {
                        if (!isAllowedErr(v)) {
                            m_diags.error("E_SEMA_UNHANDLED_ERROR", m_ast.spans[valNode],
                                          "error type '" + m_out.types.format(v, m_strings)
                                              + "' is not declared in this function's 'fails' clause");
                        }
                    }
                } else if (!isAllowedErr(et)) {
                    m_diags.error("E_SEMA_UNHANDLED_ERROR", m_ast.spans[valNode],
                                  "error type '" + m_out.types.format(et, m_strings)
                                      + "' is not declared in this function's 'fails' clause");
                }
            }
            if (et != kNeverType) {
                (void)checkExitEdge(m_fnScopeFloor, /*isErrorExit=*/true, m_ast.spans[id]);
            }
            setNode(id, kNeverType);
            return kNeverType;
        }
        case NodeKind::TryExpr: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[id],
                              "'?' is forbidden inside a 'defer' or 'errdefer' statement");
            }
            if (!m_indForControlFlowStack.empty()) {
                m_diags.error("E_SEMA_INDEPENDENT_FOR_CONTROL_FLOW", m_ast.spans[id],
                              "'?' is forbidden inside an 'independent for' loop");
            }
            const NodeId inner = m_ast.a[id];
            const TypeId okTy = checkExpr(inner, expected, false, false, false, /*allowFallible=*/true);
            const auto fit = m_out.fallibleErrTypes.find(inner);
            if (fit == m_out.fallibleErrTypes.end()) {
                if (okTy != kErrorType && okTy != kNeverType) {
                    m_diags.error("E_SEMA_TRY_NON_FALLIBLE", m_ast.spans[id],
                                  "'?' can only be applied to a fallible call");
                }
                setNode(id, okTy);
                return okTy;
            }
            const TypeId calleeErrTy = fit->second;
            auto isAllowedErr = [&](TypeId candidate) {
                return std::find(m_curFailTypes.begin(), m_curFailTypes.end(), candidate) != m_curFailTypes.end();
            };
            if (m_out.types.kindOf(calleeErrTy) == TypeKind::ErrorUnion) {
                for (TypeId v : m_out.types.errorUnionInfo(calleeErrTy).variants) {
                    if (!isAllowedErr(v)) {
                        m_diags.error("E_SEMA_UNHANDLED_ERROR", m_ast.spans[id],
                                      "error type '" + m_out.types.format(v, m_strings)
                                          + "' propagated by '?' is not in this function's 'fails' clause");
                    }
                }
            } else if (calleeErrTy != kErrorType && !isAllowedErr(calleeErrTy)) {
                m_diags.error("E_SEMA_UNHANDLED_ERROR", m_ast.spans[id],
                              "error type '" + m_out.types.format(calleeErrTy, m_strings)
                                  + "' propagated by '?' is not in this function's 'fails' clause");
            }
            if (okTy != kNeverType) {
                (void)checkExitEdge(m_fnScopeFloor, /*isErrorExit=*/true, m_ast.spans[id]);
            }
            setNode(id, okTy);
            setNodeClosureDepth(id, nodeClosureDepth(inner));
            appendNodeBorrowOrigins(id, inner);
            mergeNodeScratchRegion(id, nodeScratchRegion(inner));
            m_out.nodeTargets[id] = calleeErrTy;
            return okTy;
        }
        case NodeKind::CatchExpr: {
            const NodeId lhs = m_ast.a[id];
            const NodeId handler = m_ast.b[id];
            const SymId errSym = m_ast.names[id];
            const SymId traceSym = m_ast.c[id];
            const TypeId lhsTy = checkExpr(lhs, expected, false, false, false, /*allowFallible=*/true);
            const auto fit = m_out.fallibleErrTypes.find(lhs);
            TypeId errTy = kErrorType;
            if (fit == m_out.fallibleErrTypes.end()) {
                if (lhsTy != kErrorType && lhsTy != kNeverType) {
                    m_diags.error("E_SEMA_CATCH_NON_FALLIBLE", m_ast.spans[id],
                                  "'catch' can only be applied to a fallible call");
                }
            } else {
                errTy = fit->second;
            }
            const std::vector<bool> afterOk = m_moved;
            const std::vector<BorrowInvalidation> invAfterOk = m_borrowInvalidated;
            const auto origAfterOk = m_localBorrowOrigins;
            const std::vector<uint32_t> sregAfterOk = m_localScratchRegion;
            const size_t outerLimit = m_out.locals.size();
            pushScope();
            uint32_t errLid = 0;
            if (errSym != kInvalidSym && m_strings.view(errSym) != "_") {
                errLid = addLocal(errSym, errTy, m_ast.spans[id], false, false, false);
            }
            uint32_t traceLid = 0;
            if (traceSym != kInvalidSym && m_strings.view(traceSym) != "_") {
                traceLid = addLocal(traceSym, kErrorTraceType, m_ast.spans[id], false, false, false);
            }
            const TypeId handlerHint = (lhsTy != kErrorType && lhsTy != kNeverType) ? lhsTy : expected;
            const TypeId handlerTy = checkExpr(handler, handlerHint);
            if (handlerTy != kUnitType && handlerTy != kNeverType) {
                consumeValueIfAffine(handler);
            }
            size_t handlerDepth = 0;
            if (handlerTy != kNeverType && handlerTy != kErrorType && containsNonEscapingFn(handlerTy)) {
                handlerDepth = nodeClosureDepth(handler);
                if (handlerDepth >= m_scopes.size()) {
                    m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[handler],
                                  "non-escaping closure captures a local that does not outlive this 'catch' handler");
                    handlerDepth = 0;
                }
            }
            popScope(m_ast.spans[handler], /*checkNormalExit=*/handlerTy != kNeverType);

            if (lhsTy != kNeverType && handlerTy != kNeverType) {
                checkLinearBranchAgreement(afterOk, m_moved, outerLimit, m_ast.spans[id], "'catch' handler");
                std::vector<bool> merged = afterOk;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
                std::vector<BorrowInvalidation> mergedInv = invAfterOk;
                mergeBorrowInvalidatedIntoPrefix(mergedInv, m_borrowInvalidated);
                restoreBorrowInvalidatedPrefix(mergedInv);
                auto mergedOrig = origAfterOk;
                mergeLocalBorrowOriginsMap(mergedOrig, m_localBorrowOrigins, outerLimit);
                restoreLocalBorrowOriginsPrefix(mergedOrig, outerLimit);
                std::vector<uint32_t> mergedSreg = sregAfterOk;
                mergeLocalScratchRegionIntoPrefix(mergedSreg, m_localScratchRegion);
                restoreLocalScratchRegionPrefix(mergedSreg);
            } else if (lhsTy != kNeverType) {
                restoreMovedPrefix(afterOk);
                restoreBorrowInvalidatedPrefix(invAfterOk);
                restoreLocalBorrowOriginsPrefix(origAfterOk, outerLimit);
                restoreLocalScratchRegionPrefix(sregAfterOk);
            }
            if (lhsTy != kErrorType && lhsTy != kNeverType && handlerTy != kErrorType && handlerTy != kNeverType) {
                checkAssignable(lhsTy, handlerTy, m_ast.spans[handler], "'catch' handler");
            }
            const TypeId resTy = (lhsTy == kNeverType) ? handlerTy : lhsTy;
            const auto catchIdx = static_cast<uint32_t>(m_out.catches.size());
            m_out.catches.push_back(CatchInfo{errLid, traceLid, errTy, resTy});
            setNode(id, resTy);
            setNodeClosureDepth(id, std::max(nodeClosureDepth(lhs), handlerDepth));
            if (lhsTy != kNeverType) {
                appendNodeBorrowOrigins(id, lhs);
                mergeNodeScratchRegion(id, nodeScratchRegion(lhs));
            }
            if (handlerTy != kNeverType) {
                appendNodeBorrowOrigins(id, handler);
                mergeNodeScratchRegion(id, nodeScratchRegion(handler));
            }
            m_out.nodeTargets[id] = catchIdx;
            return resTy;
        }
        case NodeKind::CoalesceExpr: {
            const NodeId lhs = m_ast.a[id];
            const NodeId rhs = m_ast.b[id];
            const TypeId optHint = (expected != kErrorType) ? m_out.types.internOption(expected) : kErrorType;
            const TypeId lt = checkExpr(lhs, optHint);
            consumeValueIfAffine(lhs);
            if (lt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (lt == kErrorType) {
                (void)checkExpr(rhs, expected);
                return kErrorType;
            }
            if (m_out.types.kindOf(lt) != TypeKind::Option) {
                m_diags.error("E_SEMA_COALESCE_TYPE", m_ast.spans[lhs],
                              "left-hand side of '?"
                              "?' must be Option[T], got '"
                                  + m_out.types.format(lt, m_strings) + "'");
                (void)checkExpr(rhs, expected);
                return kErrorType;
            }
            const TypeId inner = m_out.types.optionInfo(lt).inner;
            const std::vector<bool> beforeRhs = m_moved;
            const std::vector<BorrowInvalidation> invBeforeRhs = m_borrowInvalidated;
            const auto origBeforeRhs = m_localBorrowOrigins;
            const std::vector<uint32_t> sregBeforeRhs = m_localScratchRegion;
            const size_t outerLimit = m_out.locals.size();
            const TypeId rt = checkExpr(rhs, inner);
            consumeValueIfAffine(rhs);
            if (rt != kNeverType) {
                checkLinearBranchAgreement(beforeRhs, m_moved, outerLimit, m_ast.spans[id],
                                           "'?"
                                           "?' fallback");
                std::vector<bool> merged = beforeRhs;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
                std::vector<BorrowInvalidation> mergedInv = invBeforeRhs;
                mergeBorrowInvalidatedIntoPrefix(mergedInv, m_borrowInvalidated);
                restoreBorrowInvalidatedPrefix(mergedInv);
                auto mergedOrig = origBeforeRhs;
                mergeLocalBorrowOriginsMap(mergedOrig, m_localBorrowOrigins, outerLimit);
                restoreLocalBorrowOriginsPrefix(mergedOrig, outerLimit);
                std::vector<uint32_t> mergedSreg = sregBeforeRhs;
                mergeLocalScratchRegionIntoPrefix(mergedSreg, m_localScratchRegion);
                restoreLocalScratchRegionPrefix(mergedSreg);
            } else {
                restoreMovedPrefix(beforeRhs);
                restoreBorrowInvalidatedPrefix(invBeforeRhs);
                restoreLocalBorrowOriginsPrefix(origBeforeRhs, outerLimit);
                restoreLocalScratchRegionPrefix(sregBeforeRhs);
            }
            checkAssignable(inner, rt, m_ast.spans[rhs],
                            "'?"
                            "?' fallback");
            setNode(id, inner);
            setNodeClosureDepth(id,
                                (rt == kNeverType) ? nodeClosureDepth(lhs)
                                                   : std::max(nodeClosureDepth(lhs), nodeClosureDepth(rhs)));
            appendNodeBorrowOrigins(id, lhs);
            mergeNodeScratchRegion(id, nodeScratchRegion(lhs));
            if (rt != kNeverType) {
                appendNodeBorrowOrigins(id, rhs);
                mergeNodeScratchRegion(id, nodeScratchRegion(rhs));
            }
            return inner;
        }
        case NodeKind::Block:
            return checkBlock(id, expected);
        case NodeKind::IfExpr: {
            const NodeId cond = m_ast.a[id];
            const NodeId thenBlk = m_ast.b[id];
            const NodeId elseNode = m_ast.c[id];
            const TypeId ct = checkExpr(cond, kBoolType);
            checkAssignable(kBoolType, ct, m_ast.spans[cond], "'if' condition");
            const std::vector<bool> savedMoved = m_moved;
            const std::vector<BorrowInvalidation> savedInv = m_borrowInvalidated;
            const auto savedOrig = m_localBorrowOrigins;
            const std::vector<uint32_t> savedSreg = m_localScratchRegion;
            const size_t outerLimit = m_out.locals.size();
            const TypeId thenTy = checkBlock(thenBlk, (elseNode == kInvalidNode) ? kUnitType : expected);
            const std::vector<bool> afterThen = m_moved;
            const std::vector<BorrowInvalidation> invAfterThen = m_borrowInvalidated;
            const auto origAfterThen = m_localBorrowOrigins;
            const std::vector<uint32_t> sregAfterThen = m_localScratchRegion;
            if (elseNode == kInvalidNode) {
                if (thenTy == kNeverType) {
                    restoreMovedPrefix(savedMoved);
                    restoreBorrowInvalidatedPrefix(savedInv);
                    restoreLocalBorrowOriginsPrefix(savedOrig, outerLimit);
                    restoreLocalScratchRegionPrefix(savedSreg);
                } else {
                    checkLinearBranchAgreement(savedMoved, afterThen, outerLimit, m_ast.spans[id], "'if' branch");
                    std::vector<bool> merged = savedMoved;
                    mergeMovedIntoPrefix(merged, afterThen);
                    restoreMovedPrefix(merged);
                    std::vector<BorrowInvalidation> mergedInv = savedInv;
                    mergeBorrowInvalidatedIntoPrefix(mergedInv, invAfterThen);
                    restoreBorrowInvalidatedPrefix(mergedInv);
                    auto mergedOrig = savedOrig;
                    mergeLocalBorrowOriginsMap(mergedOrig, origAfterThen, outerLimit);
                    restoreLocalBorrowOriginsPrefix(mergedOrig, outerLimit);
                    std::vector<uint32_t> mergedSreg = savedSreg;
                    mergeLocalScratchRegionIntoPrefix(mergedSreg, sregAfterThen);
                    restoreLocalScratchRegionPrefix(mergedSreg);
                }
                const TypeId res = (ct == kNeverType) ? kNeverType : kUnitType;
                setNode(id, res);
                return res;
            }
            restoreMovedPrefix(savedMoved);
            restoreBorrowInvalidatedPrefix(savedInv);
            restoreLocalBorrowOriginsPrefix(savedOrig, outerLimit);
            restoreLocalScratchRegionPrefix(savedSreg);
            const TypeId elseTy = (m_ast.kinds[elseNode] == NodeKind::Block) ? checkBlock(elseNode, expected)
                                                                             : checkExpr(elseNode, expected);
            if (thenTy != kNeverType && elseTy != kNeverType) {
                checkLinearBranchAgreement(afterThen, m_moved, outerLimit, m_ast.spans[id], "'if' / 'else' branches");
                std::vector<bool> merged = afterThen;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
                std::vector<BorrowInvalidation> mergedInv = invAfterThen;
                mergeBorrowInvalidatedIntoPrefix(mergedInv, m_borrowInvalidated);
                restoreBorrowInvalidatedPrefix(mergedInv);
                auto mergedOrig = origAfterThen;
                mergeLocalBorrowOriginsMap(mergedOrig, m_localBorrowOrigins, outerLimit);
                restoreLocalBorrowOriginsPrefix(mergedOrig, outerLimit);
                std::vector<uint32_t> mergedSreg = sregAfterThen;
                mergeLocalScratchRegionIntoPrefix(mergedSreg, m_localScratchRegion);
                restoreLocalScratchRegionPrefix(mergedSreg);
            } else if (thenTy != kNeverType) {
                restoreMovedPrefix(afterThen);
                restoreBorrowInvalidatedPrefix(invAfterThen);
                restoreLocalBorrowOriginsPrefix(origAfterThen, outerLimit);
                restoreLocalScratchRegionPrefix(sregAfterThen);
            }
            if (ct == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (thenTy == kNeverType) {
                setNode(id, elseTy);
                setNodeClosureDepth(id, nodeClosureDepth(elseNode));
                mergeNodeScratchRegion(id, nodeScratchRegion(elseNode));
                appendNodeBorrowOrigins(id, elseNode);
                return elseTy;
            }
            if (elseTy == kNeverType) {
                setNode(id, thenTy);
                setNodeClosureDepth(id, nodeClosureDepth(thenBlk));
                mergeNodeScratchRegion(id, nodeScratchRegion(thenBlk));
                appendNodeBorrowOrigins(id, thenBlk);
                return thenTy;
            }
            checkAssignable(thenTy, elseTy, m_ast.spans[elseNode], "'if' / 'else' branches");
            setNode(id, thenTy);
            setNodeClosureDepth(id, std::max(nodeClosureDepth(thenBlk), nodeClosureDepth(elseNode)));
            mergeNodeScratchRegion(id, nodeScratchRegion(thenBlk));
            mergeNodeScratchRegion(id, nodeScratchRegion(elseNode));
            appendNodeBorrowOrigins(id, thenBlk);
            appendNodeBorrowOrigins(id, elseNode);
            return thenTy;
        }
        case NodeKind::LoopExpr: {
            const SymId label = m_ast.names[id];
            const std::vector<bool> saved = m_moved;
            const std::vector<BorrowInvalidation> savedInvFull = m_borrowInvalidated;
            std::vector<bool> savedInv(m_borrowInvalidated.size(), false);
            for (size_t bi = 0; bi < m_borrowInvalidated.size(); ++bi) {
                savedInv[bi] = m_borrowInvalidated[bi].invalidated;
            }
            m_loops.push_back(LoopFrame{label,
                                        m_scopes.size(),
                                        /*isForLoop=*/false,
                                        saved,
                                        {},
                                        false,
                                        {},
                                        {},
                                        savedInv,
                                        {},
                                        {},
                                        false});
            const TypeId bodyTy = checkBlock(m_ast.a[id], kUnitType);
            if (m_loops.back().sawContinue) {
                mergeBorrowInvalidatedIntoPrefix(m_borrowInvalidated, m_loops.back().borrowInvalidatedAtContinue);
            }
            if (bodyTy != kNeverType || m_loops.back().sawContinue) {
                checkLoopBackEdgeMoves(m_loops.back(), m_moved, m_ast.spans[m_ast.a[id]]);
            }
            if (m_loops.back().sawBreak) {
                restoreMovedPrefix(m_loops.back().movedAtBreak);
                restoreBorrowInvalidatedPrefix(m_loops.back().borrowInvalidatedAtBreak);
            } else {
                std::vector<bool> merged = saved;
                std::vector<BorrowInvalidation> mergedInv = savedInvFull;
                if (bodyTy != kNeverType) {
                    mergeMovedIntoPrefix(merged, m_moved);
                    mergeBorrowInvalidatedIntoPrefix(mergedInv, m_borrowInvalidated);
                }
                restoreMovedPrefix(merged);
                restoreBorrowInvalidatedPrefix(mergedInv);
            }
            const bool sawBreak = m_loops.back().sawBreak;
            m_loops.pop_back();
            const TypeId resTy = sawBreak ? kUnitType : kNeverType;
            setNode(id, resTy);
            return resTy;
        }
        case NodeKind::MatchExpr:
            return checkMatchExpr(id, expected);
        case NodeKind::TupleExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            std::vector<TypeId> elems;
            elems.reserve(c);
            const bool hasHint =
                (m_out.types.kindOf(expected) == TypeKind::Tuple && m_out.types.tupleInfo(expected).elems.size() == c);
            bool diverged = false;
            size_t maxDepth = 0;
            const size_t linTempMark = m_liveLinearTempScopes.size();
            for (uint32_t i = 0; i < c; ++i) {
                const TypeId hint = hasHint ? m_out.types.tupleInfo(expected).elems[i] : kErrorType;
                const NodeId elem = listItem(s, i);
                const TypeId et = checkExpr(elem, hint);
                if (et == kNeverType) {
                    diverged = true;
                }
                maxDepth = std::max(maxDepth, nodeClosureDepth(elem));
                appendNodeBorrowOrigins(id, elem);
                mergeNodeScratchRegion(id, nodeScratchRegion(elem));
                consumeValueIfAffine(elem);
                if (et != kNeverType && et != kErrorType && m_out.types.isLinear(et)) {
                    m_liveLinearTempScopes.push_back(m_scopes.size());
                }
                elems.push_back(et);
            }
            m_liveLinearTempScopes.resize(linTempMark);
            if (diverged) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            const TypeId tid = m_out.types.internTuple(elems);
            setNode(id, tid);
            setNodeClosureDepth(id, maxDepth);
            return tid;
        }
        case NodeKind::ArrayExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            TypeId elemHint =
                (m_out.types.kindOf(expected) == TypeKind::Array) ? m_out.types.arrayInfo(expected).elem : kErrorType;
            TypeId elemTy = elemHint;
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId elem = listItem(s, i);
                const TypeId et = checkExpr(elem, elemTy);
                if (et == kNeverType) {
                    diverged = true;
                } else if (elemTy == kErrorType) {
                    elemTy = et;
                } else {
                    checkAssignable(elemTy, et, m_ast.spans[elem], "array element");
                }
                appendNodeBorrowOrigins(id, elem);
                mergeNodeScratchRegion(id, nodeScratchRegion(elem));
                consumeValueIfAffine(elem);
            }
            if (diverged) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (elemTy == kErrorType) {
                m_diags.error("E_SEMA_EMPTY_ARRAY", m_ast.spans[id], "cannot infer element type of empty array");
                return kErrorType;
            }
            if (m_out.types.isLinear(elemTy)) {
                m_diags.error("E_SEMA_LINEAR_IN_CONTAINER", m_ast.spans[id],
                              "array literal cannot hold linear element type '" + m_out.types.format(elemTy, m_strings)
                                  + "'");
            }
            if (containsNonEscapingView(elemTy)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[id],
                              "array literal cannot hold non-escaping closure or CStr type '"
                                  + m_out.types.format(elemTy, m_strings) + "'");
            }
            const TypeId tid = m_out.types.internArray(elemTy, c);
            setNode(id, tid);
            return tid;
        }
        case NodeKind::StructLitExpr: {
            const TypeId stTy = checkStructLit(id, expected);
            if (m_inKernel) {
                checkKernelLocalType(stTy, m_ast.spans[id]);
            }
            return stTy;
        }
        case NodeKind::FieldExpr:
            return checkFieldExpr(id, expected, forPlaceWrite, allowTableColAccess, allowTempTableCol, allowFnValue);
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            const TypeId bt = checkExpr(base, kErrorType);
            if (bt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (bt == kErrorType) {
                return kErrorType;
            }
            if (m_out.types.kindOf(bt) != TypeKind::Tuple) {
                m_diags.error("E_SEMA_TUPLE_INDEX", m_ast.spans[id],
                              "cannot tuple-index non-tuple type '" + m_out.types.format(bt, m_strings) + "'");
                return kErrorType;
            }
            if (m_out.types.isLinear(bt) && !inspectPlaceMutability(base).isPlace) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[base],
                              "cannot project element from temporary linear tuple '" + m_out.types.format(bt, m_strings)
                                  + "'",
                              "bind the tuple to a variable or destructure it with `let (...) = ...`");
            }
            uint64_t idx = 0;
            const auto& elems = m_out.types.tupleInfo(bt).elems;
            if (!parseDecimalU64(m_strings.view(m_ast.names[id]), idx) || idx >= elems.size()) {
                m_diags.error("E_SEMA_TUPLE_BOUNDS", m_ast.spans[id],
                              "tuple index out of bounds for '" + m_out.types.format(bt, m_strings) + "'");
                return kErrorType;
            }
            const TypeId elemTy = elems[static_cast<size_t>(idx)];
            setNode(id, elemTy);
            if (containsNonEscapingFn(elemTy)) {
                setNodeClosureDepth(id, nodeClosureDepth(base));
            }
            if (containsAnyView(elemTy)) {
                appendNodeBorrowOrigins(id, base);
                mergeNodeScratchRegion(id, nodeScratchRegion(base));
            }
            return elemTy;
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            const TypeId bt = checkExpr(base, kErrorType, /*forPlaceWrite=*/false, /*allowTableColAccess=*/false,
                                        /*allowTempTableCol=*/true);
            const uint32_t baseRoot = rootLocalOf(base);
            const bool baseWasMoved = (baseRoot != 0 && baseRoot < m_moved.size() && m_moved[baseRoot]);
            m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId it = checkExpr(idxNode, kUSizeType);
            const auto idxMutated = std::move(m_mutatedTrackers.back().locals);
            m_mutatedTrackers.pop_back();
            if (baseRoot != 0 && !baseWasMoved && baseRoot < m_moved.size() && m_moved[baseRoot]) {
                m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[base],
                              "use of moved value '" + std::string(m_strings.view(m_out.locals[baseRoot].name)) + "'");
            } else if (baseRoot != 0 && idxMutated.contains(baseRoot)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[idxNode],
                              "cannot mutate '" + std::string(m_strings.view(m_out.locals[baseRoot].name))
                                  + "' while indexing it");
            }
            if (!(m_inKernel && it == kU32Type)) {
                checkAssignable(kUSizeType, it, m_ast.spans[idxNode], "index expression");
            }
            if (bt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            TypeId elemTy = kErrorType;
            if (bt != kErrorType) {
                if (m_out.types.kindOf(bt) == TypeKind::Array) {
                    elemTy = m_out.types.arrayInfo(bt).elem;
                } else if (m_out.types.kindOf(bt) == TypeKind::SimdVec) {
                    elemTy = m_out.types.simdVecInfo(bt).elem;
                } else if (m_out.types.kindOf(bt) == TypeKind::ViewSlice) {
                    elemTy = m_out.types.viewSliceInfo(bt).elem;
                } else if (m_out.types.kindOf(bt) == TypeKind::Vec) {
                    elemTy = m_out.types.vecInfo(bt).elem;
                } else if (m_out.types.kindOf(bt) == TypeKind::TempVec) {
                    elemTy = m_out.types.tempVecInfo(bt).elem;
                } else if (bt == kStrType) {
                    elemTy = kU8Type;
                } else {
                    m_diags.error("E_SEMA_NOT_INDEXABLE", m_ast.spans[id],
                                  "cannot index type '" + m_out.types.format(bt, m_strings) + "'");
                }
            }
            if (it == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (elemTy == kErrorType) {
                return kErrorType;
            }
            setNode(id, elemTy);
            if (containsNonEscapingFn(elemTy)) {
                setNodeClosureDepth(id, nodeClosureDepth(base));
            }
            if (containsAnyView(elemTy)) {
                appendNodeBorrowOrigins(id, base);
                mergeNodeScratchRegion(id, nodeScratchRegion(base));
            }
            return elemTy;
        }
        case NodeKind::CallExpr: {
            const TypeId resTy = checkCallExpr(id, expected, allowFallible);
            if (m_inKernel) {
                validateKernelCallResult(id, resTy);
            }
            return resTy;
        }
        case NodeKind::LambdaExpr:
            return checkLambdaExpr(id, expected, partialFnHint);
        case NodeKind::TrustExpr: {
            if (m_inKernel) {
                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[id],
                              "'@kernel' functions forbid 'trust' blocks");
            }
            const SymId reasonSym = m_ast.names[id];
            std::string reason;
            bool reasonValid = (reasonSym != kInvalidSym && unquoteStringLit(m_strings.view(reasonSym), reason));
            if (reasonValid) {
                bool anyNonSpace = false;
                for (char ch : reason) {
                    if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
                        anyNonSpace = true;
                        break;
                    }
                }
                reasonValid = anyNonSpace;
            }
            if (!reasonValid) {
                m_diags.error("E_SEMA_TRUST_REASON", m_ast.spans[id],
                              "'trust(...)' requires a non-empty rationale string literal");
            }
            (void)checkForbiddenCap(kCapFfi, m_ast.spans[id], "trust");
            (void)checkFfiAccess(m_curMod, m_ast.spans[id], "'trust(...)' block");
            const auto savedCaps = m_activeCaps;
            std::unordered_set<CapId> savedLocalCaps;
            if (!m_lambdaStack.empty()) {
                savedLocalCaps = m_lambdaStack.back().locallyProvidedCaps;
                m_lambdaStack.back().locallyProvidedCaps.insert(kCapFfi);
            }
            m_activeCaps.insert(kCapFfi);
            const TypeId bodyTy = checkBlock(m_ast.a[id], expected);
            m_activeCaps = savedCaps;
            if (!m_lambdaStack.empty()) {
                m_lambdaStack.back().locallyProvidedCaps = std::move(savedLocalCaps);
            }
            setNode(id, bodyTy);
            setNodeClosureDepth(id, nodeClosureDepth(m_ast.a[id]));
            appendNodeBorrowOrigins(id, m_ast.a[id]);
            mergeNodeScratchRegion(id, nodeScratchRegion(m_ast.a[id]));
            return bodyTy;
        }
        case NodeKind::RaceExpr:
            return checkRaceExpr(id, expected);
        case NodeKind::GenericApplyExpr: {
            if (allowFnValue || m_out.types.kindOf(expected) == TypeKind::FnType) {
                bool matchedGenericFn = false;
                const uint32_t fnIdx = resolveGenericFnValueApply(id, matchedGenericFn);
                if (fnIdx != std::numeric_limits<uint32_t>::max()) {
                    const TypeId fty = fnToFnType(fnIdx);
                    recordCoercedFnValue(fnIdx);
                    setNode(id, fty, TargetKind::FnValue, fnIdx);
                    return fty;
                }
                if (matchedGenericFn) {
                    return kErrorType;
                }
            }
            const TypeId tid = resolveGenericTypeApply(id, /*reportErrors=*/true);
            if (tid != kErrorType) {
                setNode(id, tid, TargetKind::TypeName, tid);
                return tid;
            }
            return kErrorType;
        }
        default:
            return kErrorType;
        }
    }

    TypeId checkBinaryExpr(NodeId id, TypeId expected)
    {
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];

        const bool isLogic = (op == TokenKind::KwAnd || op == TokenKind::KwOr);
        const bool isCmp = (op == TokenKind::EqEq || op == TokenKind::BangEq || op == TokenKind::Lt
                            || op == TokenKind::LtEq || op == TokenKind::Gt || op == TokenKind::GtEq);
        const bool isShift = (op == TokenKind::Shl || op == TokenKind::Shr);
        const bool isBit = (op == TokenKind::Amp || op == TokenKind::Pipe || op == TokenKind::Caret);
        const bool isWrapOrSat =
            (op == TokenKind::PlusPercent || op == TokenKind::MinusPercent || op == TokenKind::StarPercent
             || op == TokenKind::PlusPipe || op == TokenKind::MinusPipe);

        if (isLogic) {
            const TypeId lt = checkExpr(lhs, kBoolType);
            const std::vector<bool> beforeRhs = m_moved;
            const size_t outerLimit = m_out.locals.size();
            const TypeId rt = checkExpr(rhs, kBoolType);
            if (rt != kNeverType) {
                checkLinearBranchAgreement(beforeRhs, m_moved, outerLimit, m_ast.spans[id], "logical operator");
                std::vector<bool> merged = beforeRhs;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
            } else {
                restoreMovedPrefix(beforeRhs);
            }
            checkAssignable(kBoolType, lt, m_ast.spans[lhs], "logical operator");
            checkAssignable(kBoolType, rt, m_ast.spans[rhs], "logical operator");
            setNode(id, (lt == kNeverType) ? kNeverType : kBoolType);
            return m_out.nodeTypes[id];
        }

        const TypeId opHint = isCmp ? kErrorType : expected;
        const bool lhsUntyped = isUnsuffixedIntLit(lhs) || isUnsuffixedFloatLit(lhs);
        const bool rhsUntyped = isUnsuffixedIntLit(rhs) || isUnsuffixedFloatLit(rhs);
        TypeId lt = kErrorType;
        TypeId rt = kErrorType;
        if (lhsUntyped && !rhsUntyped) {
            rt = checkExpr(rhs, opHint);
            TypeId lhsHint = (rt == kNeverType) ? opHint : rt;
            if (op == TokenKind::Star && m_out.types.isSimdVec(rt)
                && m_out.types.isFloat(m_out.types.simdVecInfo(rt).elem)) {
                lhsHint = m_out.types.simdVecInfo(rt).elem;
            }
            lt = checkExpr(lhs, lhsHint);
        } else {
            lt = checkExpr(lhs, opHint);
            TypeId rhsHint = isShift ? kU32Type : ((lt == kNeverType) ? opHint : lt);
            if (op == TokenKind::Star && m_out.types.isSimdVec(lt)
                && m_out.types.isFloat(m_out.types.simdVecInfo(lt).elem) && rhsUntyped) {
                rhsHint = m_out.types.simdVecInfo(lt).elem;
            }
            rt = checkExpr(rhs, rhsHint);
        }

        // Float SIMD vector * scalar and scalar * vector.
        if (op == TokenKind::Star && lt != kErrorType && rt != kErrorType && lt != kNeverType && rt != kNeverType) {
            if (m_out.types.isSimdVec(lt) && !m_out.types.isSimdVec(rt)) {
                const TypeId elem = m_out.types.simdVecInfo(lt).elem;
                if (m_out.types.isFloat(elem)) {
                    checkAssignable(elem, rt, m_ast.spans[rhs], "SIMD vector-scalar multiplication");
                    setNode(id, lt);
                    return lt;
                }
                m_diags.error("E_SEMA_SIMD_TRAPPING_OP", m_ast.spans[id],
                              "trapping '*' is forbidden on integer SIMD vector '" + m_out.types.format(lt, m_strings)
                                  + "'",
                              "use `*%` with a splatted vector");
                return kErrorType;
            }
            if (!m_out.types.isSimdVec(lt) && m_out.types.isSimdVec(rt)) {
                const TypeId elem = m_out.types.simdVecInfo(rt).elem;
                if (m_out.types.isFloat(elem)) {
                    checkAssignable(elem, lt, m_ast.spans[lhs], "scalar-SIMD vector multiplication");
                    setNode(id, rt);
                    return rt;
                }
                m_diags.error("E_SEMA_SIMD_TRAPPING_OP", m_ast.spans[id],
                              "trapping '*' is forbidden on integer SIMD vector '" + m_out.types.format(rt, m_strings)
                                  + "'",
                              "use `*%` with a splatted vector");
                return kErrorType;
            }
        }

        if (isShift) {
            const bool lBad = (lt != kErrorType && lt != kNeverType && !m_out.types.isInt(lt));
            const bool rBad = (rt != kErrorType && rt != kNeverType && !m_out.types.isInt(rt));
            if (lBad || rBad) {
                m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id], "shift operator requires integer operands");
                return kErrorType;
            }
            if (lt == kErrorType || rt == kErrorType) {
                return kErrorType;
            }
            if (lt == kNeverType || rt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            setNode(id, lt);
            return lt;
        }

        if (lt != kErrorType && rt != kErrorType && lt != kNeverType && rt != kNeverType) {
            checkAssignable(lt, rt, m_ast.spans[rhs], "binary operator");
        }

        const TypeId checkTy = (lt != kNeverType && lt != kErrorType) ? lt : rt;
        if (checkTy != kNeverType && checkTy != kErrorType) {
            if (m_out.types.isSimdVec(checkTy)) {
                const TypeId elem = m_out.types.simdVecInfo(checkTy).elem;
                const bool isFloatVec = m_out.types.isFloat(elem);
                if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                    // Valid for all SIMD vectors.
                } else if (isCmp) {
                    m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                  "ordered comparison is not supported on SIMD vector '"
                                      + m_out.types.format(checkTy, m_strings) + "'");
                    return kBoolType;
                } else if (isFloatVec) {
                    if (op != TokenKind::Plus && op != TokenKind::Minus && op != TokenKind::Star
                        && op != TokenKind::Slash) {
                        m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                      "operator '" + std::string(tokenKindName(op))
                                          + "' is not supported on float SIMD vector '"
                                          + m_out.types.format(checkTy, m_strings) + "'");
                        return kErrorType;
                    }
                } else {
                    if (op == TokenKind::Plus || op == TokenKind::Minus || op == TokenKind::Star
                        || op == TokenKind::Slash || op == TokenKind::Percent) {
                        m_diags.error("E_SEMA_SIMD_TRAPPING_OP", m_ast.spans[id],
                                      "trapping operator '" + std::string(tokenKindName(op))
                                          + "' is forbidden on integer SIMD vector '"
                                          + m_out.types.format(checkTy, m_strings) + "'",
                                      "use wrapping `+%`, `-%`, `*%` or saturating `+|`, `-|` instead");
                        return kErrorType;
                    }
                    if (!isWrapOrSat && !isBit) {
                        m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                      "operator '" + std::string(tokenKindName(op))
                                          + "' is not supported on integer SIMD vector '"
                                          + m_out.types.format(checkTy, m_strings) + "'");
                        return kErrorType;
                    }
                }
            } else if (isCmp) {
                if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                    TypeId eqTy = checkTy;
                    while (m_out.types.kindOf(eqTy) == TypeKind::Distinct) {
                        eqTy = m_out.types.distinctInfo(eqTy).underlying;
                    }
                    const bool isUnitEnum = (m_out.types.kindOf(eqTy) == TypeKind::Enum && !enumHasPayload(eqTy));
                    const bool isCPtr = (m_out.types.kindOf(eqTy) == TypeKind::CPtr);
                    const bool isId = (m_out.types.kindOf(eqTy) == TypeKind::Id);
                    const bool isStringLike = (eqTy == kStringType || eqTy == kTempStrType);
                    const bool isFlatZeroPadStruct =
                        (m_out.types.kindOf(eqTy) == TypeKind::Struct && m_out.types.structInfo(eqTy).isFlat
                         && m_out.types.structInfo(eqTy).isZeroPad);
                    if (!m_out.types.isNumeric(eqTy) && !m_out.types.isBitUInt(eqTy) && !m_out.types.isEndianInt(eqTy)
                        && !m_out.types.isSimdVec(eqTy) && eqTy != kBoolType && eqTy != kStrType && !isUnitEnum
                        && !isCPtr && !isId && !isStringLike && !isFlatZeroPadStruct) {
                        const std::string hint = (m_out.types.kindOf(eqTy) == TypeKind::Enum)
                            ? "use `match` to inspect payload enum variants"
                            : ((m_out.types.kindOf(eqTy) == TypeKind::Struct)
                                   ? "annotate the struct with `@flat @zero_pad` to derive `==` and `!=`"
                                   : "");
                        m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                      "cannot compare values of type '" + m_out.types.format(checkTy, m_strings) + "'",
                                      hint);
                    }
                } else if (!m_out.types.isNumeric(checkTy) && !m_out.types.isBitUInt(checkTy)) {
                    m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                  "ordered comparison requires numeric operands, got '"
                                      + m_out.types.format(checkTy, m_strings) + "'");
                }
            } else if (m_inKernel && m_out.types.isInt(checkTy)
                       && (op == TokenKind::Plus || op == TokenKind::Minus || op == TokenKind::Star
                           || op == TokenKind::Slash || op == TokenKind::Percent)) {
                m_diags.error("E_SEMA_KERNEL_TRAPPING_OP", m_ast.spans[id],
                              "'@kernel' functions forbid trapping integer operator '" + std::string(tokenKindName(op))
                                  + "'",
                              "use wrapping '+%', '-%', '*%', saturating '+|', '-|', 'div_or' or 'rem_or'");
                return kErrorType;
            } else if (isBit || isWrapOrSat || op == TokenKind::Percent) {
                const bool isBitflagsEnum = (isBit && m_out.types.kindOf(checkTy) == TypeKind::Enum
                                             && m_out.types.enumInfo(checkTy).isBitflags);
                if (!m_out.types.isInt(checkTy) && !isBitflagsEnum) {
                    m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                  "operator '" + std::string(tokenKindName(op)) + "' requires integer operands, got '"
                                      + m_out.types.format(checkTy, m_strings) + "'");
                    return kErrorType;
                }
            } else if (!m_out.types.isNumeric(checkTy)) {
                m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                              "arithmetic operator requires numeric operands, got '"
                                  + m_out.types.format(checkTy, m_strings) + "'");
                return kErrorType;
            }
        }

        if (lt == kErrorType || rt == kErrorType) {
            return isCmp ? kBoolType : kErrorType;
        }
        if (lt == kNeverType || rt == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        const TypeId resTy = isCmp ? kBoolType : lt;
        setNode(id, resTy);
        return resTy;
    }

    uint32_t resolveGenericFnValueApply(NodeId id, bool& matchedGenericFn)
    {
        matchedGenericFn = false;
        const NodeId base = m_ast.c[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];
        const GenericTemplate* tmpl = nullptr;
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr) {
            const SymId bsym = m_ast.names[base];
            if (const auto gfit = curMod().genericFns.find(bsym); gfit != curMod().genericFns.end()) {
                tmpl = &gfit->second;
            }
        } else if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr) {
            const NodeId modNode = m_ast.a[base];
            if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                    ait != curMod().importAliasToModId.end()) {
                    const auto& targetEnv = m_modules[ait->second];
                    if (const auto gfit = targetEnv.genericFns.find(m_ast.names[base]);
                        gfit != targetEnv.genericFns.end()) {
                        setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                        tmpl = &gfit->second;
                    }
                }
            }
        }
        if (tmpl == nullptr) {
            return std::numeric_limits<uint32_t>::max();
        }
        matchedGenericFn = true;
        const SymId fnName = m_ast.names[tmpl->declNode];
        if (tmpl->moduleId != m_curMod && !tmpl->isPub) {
            m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[id],
                          "function '" + std::string(m_strings.view(fnName)) + "' in module '"
                              + m_modules[tmpl->moduleId].pathStr + "' is private",
                          "mark the declaration `pub` to export it");
        }
        std::vector<TypeId> tArgs;
        std::vector<uint64_t> cArgs;
        std::vector<GenericArgDisplay> disp;
        if (!resolveGenericArgList(*tmpl, argStart, argCount, m_ast.spans[id], tArgs, cArgs, disp)) {
            return std::numeric_limits<uint32_t>::max();
        }
        return instantiateGenericFn(*tmpl, tArgs, cArgs, m_ast.spans[id]);
    }

    bool typeNodeMentionsUnresolvedParam(NodeId node, const GenericTemplate& tmpl,
                                         const std::unordered_map<SymId, TypeId>& inferredTypes,
                                         const std::unordered_map<SymId, uint64_t>& inferredConsts) const
    {
        if (node == kInvalidNode) {
            return false;
        }
        switch (m_ast.kinds[node]) {
        case NodeKind::TypePath: {
            const SymId sym = m_ast.names[node];
            const uint32_t ac = m_ast.b[node];
            if (ac == 0) {
                for (const auto& gp : tmpl.params) {
                    if (!gp.isConst && gp.name == sym) {
                        return !inferredTypes.contains(sym);
                    }
                }
            }
            for (uint32_t i = 0; i < ac; ++i) {
                if (typeNodeMentionsUnresolvedParam(listItem(m_ast.a[node], i), tmpl, inferredTypes, inferredConsts)) {
                    return true;
                }
            }
            return false;
        }
        case NodeKind::TypeTuple:
            for (uint32_t i = 0; i < m_ast.b[node]; ++i) {
                if (typeNodeMentionsUnresolvedParam(listItem(m_ast.a[node], i), tmpl, inferredTypes, inferredConsts)) {
                    return true;
                }
            }
            return false;
        case NodeKind::TypeArray: {
            if (typeNodeMentionsUnresolvedParam(m_ast.a[node], tmpl, inferredTypes, inferredConsts)) {
                return true;
            }
            const NodeId lenNode = m_ast.b[node];
            if (lenNode != kInvalidNode
                && (m_ast.kinds[lenNode] == NodeKind::IdentExpr || m_ast.kinds[lenNode] == NodeKind::TypePath)) {
                const SymId sym = m_ast.names[lenNode];
                for (const auto& gp : tmpl.params) {
                    if (gp.isConst && gp.name == sym) {
                        return !inferredConsts.contains(sym);
                    }
                }
            }
            return false;
        }
        case NodeKind::TypeView:
            return typeNodeMentionsUnresolvedParam(m_ast.a[node], tmpl, inferredTypes, inferredConsts);
        case NodeKind::TypeFn: {
            for (uint32_t i = 0; i < m_ast.b[node]; ++i) {
                const NodeId item = listItem(m_ast.a[node], i);
                if (item != kInvalidNode
                    && (m_ast.kinds[item] == NodeKind::Param || m_ast.kinds[item] == NodeKind::FailsItem)
                    && typeNodeMentionsUnresolvedParam(m_ast.a[item], tmpl, inferredTypes, inferredConsts)) {
                    return true;
                }
            }
            return typeNodeMentionsUnresolvedParam(m_ast.c[node], tmpl, inferredTypes, inferredConsts);
        }
        default:
            return false;
        }
    }

    FnTypeInfo resolvePartialFnTypeHint(NodeId typeFnNode, const GenericTemplate& tmpl,
                                        const std::unordered_map<SymId, TypeId>& inferredTypes,
                                        const std::unordered_map<SymId, uint64_t>& inferredConsts)
    {
        FnTypeInfo info;
        const uint32_t f = m_ast.flags[typeFnNode];
        if ((f & kFlagPar) != 0) {
            info.kind = ((f & kFlagOnce) != 0) ? ClosureKind::ParFnOnce : ClosureKind::ParFn;
        } else {
            info.kind = ((f & kFlagMut) != 0) ? ClosureKind::FnMut : ClosureKind::Fn;
        }
        const uint32_t prevMod = m_curMod;
        auto prevTypes = std::move(m_typeParamSubst);
        auto prevConsts = std::move(m_constParamSubst);
        m_curMod = tmpl.moduleId;
        m_typeParamSubst = inferredTypes;
        m_constParamSubst = inferredConsts;

        const uint32_t s = m_ast.a[typeFnNode];
        const uint32_t c = m_ast.b[typeFnNode];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::Param) {
                continue;
            }
            const NodeId pTyNode = m_ast.a[item];
            TypeId pty = kErrorType;
            if (!typeNodeMentionsUnresolvedParam(pTyNode, tmpl, inferredTypes, inferredConsts)) {
                pty = resolveType(pTyNode);
            }
            const uint32_t pf = m_ast.flags[item];
            ParamMode mode = ParamMode::In;
            if ((pf & kFlagInout) != 0) {
                mode = ParamMode::Inout;
            } else if ((pf & kFlagMove) != 0) {
                mode = ParamMode::Move;
            } else if ((pf & kFlagIn) != 0) {
                mode = ParamMode::InBorrow;
            }
            info.paramTypes.push_back(pty);
            info.paramModes.push_back(mode);
        }
        if (m_ast.c[typeFnNode] == kInvalidNode) {
            info.retType = kUnitType;
        } else if (!typeNodeMentionsUnresolvedParam(m_ast.c[typeFnNode], tmpl, inferredTypes, inferredConsts)) {
            info.retType = resolveType(m_ast.c[typeFnNode]);
        } else {
            info.retType = kErrorType;
        }
        bool allFailsResolved = true;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode) {
                continue;
            }
            if (m_ast.kinds[item] == NodeKind::NeedsItem) {
                resolveNeedsPath(m_strings.view(m_ast.names[item]), m_ast.spans[item], info.needsCaps);
            } else if (m_ast.kinds[item] == NodeKind::FailsItem) {
                if (typeNodeMentionsUnresolvedParam(m_ast.a[item], tmpl, inferredTypes, inferredConsts)) {
                    allFailsResolved = false;
                }
            }
        }
        std::sort(info.needsCaps.begin(), info.needsCaps.end());
        info.needsCaps.erase(std::unique(info.needsCaps.begin(), info.needsCaps.end()), info.needsCaps.end());
        if (allFailsResolved) {
            std::vector<TypeId> failTypes;
            std::vector<CapId> unusedNeeds;
            resolveFnEffects(typeFnNode, unusedNeeds, failTypes, info.errorType);
        }

        m_curMod = prevMod;
        m_typeParamSubst = std::move(prevTypes);
        m_constParamSubst = std::move(prevConsts);
        return info;
    }

    TypeId checkLambdaExpr(NodeId id, TypeId expected, const FnTypeInfo* partialHint)
    {
        if (m_inKernel) {
            m_diags.error("E_SEMA_KERNEL_CLOSURE", m_ast.spans[id], "'@kernel' functions forbid closures");
            return kErrorType;
        }
        const uint32_t lf = m_ast.flags[id];
        if ((lf & kFlagOwn) != 0) {
            m_diags.error("E_SEMA_UNSUPPORTED", m_ast.spans[id], "escaping 'own' heap closures are not yet supported");
            return kErrorType;
        }

        bool hasExpFn = false;
        FnTypeInfo expCopy;
        if (partialHint != nullptr) {
            hasExpFn = true;
            expCopy = *partialHint;
        } else if (m_out.types.kindOf(expected) == TypeKind::FnType) {
            hasExpFn = true;
            expCopy = m_out.types.fnTypeInfo(expected);
        }

        const bool hasPar = (lf & kFlagPar) != 0;
        ClosureKind kind = ClosureKind::Fn;
        bool kindIsInferred = false;
        if (hasExpFn) {
            if (hasPar) {
                kind = (expCopy.kind == ClosureKind::ParFnOnce) ? ClosureKind::ParFnOnce : ClosureKind::ParFn;
            } else {
                kind = expCopy.kind;
            }
        } else {
            kind = hasPar ? ClosureKind::ParFn : ClosureKind::Fn;
            kindIsInferred = true;
        }

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        std::vector<NodeId> paramNodes;
        bool hasExplicitNeeds = false;
        bool hasExplicitFails = false;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId item = listItem(s, i);
            if (item == kInvalidNode) {
                continue;
            }
            if (m_ast.kinds[item] == NodeKind::Param) {
                paramNodes.push_back(item);
            } else if (m_ast.kinds[item] == NodeKind::NeedsItem) {
                hasExplicitNeeds = true;
            } else if (m_ast.kinds[item] == NodeKind::FailsItem) {
                hasExplicitFails = true;
            }
        }

        if (hasExpFn && paramNodes.size() != expCopy.paramTypes.size()) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "closure expects " + std::to_string(expCopy.paramTypes.size()) + " parameters, got "
                              + std::to_string(paramNodes.size()));
        }

        std::vector<FnParamInfo> lamParams;
        std::vector<TypeId> paramTypes;
        std::vector<ParamMode> paramModes;
        lamParams.reserve(paramNodes.size());
        paramTypes.reserve(paramNodes.size());
        paramModes.reserve(paramNodes.size());

        for (size_t i = 0; i < paramNodes.size(); ++i) {
            const NodeId pNode = paramNodes[i];
            const SymId pname = m_ast.names[pNode];
            const uint32_t pf = m_ast.flags[pNode];
            ParamMode mode = ParamMode::In;
            if ((pf & kFlagInout) != 0) {
                mode = ParamMode::Inout;
            } else if ((pf & kFlagMove) != 0) {
                mode = ParamMode::Move;
            } else if ((pf & kFlagIn) != 0) {
                mode = ParamMode::InBorrow;
            } else if (hasExpFn && i < expCopy.paramModes.size()) {
                mode = expCopy.paramModes[i];
            }

            TypeId pty = kErrorType;
            if (m_ast.a[pNode] != kInvalidNode) {
                pty = resolveType(m_ast.a[pNode]);
                if (hasExpFn && i < expCopy.paramTypes.size() && expCopy.paramTypes[i] != kErrorType) {
                    checkAssignable(expCopy.paramTypes[i], pty, m_ast.spans[pNode], "closure parameter");
                }
            } else if (hasExpFn && i < expCopy.paramTypes.size() && expCopy.paramTypes[i] != kErrorType) {
                pty = expCopy.paramTypes[i];
            } else {
                m_diags.error("E_SEMA_INFER_LAMBDA", m_ast.spans[pNode],
                              "cannot infer type for closure parameter '" + std::string(m_strings.view(pname)) + "'",
                              "annotate the parameter type or provide an expected closure type");
            }
            if (pty != kErrorType && containsScopeOrTask(pty)
                && !(m_allowScopeHandleLambdaParam && pty == kScopeHandleType && paramNodes.size() == 1)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[pNode],
                              "closure parameter '" + std::string(m_strings.view(pname))
                                  + "' cannot contain 'ScopeHandle' or 'Task' type '"
                                  + m_out.types.format(pty, m_strings) + "'");
            }
            FnParamInfo pi;
            pi.name = pname;
            pi.type = pty;
            pi.mode = mode;
            lamParams.push_back(pi);
            paramTypes.push_back(pty);
            paramModes.push_back(mode);
        }

        m_allowScopeHandleLambdaParam = false;
        const bool hasExplicitRet = (m_ast.c[id] != kInvalidNode);
        TypeId retHint = hasExplicitRet ? resolveType(m_ast.c[id]) : (hasExpFn ? expCopy.retType : kErrorType);

        std::vector<CapId> lamNeedsCaps;
        std::vector<TypeId> lamFailTypes;
        TypeId lamErrTy = kErrorType;
        if (hasExplicitNeeds || hasExplicitFails) {
            resolveFnEffects(id, lamNeedsCaps, lamFailTypes, lamErrTy);
        }
        if (!hasExplicitNeeds && hasExpFn) {
            lamNeedsCaps = expCopy.needsCaps;
        }
        if (!hasExplicitFails && hasExpFn && expCopy.errorType != kErrorType) {
            lamErrTy = expCopy.errorType;
            if (m_out.types.kindOf(lamErrTy) == TypeKind::ErrorUnion) {
                lamFailTypes = m_out.types.errorUnionInfo(lamErrTy).variants;
            } else {
                lamFailTypes = {lamErrTy};
            }
        }

        // Save outer function/closure checking context.
        const TypeId savedReturnType = m_curReturnType;
        const std::vector<TypeId> savedFailTypes = m_curFailTypes;
        const TypeId savedErrorType = m_curErrorType;
        std::vector<LoopFrame> savedLoops = std::move(m_loops);
        std::vector<size_t> savedIndForCf = std::move(m_indForControlFlowStack);
        std::vector<CallArgTracker> savedCallArgTrackers = std::move(m_callArgTrackers);
        std::vector<CallArgTracker> savedMutatedTrackers = std::move(m_mutatedTrackers);
        const uint32_t savedDeferDepth = m_deferDepth;
        const size_t savedDeferLoopFloor = m_deferLoopFloor;
        const size_t savedFnScopeFloor = m_fnScopeFloor;
        const std::unordered_set<CapId> savedActiveCaps = m_activeCaps;
        const std::vector<bool> savedMoved = m_moved;
        const size_t outerLocalLimit = m_out.locals.size();

        m_curReturnType = retHint;
        m_curFailTypes = lamFailTypes;
        m_curErrorType = lamErrTy;
        m_loops.clear();
        m_indForControlFlowStack.clear();
        m_callArgTrackers.clear();
        m_mutatedTrackers.clear();
        m_deferDepth = 0;
        m_deferLoopFloor = 0;
        m_fnScopeFloor = m_scopes.size();
        for (CapId cid : lamNeedsCaps) {
            (void)checkForbiddenCap(cid, m_ast.spans[id], "closure");
            m_activeCaps.insert(cid);
        }

        LambdaCaptureFrame initFrame;
        initFrame.outerLocalLimit = outerLocalLimit;
        initFrame.creationScopeDepth = m_scopes.size();
        initFrame.kind = kind;
        initFrame.kindIsInferred = kindIsInferred;
        initFrame.hasParPrefix = hasPar;
        for (CapId cid : lamNeedsCaps) {
            initFrame.declaredNeedsCaps.insert(cid);
            initFrame.locallyProvidedCaps.insert(cid);
        }
        m_lambdaStack.push_back(std::move(initFrame));

        pushScope();
        for (size_t i = 0; i < paramNodes.size(); ++i) {
            const bool isMut = (lamParams[i].mode == ParamMode::Inout || lamParams[i].mode == ParamMode::Move);
            const uint32_t lid =
                addLocal(lamParams[i].name, lamParams[i].type, m_ast.spans[paramNodes[i]], isMut,
                         lamParams[i].mode == ParamMode::Inout, true, lamParams[i].mode == ParamMode::InBorrow);
            lamParams[i].localId = lid;
            setNode(paramNodes[i], lamParams[i].type, TargetKind::Local, lid);
        }

        const NodeId body = m_ast.d[id];
        const bool isBlockBody = (body != kInvalidNode && m_ast.kinds[body] == NodeKind::Block);
        const TypeId bodyTy = isBlockBody ? checkBlock(body, retHint) : checkExpr(body, retHint);
        if (body != kInvalidNode && !isBlockBody) {
            if (retHint == kUnitType) {
                if (bodyTy != kErrorType && bodyTy != kNeverType && m_out.types.isLinear(bodyTy)) {
                    m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[body],
                                  "cannot discard linear value of type '" + m_out.types.format(bodyTy, m_strings)
                                      + "' in closure returning '()'");
                }
                checkAssignable(kUnitType, bodyTy, m_ast.spans[body], "closure return");
            }
            if (bodyTy != kUnitType && bodyTy != kNeverType) {
                consumeValueIfAffine(body);
            }
        }
        if (retHint != kErrorType && retHint != kUnitType) {
            checkAssignable(retHint, bodyTy, m_ast.spans[body], "closure return");
        }
        if (body != kInvalidNode && bodyTy != kNeverType && bodyTy != kErrorType && bodyTy != kUnitType) {
            checkReturnedValueBorrowsAndScratch(body, bodyTy, m_ast.spans[body], /*isFail=*/false);
        }

        popScope(m_ast.spans[body], /*checkNormalExit=*/bodyTy != kNeverType);
        LambdaCaptureFrame frame = std::move(m_lambdaStack.back());
        m_lambdaStack.pop_back();

        TypeId finalRetTy = kUnitType;
        if (retHint != kErrorType) {
            finalRetTy = retHint;
        } else if (bodyTy != kNeverType && bodyTy != kErrorType) {
            if (frame.hasInferredRet) {
                checkAssignable(frame.inferredRetType, bodyTy, m_ast.spans[body], "closure return");
                finalRetTy = frame.inferredRetType;
            } else {
                finalRetTy = bodyTy;
            }
        } else if (frame.hasInferredRet) {
            finalRetTy = frame.inferredRetType;
        }
        if (finalRetTy != kErrorType && containsNonEscapingView(finalRetTy)) {
            m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[body],
                          "closure cannot return non-escaping closure or CStr type '"
                              + m_out.types.format(finalRetTy, m_strings) + "'");
        }

        // Restore outer context.
        m_curReturnType = savedReturnType;
        m_curFailTypes = savedFailTypes;
        m_curErrorType = savedErrorType;
        m_loops = std::move(savedLoops);
        m_indForControlFlowStack = std::move(savedIndForCf);
        m_callArgTrackers = std::move(savedCallArgTrackers);
        m_mutatedTrackers = std::move(savedMutatedTrackers);
        m_deferDepth = savedDeferDepth;
        m_deferLoopFloor = savedDeferLoopFloor;
        m_fnScopeFloor = savedFnScopeFloor;
        m_activeCaps = savedActiveCaps;
        restoreMovedPrefix(savedMoved);

        // Finalize inferred ClosureKind and validate all captures.
        bool anyMove = false;
        bool anyInout = false;
        bool anyMutCap = false;
        for (uint32_t lid : frame.captureOrder) {
            const CaptureMode cm = frame.captures[lid];
            if (cm == CaptureMode::Move) {
                anyMove = true;
            } else if (cm == CaptureMode::Inout) {
                anyInout = true;
            }
        }
        for (CapId cid : frame.capturedCapOrder) {
            if (cid < m_out.caps.size() && (!m_out.caps[cid].isPar || m_out.caps[cid].hasMutMethod)) {
                anyMutCap = true;
            }
        }
        if (frame.kindIsInferred) {
            if (anyMove) {
                if (frame.hasParPrefix) {
                    frame.kind = ClosureKind::ParFnOnce;
                }
            } else if (anyInout || anyMutCap) {
                if (!frame.hasParPrefix) {
                    frame.kind = ClosureKind::FnMut;
                }
            }
        }

        std::vector<LambdaCapture> finalCaptures;
        finalCaptures.reserve(frame.captureOrder.size());
        std::vector<BorrowOrigin> lamBorrowOrigins;
        for (uint32_t lid : frame.captureOrder) {
            const CaptureMode cm = frame.captures[lid];
            const Span csp = frame.captureFirstSpan[lid];
            const std::string lname(m_strings.view(m_out.locals[lid].name));
            const bool capIsMut = (cm == CaptureMode::Inout || cm == CaptureMode::Move);
            for (auto& tr : m_callArgTrackers) {
                if (lid < tr.outerLocalLimit) {
                    if (capIsMut) {
                        tr.mutLocals.insert(lid);
                    } else {
                        tr.locals.insert(lid);
                    }
                }
                expandTrackedOrigins(lid, capIsMut, tr);
            }
            if (cm != CaptureMode::Move) {
                const bool isMutCap = (cm == CaptureMode::Inout);
                lamBorrowOrigins.push_back(BorrowOrigin{lid, std::numeric_limits<uint32_t>::max(), isMutCap});
                if (const auto bit = m_localBorrowOrigins.find(lid); bit != m_localBorrowOrigins.end()) {
                    for (auto orig : bit->second) {
                        orig.isMut = orig.isMut || isMutCap;
                        lamBorrowOrigins.push_back(orig);
                    }
                }
            }
            if (m_out.types.isLinear(m_out.locals[lid].type)) {
                m_diags.error("E_SEMA_CLOSURE_LINEAR_CAPTURE", csp,
                              "closures cannot capture linear value '" + lname + "'");
            }
            if (containsScopeOrTask(m_out.locals[lid].type)) {
                m_diags.error("E_SEMA_VIEW_ESCAPE", csp,
                              "closures cannot capture 'ScopeHandle' or 'Task' value '" + lname + "'");
            }
            if (cm == CaptureMode::Move) {
                if (frame.kind != ClosureKind::ParFnOnce) {
                    m_diags.error("E_SEMA_CLOSURE_MOVE_CAPTURE", csp,
                                  "multi-call closure cannot move outer value '" + lname + "'",
                                  "use `par fn once` for single-shot move captures");
                } else if (lid < m_moved.size()) {
                    m_moved[lid] = true;
                    recordMutatedLocal(lid, csp);
                }
            } else if (cm == CaptureMode::Inout) {
                if (frame.kind == ClosureKind::Fn || frame.kind == ClosureKind::ParFn) {
                    m_diags.error("E_SEMA_CLOSURE_MUT_CAPTURE", csp,
                                  "immutable closure cannot mutably capture '" + lname + "'",
                                  "use `fn mut` or `par fn once`");
                }
                recordMutatedLocal(lid, csp);
            }
            finalCaptures.push_back(LambdaCapture{lid, cm});
        }
        for (CapId cid : frame.capturedCapOrder) {
            const auto& cap = m_out.caps[cid];
            if ((!cap.isPar || cap.hasMutMethod)
                && (frame.kind == ClosureKind::Fn || frame.kind == ClosureKind::ParFn
                    || frame.kind == ClosureKind::ParFnOnce)) {
                m_diags.error("E_SEMA_CLOSURE_MUT_CAP", frame.capFirstSpan[cid],
                              "immutable or parallel closure cannot capture non-Share or mutable capability '"
                                  + cap.nameStr + "'",
                              "use `fn mut` or declare a `par cap`");
            }
        }
        if (frame.kind == ClosureKind::ParFn || frame.kind == ClosureKind::ParFnOnce) {
            std::set<std::tuple<uint32_t, uint32_t, uint8_t>> checkedProj;
            for (const auto& pc : frame.projectedCaptures) {
                if (!checkedProj.insert({pc.localId, pc.colIndex, static_cast<uint8_t>(pc.mode)}).second) {
                    continue;
                }
                const TypeId baseTy = m_out.locals[pc.localId].type;
                TypeId effTy = baseTy;
                if (pc.colIndex != std::numeric_limits<uint32_t>::max()
                    && m_out.types.kindOf(baseTy) == TypeKind::Table) {
                    const auto& cols = m_out.types.tableInfo(baseTy).cols;
                    if (pc.colIndex < cols.size()) {
                        effTy = cols[pc.colIndex].type;
                    }
                }
                const std::string lname(m_strings.view(m_out.locals[pc.localId].name));
                if (pc.mode == CaptureMode::In) {
                    if (!m_out.types.isShare(effTy)) {
                        m_diags.error("E_SEMA_NOT_SHARE", pc.span,
                                      "parallel closure cannot share non-Share capture '" + lname + "' of type '"
                                          + m_out.types.format(effTy, m_strings) + "'");
                    }
                } else {
                    if (!m_out.types.isSend(effTy)) {
                        m_diags.error("E_SEMA_NOT_SEND", pc.span,
                                      "parallel closure cannot mutably capture or move non-Send '" + lname
                                          + "' of type '" + m_out.types.format(effTy, m_strings) + "'");
                    }
                }
            }
        }

        FnTypeInfo fti;
        fti.kind = frame.kind;
        fti.paramTypes = std::move(paramTypes);
        fti.paramModes = std::move(paramModes);
        fti.retType = finalRetTy;
        fti.needsCaps = lamNeedsCaps;
        fti.errorType = lamErrTy;
        const TypeId fnTy = m_out.types.internFnType(std::move(fti));

        size_t maxCapDepth = frame.minScopeDepth;
        uint32_t lamScratchRegion = 0;
        for (const auto& cap : finalCaptures) {
            if (cap.mode != CaptureMode::Move && cap.localId < m_localScopeDepth.size()) {
                maxCapDepth = std::max(maxCapDepth, m_localScopeDepth[cap.localId]);
            }
            if (cap.localId < m_localClosureCapDepth.size()) {
                maxCapDepth = std::max(maxCapDepth, m_localClosureCapDepth[cap.localId]);
            }
            if (cap.localId < m_localScratchRegion.size() && m_localScratchRegion[cap.localId] != 0) {
                lamScratchRegion = deeperScratchRegion(lamScratchRegion, m_localScratchRegion[cap.localId]);
            }
        }
        for (CapId cid : frame.capturedCapOrder) {
            if (const auto dit = m_capScopeDepth.find(cid); dit != m_capScopeDepth.end()) {
                maxCapDepth = std::max(maxCapDepth, dit->second);
            }
            if (cid == kCapScratch && m_activeScratchRegion != 0) {
                lamScratchRegion = deeperScratchRegion(lamScratchRegion, m_activeScratchRegion);
            }
        }

        const auto lamIdx = static_cast<uint32_t>(m_out.lambdas.size());
        LambdaInfo lamInfo;
        lamInfo.id = lamIdx;
        lamInfo.exprNode = id;
        lamInfo.fnType = fnTy;
        lamInfo.params = std::move(lamParams);
        lamInfo.returnType = finalRetTy;
        lamInfo.needsCaps = std::move(lamNeedsCaps);
        lamInfo.failTypes = std::move(lamFailTypes);
        lamInfo.errorType = lamErrTy;
        lamInfo.captures = std::move(finalCaptures);
        lamInfo.capturedCaps = std::move(frame.capturedCapOrder);
        m_lambdaProjectedCaptures[lamIdx] = std::move(frame.projectedCaptures);
        m_out.lambdas.push_back(std::move(lamInfo));

        setNode(id, fnTy, TargetKind::Lambda, lamIdx);
        setNodeClosureDepth(id, maxCapDepth);
        setNodeBorrowOrigins(id, std::move(lamBorrowOrigins));
        mergeNodeScratchRegion(id, lamScratchRegion);
        return fnTy;
    }

    TypeId resolveGenericTypeApply(NodeId id, bool reportErrors)
    {
        const NodeId base = m_ast.c[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr) {
            const NodeId q = m_ast.a[base];
            if (q != kInvalidNode && m_ast.kinds[q] == NodeKind::IdentExpr && m_strings.view(m_ast.names[q]) == "Kernel"
                && m_strings.view(m_ast.names[base]) == "Push") {
                return resolveKernelPushType(id, argStart, argCount, reportErrors);
            }
        }
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr) {
            const SymId bsym = m_ast.names[base];
            const std::string_view bname = m_strings.view(bsym);
            if (bname == "Option") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'Option' requires 1 type argument");
                    }
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                return (inner == kErrorType) ? kErrorType : m_out.types.internOption(inner);
            }
            if (bname == "Vec") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'Vec' requires 1 type argument");
                    }
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isAffine(elem)) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[id],
                                      "'Vec[T]' requires an Affine element type (!view and !linear), got '"
                                          + m_out.types.format(elem, m_strings) + "'");
                    }
                    return kErrorType;
                }
                return (elem == kErrorType) ? kErrorType : m_out.types.internVec(elem);
            }
            if (bname == "TempVec") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'TempVec' requires 1 type argument");
                    }
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isArenaSafe(elem)) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[id],
                                      "'TempVec[T]' requires an ArenaSafe element type (!NeedsDrop, !linear, !view), "
                                      "got '"
                                          + m_out.types.format(elem, m_strings) + "'");
                    }
                    return kErrorType;
                }
                return (elem == kErrorType) ? kErrorType : m_out.types.internTempVec(elem);
            }
            if (bname == "Id") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'Id' requires 1 table type argument");
                    }
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                if (inner != kErrorType && m_out.types.kindOf(inner) != TypeKind::Table) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_ID_ARG", m_ast.spans[id],
                                      "'Id[T]' expects a table type, got '" + m_out.types.format(inner, m_strings)
                                          + "'");
                    }
                    return kErrorType;
                }
                return (inner == kErrorType) ? kErrorType : m_out.types.internId(inner);
            }
            if (bname == "vec") {
                return resolveSimdVecType(id, argStart, argCount, reportErrors);
            }
            if (bname == "Atomic") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'Atomic' requires 1 type argument");
                    }
                    return kErrorType;
                }
                const TypeId elem = resolveType(listItem(argStart, 0));
                if (elem != kErrorType && !m_out.types.isValidAtomicElem(elem)) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_ATOMIC_INVALID", m_ast.spans[id],
                                      "'Atomic[T]' requires a lock-free scalar type (bool, i8..i64, isize, u8..u64, "
                                      "usize), got '"
                                          + m_out.types.format(elem, m_strings) + "'");
                    }
                    return kErrorType;
                }
                m_out.usesAtomics = true;
                return (elem == kErrorType) ? kErrorType : m_out.types.internAtomic(elem);
            }
            if (bname == "WeakLock") {
                if (argCount != 1) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[id], "'WeakLock' requires 1 type argument");
                    }
                    return kErrorType;
                }
                const TypeId inner = resolveType(listItem(argStart, 0));
                if (inner != kErrorType
                    && (m_out.types.isView(inner) || m_out.types.isLinear(inner) || !m_out.types.isSend(inner))) {
                    if (reportErrors) {
                        m_diags.error("E_SEMA_WEAKLOCK_INVALID", m_ast.spans[id],
                                      "'WeakLock[T]' requires a non-view, non-linear Send type, got '"
                                          + m_out.types.format(inner, m_strings) + "'");
                    }
                    return kErrorType;
                }
                m_out.usesConcurrency = true;
                return (inner == kErrorType) ? kErrorType : m_out.types.internWeakLock(inner);
            }
            if (const auto git = curMod().genericTypes.find(bsym); git != curMod().genericTypes.end()) {
                std::vector<TypeId> tArgs;
                std::vector<uint64_t> cArgs;
                std::vector<GenericArgDisplay> disp;
                if (!resolveGenericArgList(git->second, argStart, argCount, m_ast.spans[id], tArgs, cArgs, disp)) {
                    return kErrorType;
                }
                return instantiateGenericType(git->second, tArgs, cArgs, disp, m_ast.spans[id]);
            }
        } else if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr) {
            const NodeId modNode = m_ast.a[base];
            if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                    ait != curMod().importAliasToModId.end()) {
                    setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                    const std::string_view tname = m_strings.view(m_ast.names[base]);
                    if (const GenericTemplate* tmpl =
                            lookupGenericTypeTemplate(ait->second, tname, m_ast.spans[base], reportErrors)) {
                        std::vector<TypeId> tArgs;
                        std::vector<uint64_t> cArgs;
                        std::vector<GenericArgDisplay> disp;
                        if (!resolveGenericArgList(*tmpl, argStart, argCount, m_ast.spans[id], tArgs, cArgs, disp)) {
                            return kErrorType;
                        }
                        return instantiateGenericType(*tmpl, tArgs, cArgs, disp, m_ast.spans[id]);
                    }
                    return kErrorType;
                }
            }
        }
        if (reportErrors) {
            m_diags.error("E_SEMA_UNSUPPORTED_GENERIC", m_ast.spans[id], "unknown generic type application");
        }
        return kErrorType;
    }

    TypeId checkCapHandlerLit(NodeId id, CapId capId)
    {
        const CapInfo cap = m_out.caps[capId];
        if ((m_ast.flags[id] & kFlagZeroed) != 0) {
            m_diags.error("E_SEMA_CAP_HANDLER", m_ast.spans[id],
                          "capability handler '" + cap.nameStr + "' cannot use `..zeroed`");
        }
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        std::unordered_set<std::string> provided;
        size_t maxClosureDepth = 0;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = listItem(s, i);
            const std::string fname(m_strings.view(m_ast.names[fi]));
            if (!provided.insert(fname).second) {
                m_diags.error("E_SEMA_DUPLICATE_FIELD_INIT", m_ast.spans[fi],
                              "duplicate method handler '" + fname + "' in capability '" + cap.nameStr + "'");
                continue;
            }
            const CapMethodInfo* method = nullptr;
            for (const auto& m : cap.methods) {
                if (m.nameStr == fname) {
                    method = &m;
                    break;
                }
            }
            if (method == nullptr) {
                m_diags.error("E_SEMA_UNKNOWN_FIELD", m_ast.spans[fi],
                              "capability '" + cap.nameStr + "' has no method '" + fname + "'");
                continue;
            }
            const NodeId valNode = m_ast.a[fi];
            uint32_t fnIdx = std::numeric_limits<uint32_t>::max();
            if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::IdentExpr) {
                const SymId fnSym = m_ast.names[valNode];
                if (lookupLocal(fnSym) == 0) {
                    if (const auto fit = curMod().fnByName.find(fnSym); fit != curMod().fnByName.end()) {
                        fnIdx = fit->second;
                    }
                }
            } else if (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::FieldExpr) {
                const NodeId modNode = m_ast.a[valNode];
                if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                    if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                        ait != curMod().importAliasToModId.end()) {
                        const uint32_t targetMod = ait->second;
                        const auto& targetEnv = m_modules[targetMod];
                        setNode(modNode, kUnitType, TargetKind::ModuleAlias, targetMod);
                        if (const auto fit = targetEnv.fnByName.find(m_ast.names[valNode]);
                            fit != targetEnv.fnByName.end()) {
                            fnIdx = fit->second;
                            if (targetMod != m_curMod && !m_out.fns[fnIdx].isPub) {
                                m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[valNode],
                                              "function '" + std::string(m_strings.view(m_ast.names[valNode]))
                                                  + "' in module '" + targetEnv.pathStr + "' is private",
                                              "mark the declaration `pub` to export it");
                            }
                        }
                    }
                }
            }
            if (fnIdx != std::numeric_limits<uint32_t>::max()) {
                const auto& fn = m_out.fns[fnIdx];
                if (!fn.hasBody) {
                    m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[valNode],
                                  "capability handler function '" + std::string(m_strings.view(fn.name))
                                      + "' has no body");
                }
                if (!fn.needsCaps.empty()) {
                    m_diags.error("E_SEMA_CAP_HANDLER_NEEDS", m_ast.spans[valNode],
                                  "capability handler function '" + std::string(m_strings.view(fn.name))
                                      + "' cannot declare additional 'needs' capabilities");
                }
                if (fn.params.size() != method->params.size()) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "handler '" + std::string(m_strings.view(fn.name)) + "' expects "
                                      + std::to_string(fn.params.size()) + " parameters, but '" + cap.nameStr + "."
                                      + fname + "' requires " + std::to_string(method->params.size()));
                } else {
                    for (size_t pi = 0; pi < fn.params.size(); ++pi) {
                        if (!paramModesAbiCompatible(method->params[pi].type, fn.params[pi].mode,
                                                     method->params[pi].mode)
                            || !typesCompatible(method->params[pi].type, fn.params[pi].type)) {
                            m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                          "parameter " + std::to_string(pi + 1) + " of handler '"
                                              + std::string(m_strings.view(fn.name)) + "' does not match '"
                                              + cap.nameStr + "." + fname + "'");
                        }
                    }
                }
                if (!typesCompatible(method->returnType, fn.returnType)) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "return type of handler '" + std::string(m_strings.view(fn.name))
                                      + "' does not match '" + cap.nameStr + "." + fname + "'");
                }
                if (fn.failTypes != method->failTypes) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "'fails' clause of handler '" + std::string(m_strings.view(fn.name))
                                      + "' does not match '" + cap.nameStr + "." + fname + "'");
                }
                recordCoercedFnValue(fnIdx);
                setNode(valNode, fn.returnType, TargetKind::Fn, fnIdx);
                setNode(fi, fn.returnType, TargetKind::Fn, fnIdx);
                continue;
            }

            FnTypeInfo hint;
            hint.kind = cap.isPar ? ClosureKind::ParFn : (method->isMut ? ClosureKind::FnMut : ClosureKind::Fn);
            for (const auto& p : method->params) {
                hint.paramTypes.push_back(p.type);
                hint.paramModes.push_back(p.mode);
            }
            hint.retType = method->returnType;
            hint.errorType = method->errorType;
            const bool isLam = (valNode != kInvalidNode && m_ast.kinds[valNode] == NodeKind::LambdaExpr);
            if (cap.isPar && isLam && (m_ast.flags[valNode] & kFlagPar) == 0) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "handler for 'par cap' method '" + cap.nameStr + "." + fname
                                  + "' must be a `par` closure",
                              "prefix the closure with `par`");
            }
            const TypeId valTy = isLam ? checkExpr(valNode, kErrorType, false, false, false, false, false, &hint)
                                       : checkExpr(valNode, kErrorType);
            if (valTy == kErrorType || valTy == kNeverType) {
                continue;
            }
            if (m_out.types.kindOf(valTy) != TypeKind::FnType) {
                m_diags.error("E_SEMA_CAP_HANDLER", m_ast.spans[valNode],
                              "handler for '" + cap.nameStr + "." + fname
                                  + "' must be a concrete function name or closure");
                continue;
            }
            const FnTypeInfo fti = m_out.types.fnTypeInfo(valTy);
            if (cap.isPar) {
                if (fti.kind != ClosureKind::ParFn) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "handler for 'par cap' method '" + cap.nameStr + "." + fname
                                      + "' must be a `par fn` closure");
                }
            } else if (method->isMut) {
                if (fti.kind == ClosureKind::ParFnOnce || fti.kind == ClosureKind::OwnFnOnce) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "single-shot closure cannot implement capability method '" + cap.nameStr + "." + fname
                                      + "'");
                }
            } else {
                if (fti.kind != ClosureKind::Fn && fti.kind != ClosureKind::ParFn && fti.kind != ClosureKind::OwnFn) {
                    m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                  "immutable capability method '" + cap.nameStr + "." + fname
                                      + "' cannot use a mutable or single-shot closure");
                }
            }
            if (!fti.needsCaps.empty()) {
                m_diags.error("E_SEMA_CAP_HANDLER_NEEDS", m_ast.spans[valNode],
                              "capability handler closure for '" + cap.nameStr + "." + fname
                                  + "' cannot declare additional 'needs' capabilities");
            }
            if (fti.paramTypes.size() != method->params.size()) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "handler closure expects " + std::to_string(fti.paramTypes.size()) + " parameters, but '"
                                  + cap.nameStr + "." + fname + "' requires " + std::to_string(method->params.size()));
            } else {
                for (size_t pi = 0; pi < fti.paramTypes.size(); ++pi) {
                    const ParamMode fpm = (pi < fti.paramModes.size()) ? fti.paramModes[pi] : ParamMode::In;
                    if (!paramModesAbiCompatible(method->params[pi].type, fpm, method->params[pi].mode)
                        || !typesCompatible(method->params[pi].type, fti.paramTypes[pi])) {
                        m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                      "parameter " + std::to_string(pi + 1) + " of handler closure does not match '"
                                          + cap.nameStr + "." + fname + "'");
                    }
                }
            }
            if (!typesCompatible(method->returnType, fti.retType)) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "return type of handler closure does not match '" + cap.nameStr + "." + fname + "'");
            }
            const bool errMatch = (method->errorType == kErrorType && fti.errorType == kErrorType)
                || (method->errorType != kErrorType && fti.errorType != kErrorType
                    && typesCompatible(method->errorType, fti.errorType));
            if (!errMatch) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "'fails' clause of handler closure does not match '" + cap.nameStr + "." + fname + "'");
            }
            maxClosureDepth = std::max(maxClosureDepth, nodeClosureDepth(valNode));
            appendNodeBorrowOrigins(id, valNode);
            setNode(fi, valTy);
        }
        for (const auto& m : cap.methods) {
            if (!provided.contains(m.nameStr)) {
                m_diags.error("E_SEMA_MISSING_FIELD", m_ast.spans[id],
                              "missing handler for method '" + m.nameStr + "' in capability '" + cap.nameStr + "'");
            }
        }
        setNode(id, cap.handlerType, TargetKind::CapHandlerLit, capId);
        setNodeClosureDepth(id, maxClosureDepth);
        return cap.handlerType;
    }

    TypeId checkStructLit(NodeId id, TypeId expected)
    {
        const NodeId pathNode = m_ast.c[id];
        TypeId ty = kErrorType;
        bool reportedLookupError = false;
        if (pathNode != kInvalidNode && m_ast.kinds[pathNode] == NodeKind::GenericApplyExpr) {
            ty = resolveGenericTypeApply(pathNode, /*reportErrors=*/true);
            setNode(pathNode, ty, TargetKind::TypeName, ty);
            if (ty == kErrorType) {
                reportedLookupError = true;
            }
        } else if (pathNode != kInvalidNode && m_ast.kinds[pathNode] == NodeKind::IdentExpr) {
            const SymId psym = m_ast.names[pathNode];
            const std::string_view psv = m_strings.view(psym);
            if (const CapId bc = lookupBuiltinCap(psv); bc != kInvalidCap) {
                setNode(pathNode, m_out.caps[bc].handlerType, TargetKind::CapHandlerLit, bc);
                return checkCapHandlerLit(id, bc);
            }
            if (const auto cit = curMod().capByName.find(psym); cit != curMod().capByName.end()) {
                setNode(pathNode, m_out.caps[cit->second].handlerType, TargetKind::CapHandlerLit, cit->second);
                return checkCapHandlerLit(id, cit->second);
            }
            if (psv == "CError") {
                ty = m_out.cErrorType;
                setNode(pathNode, ty, TargetKind::TypeName, ty);
            } else if (psv == "CppError") {
                ty = m_out.cppErrorType;
                setNode(pathNode, ty, TargetKind::TypeName, ty);
            } else if (const auto tpit = m_typeParamSubst.find(psym); tpit != m_typeParamSubst.end()) {
                ty = tpit->second;
                setNode(pathNode, ty, TargetKind::TypeName, ty);
            } else if (const auto it = curMod().typeByName.find(psym); it != curMod().typeByName.end()) {
                ty = it->second;
                setNode(pathNode, ty, TargetKind::TypeName, ty);
            } else if (const auto git = curMod().genericTypes.find(psym); git != curMod().genericTypes.end()) {
                if (m_out.types.kindOf(expected) == TypeKind::Struct
                    && m_out.types.structInfo(expected).declNode == git->second.declNode) {
                    ty = expected;
                    setNode(pathNode, ty, TargetKind::TypeName, ty);
                } else {
                    m_diags.error("E_SEMA_INFER_GENERIC", m_ast.spans[pathNode],
                                  "cannot infer generic arguments for struct '" + std::string(m_strings.view(psym))
                                      + "'; write `" + std::string(m_strings.view(psym)) + ".[...].{ ... }`");
                    reportedLookupError = true;
                }
            }
        } else if (pathNode != kInvalidNode && m_ast.kinds[pathNode] == NodeKind::FieldExpr) {
            const NodeId modNode = m_ast.a[pathNode];
            if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                    ait != curMod().importAliasToModId.end()) {
                    setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                    const std::string_view tname = m_strings.view(m_ast.names[pathNode]);
                    const auto& targetEnv = m_modules[ait->second];
                    if (const auto csit = targetEnv.capSymByStr.find(tname); csit != targetEnv.capSymByStr.end()) {
                        if (ait->second != m_curMod && !targetEnv.capIsPub.at(csit->second)) {
                            m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[pathNode],
                                          "capability '" + std::string(tname) + "' in module '" + targetEnv.pathStr
                                              + "' is private",
                                          "mark the declaration `pub` to export it");
                        }
                        const CapId cid = targetEnv.capByName.at(csit->second);
                        setNode(pathNode, m_out.caps[cid].handlerType, TargetKind::CapHandlerLit, cid);
                        return checkCapHandlerLit(id, cid);
                    }
                    if (const GenericTemplate* tmpl = lookupGenericTypeTemplate(
                            ait->second, tname, m_ast.spans[pathNode], /*reportMissing=*/false)) {
                        if (m_out.types.kindOf(expected) == TypeKind::Struct
                            && m_out.types.structInfo(expected).declNode == tmpl->declNode) {
                            ty = expected;
                            setNode(pathNode, ty, TargetKind::TypeName, ty);
                        } else {
                            m_diags.error("E_SEMA_INFER_GENERIC", m_ast.spans[pathNode],
                                          "cannot infer generic arguments for imported struct '" + std::string(tname)
                                              + "'; specify `.[...]`");
                            reportedLookupError = true;
                        }
                    } else {
                        ty = lookupImportedType(ait->second, tname, m_ast.spans[pathNode]);
                        setNode(pathNode, ty, TargetKind::TypeName, ty);
                        if (ty == kErrorType) {
                            reportedLookupError = true;
                        }
                    }
                }
            }
        }
        const TypeKind tk = m_out.types.kindOf(ty);
        if (tk != TypeKind::Struct && tk != TypeKind::Table) {
            if (!reportedLookupError) {
                m_diags.error("E_SEMA_UNKNOWN_STRUCT", m_ast.spans[id], "unknown struct or table type in literal");
            }
            return kErrorType;
        }
        if (tk == TypeKind::Struct && (m_out.types.structInfo(ty).isOpaque || m_out.types.structInfo(ty).isCppOpaque)) {
            m_diags.error("E_SEMA_OPAQUE_STRUCT", m_ast.spans[id],
                          "cannot construct opaque handle type '" + m_out.types.format(ty, m_strings)
                              + "' with a struct literal");
            return kErrorType;
        }
        const std::vector<FieldInfo> fields =
            (tk == TypeKind::Struct) ? m_out.types.structInfo(ty).fields : m_out.types.tableInfo(ty).cols;

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        std::unordered_set<SymId> provided;
        bool diverged = false;
        size_t maxFieldDepth = 0;
        const size_t linTempMark = m_liveLinearTempScopes.size();
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = listItem(s, i);
            const SymId fname = m_ast.names[fi];
            if (!provided.insert(fname).second) {
                m_diags.error("E_SEMA_DUPLICATE_FIELD_INIT", m_ast.spans[fi],
                              "duplicate initializer for field '" + std::string(m_strings.view(fname)) + "'");
                continue;
            }
            bool foundField = false;
            TypeId fieldType = kErrorType;
            for (const auto& f : fields) {
                if (f.name == fname) {
                    foundField = true;
                    fieldType = f.type;
                    break;
                }
            }
            if (!foundField) {
                m_diags.error("E_SEMA_UNKNOWN_FIELD", m_ast.spans[fi],
                              "type '" + m_out.types.format(ty, m_strings) + "' has no field '"
                                  + std::string(m_strings.view(fname)) + "'");
                (void)checkExpr(m_ast.a[fi], kErrorType);
                continue;
            }
            const NodeId val = m_ast.a[fi];
            const TypeId vt = checkExpr(val, fieldType);
            if (vt == kNeverType) {
                diverged = true;
            }
            maxFieldDepth = std::max(maxFieldDepth, nodeClosureDepth(val));
            checkAssignable(fieldType, vt, m_ast.spans[val], "field initializer");
            consumeValueIfAffine(val);
            if (vt != kNeverType && vt != kErrorType && m_out.types.isLinear(fieldType)) {
                m_liveLinearTempScopes.push_back(m_scopes.size());
            }
            setNode(fi, fieldType);
        }
        m_liveLinearTempScopes.resize(linTempMark);

        const bool zeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
        if (!zeroed) {
            for (const auto& f : fields) {
                if (!provided.contains(f.name)) {
                    m_diags.error("E_SEMA_MISSING_FIELD", m_ast.spans[id],
                                  "missing field '" + std::string(m_strings.view(f.name)) + "' in '"
                                      + m_out.types.format(ty, m_strings) + "' literal");
                }
            }
        } else {
            for (const auto& f : fields) {
                if (!provided.contains(f.name) && !m_out.types.isZeroValid(f.type)) {
                    m_diags.error("E_SEMA_NOT_ZERO_VALID", m_ast.spans[id],
                                  "omitted field '" + std::string(m_strings.view(f.name)) + "' of type '"
                                      + m_out.types.format(f.type, m_strings)
                                      + "' does not satisfy 'ZeroValid' for `..zeroed`");
                }
            }
        }
        const TypeId litTy = (tk == TypeKind::Table) ? m_out.types.internTableRow(ty) : ty;
        const TypeId resTy = diverged ? kNeverType : litTy;
        setNode(id, resTy, TargetKind::TypeName, litTy);
        setNodeClosureDepth(id, maxFieldDepth);
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fiNode = listItem(s, i);
            if (fiNode != kInvalidNode && m_ast.kinds[fiNode] == NodeKind::FieldInit) {
                const NodeId fExpr = m_ast.a[fiNode];
                appendNodeBorrowOrigins(id, fExpr);
                mergeNodeScratchRegion(id, nodeScratchRegion(fExpr));
            }
        }
        return resTy;
    }

    TypeId checkFieldExpr(NodeId id, TypeId expected, bool forPlaceWrite, bool allowTableColAccess,
                          bool allowTempTableCol, bool allowFnValue = false)
    {
        const NodeId base = m_ast.a[id];
        const SymId field = m_ast.names[id];
        const std::string_view fname = m_strings.view(field);

        // Option.None or Option.[T].None
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr
            && m_strings.view(m_ast.names[base]) == "Option") {
            if (fname == "None") {
                if (m_out.types.kindOf(expected) == TypeKind::Option) {
                    setNode(id, expected, TargetKind::OptionNone, expected);
                    return expected;
                }
                m_diags.error("E_SEMA_AMBIGUOUS_OPTION", m_ast.spans[id],
                              "cannot infer type of 'Option.None'; annotate the type or use `Option.[T].None`");
                return kErrorType;
            }
        }
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::GenericApplyExpr) {
            const TypeId genTy = resolveGenericTypeApply(base, /*reportErrors=*/true);
            setNode(base, genTy, TargetKind::TypeName, genTy);
            if (genTy == kErrorType) {
                return kErrorType;
            }
            if (m_out.types.kindOf(genTy) == TypeKind::Option && fname == "None") {
                setNode(id, genTy, TargetKind::OptionNone, genTy);
                return genTy;
            }
            if (m_out.types.kindOf(genTy) == TypeKind::Id && fname == "NULL") {
                setNode(id, genTy, TargetKind::IdNull, genTy);
                return genTy;
            }
            if (m_out.types.kindOf(genTy) == TypeKind::Enum) {
                const auto& ei = m_out.types.enumInfo(genTy);
                for (uint32_t i = 0; i < ei.variants.size(); ++i) {
                    if (ei.variants[i].name == field) {
                        if (!ei.variants[i].payloads.empty()) {
                            m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id],
                                          "variant '" + std::string(fname) + "' requires payload arguments");
                        }
                        setNode(id, genTy, TargetKind::EnumVariant, i);
                        return genTy;
                    }
                }
                m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[id],
                              "enum '" + m_out.types.format(genTy, m_strings) + "' has no variant '"
                                  + std::string(fname) + "'");
                return kErrorType;
            }
            m_diags.error("E_SEMA_NO_FIELD", m_ast.spans[id],
                          "type '" + m_out.types.format(genTy, m_strings) + "' has no static member '"
                              + std::string(fname) + "'");
            return kErrorType;
        }

        // Imported module member: `alias.CONST` (only when not shadowed by a local binding)
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr && lookupLocal(m_ast.names[base]) == 0) {
            if (const auto ait = curMod().importAliasToModId.find(m_ast.names[base]);
                ait != curMod().importAliasToModId.end()) {
                const uint32_t targetModId = ait->second;
                const auto& targetEnv = m_modules[targetModId];
                setNode(base, kUnitType, TargetKind::ModuleAlias, targetModId);
                if (const auto cit = targetEnv.constByName.find(field); cit != targetEnv.constByName.end()) {
                    const uint32_t cid = cit->second;
                    const auto& ci = m_out.consts[cid];
                    if (targetModId != m_curMod && !ci.isPub) {
                        m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[id],
                                      "constant '" + std::string(fname) + "' in module '" + targetEnv.pathStr
                                          + "' is private",
                                      "mark the declaration `pub` to export it");
                    }
                    setNode(id, ci.type, TargetKind::Const, cid);
                    return ci.type;
                }
                if ((allowFnValue || m_out.types.kindOf(expected) == TypeKind::FnType)
                    && targetEnv.fnByName.contains(field)) {
                    const uint32_t fnIdx = targetEnv.fnByName.at(field);
                    if (m_out.fns[fnIdx].isKernel) {
                        m_diags.error("E_SEMA_KERNEL_DIRECT_CALL", m_ast.spans[id],
                                      "cannot use '@kernel' function '" + std::string(fname) + "' as a function value",
                                      "invoke kernels through Kernel.dispatch_cpu or inspect SPIR-V via Kernel.spirv");
                        return kErrorType;
                    }
                    if (targetModId != m_curMod && !m_out.fns[fnIdx].isPub) {
                        m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[id],
                                      "function '" + std::string(fname) + "' in module '" + targetEnv.pathStr
                                          + "' is private",
                                      "mark the declaration `pub` to export it");
                    }
                    if (!m_out.fns[fnIdx].hasBody && !m_out.fns[fnIdx].isExternC) {
                        m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[id],
                                      "function '" + std::string(fname) + "' has no body");
                    }
                    const TypeId fty = fnToFnType(fnIdx);
                    recordCoercedFnValue(fnIdx);
                    setNode(id, fty, TargetKind::FnValue, fnIdx);
                    return fty;
                }
                if (targetEnv.fnByName.contains(field) || targetEnv.typeByName.contains(field)
                    || targetEnv.genericFns.contains(field) || targetEnv.genericTypes.contains(field)
                    || targetEnv.capByName.contains(field) || targetEnv.capsetByName.contains(field)) {
                    m_diags.error("E_SEMA_NOT_A_VALUE", m_ast.spans[id],
                                  "'" + std::string(m_strings.view(m_ast.names[base])) + "." + std::string(fname)
                                      + "' is a type or function, not a value");
                    return kErrorType;
                }
                if (targetEnv.variadicCFns.contains(field)) {
                    m_diags.error("E_SEMA_FFI_VARIADIC", m_ast.spans[id],
                                  "cannot reference variadic C function '" + std::string(fname) + "' directly",
                                  "wrap '" + std::string(fname) + "' in a fixed-arity `overlay c` function");
                    return kErrorType;
                }
                m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id],
                              "module '" + targetEnv.pathStr + "' has no member '" + std::string(fname) + "'");
                return kErrorType;
            }
        }

        // Enum unit variant: `MyEnum.Variant` or `alias.MyEnum.Variant`
        TypeId enumTargetTy = kErrorType;
        if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::IdentExpr && lookupLocal(m_ast.names[base]) == 0) {
            const auto tit = curMod().typeByName.find(m_ast.names[base]);
            if (tit != curMod().typeByName.end() && m_out.types.kindOf(tit->second) == TypeKind::Enum) {
                enumTargetTy = tit->second;
                setNode(base, enumTargetTy, TargetKind::TypeName, enumTargetTy);
            }
        } else if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr) {
            const NodeId modNode = m_ast.a[base];
            if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr
                && lookupLocal(m_ast.names[modNode]) == 0) {
                if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                    ait != curMod().importAliasToModId.end()) {
                    const auto& targetEnv = m_modules[ait->second];
                    const std::string_view tname = m_strings.view(m_ast.names[base]);
                    if (targetEnv.typeSymByStr.contains(tname) || targetEnv.pendingAliasByStr.contains(tname)) {
                        setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                        const TypeId importedTy = lookupImportedType(ait->second, tname, m_ast.spans[base]);
                        if (m_out.types.kindOf(importedTy) == TypeKind::Enum) {
                            enumTargetTy = importedTy;
                            setNode(base, enumTargetTy, TargetKind::TypeName, enumTargetTy);
                        } else if (importedTy == kErrorType) {
                            return kErrorType;
                        }
                    }
                }
            }
        }
        if (enumTargetTy != kErrorType) {
            const auto& ei = m_out.types.enumInfo(enumTargetTy);
            for (uint32_t i = 0; i < ei.variants.size(); ++i) {
                if (ei.variants[i].name == field) {
                    if (!ei.variants[i].payloads.empty()) {
                        m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id],
                                      "variant '" + std::string(fname) + "' requires payload arguments");
                    }
                    setNode(id, enumTargetTy, TargetKind::EnumVariant, i);
                    return enumTargetTy;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[id],
                          "enum '" + std::string(m_strings.view(ei.name)) + "' has no variant '" + std::string(fname)
                              + "'");
            return kErrorType;
        }

        const TypeId bt = checkExpr(base, kErrorType, /*forPlaceWrite=*/false, /*allowTableColAccess=*/true);
        if (bt == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (bt == kErrorType) {
            return kErrorType;
        }
        // Table column projection: `tbl.col` -> `tbl.col.<name>`
        if (m_out.types.kindOf(bt) == TypeKind::Table) {
            if (m_out.nodeTargetKinds[base] == TargetKind::TableColAccess) {
                const auto& ti = m_out.types.tableInfo(bt);
                for (uint32_t i = 0; i < ti.cols.size(); ++i) {
                    if (ti.cols[i].name == field) {
                        const NodeId tblNode = m_ast.a[base];
                        const PlaceMutInfo placeInfo = inspectPlaceMutability(tblNode);
                        if (!allowTempTableCol && !placeInfo.isPlace) {
                            m_diags.error("E_SEMA_TEMP_TABLE_SLICE", m_ast.spans[id],
                                          "cannot form a column view slice from a temporary table",
                                          "bind the table to a local variable before taking `.col.<column>`");
                        }
                        const bool wantReadOnly = (m_out.types.kindOf(expected) == TypeKind::ViewSlice
                                                   && !m_out.types.viewSliceInfo(expected).isMut);
                        const bool isMut = placeInfo.isPlace && placeInfo.isMut && !wantReadOnly;
                        const TypeId sliceTy = m_out.types.internViewSlice(ti.cols[i].type, isMut);
                        setNode(id, sliceTy, TargetKind::TableColField, i);
                        if (placeInfo.rootLocal != 0) {
                            setNodeBorrowOrigins(id, {BorrowOrigin{placeInfo.rootLocal, i, isMut}});
                        }
                        return sliceTy;
                    }
                }
                m_diags.error("E_SEMA_UNKNOWN_COLUMN", m_ast.spans[id],
                              "table '" + std::string(m_strings.view(ti.name)) + "' has no column '"
                                  + std::string(fname) + "'");
                return kErrorType;
            }
            if (fname == "col") {
                if (!allowTableColAccess) {
                    m_diags.error("E_SEMA_TABLE_FIELD", m_ast.spans[id],
                                  "select a column after '.col', such as `tbl.col.<column>[idx]`");
                    return kErrorType;
                }
                setNode(id, bt, TargetKind::TableColAccess, bt);
                return bt;
            }
            m_diags.error("E_SEMA_TABLE_FIELD", m_ast.spans[id],
                          "access table columns through `tbl.col.<column>[idx]` or `Table.len(tbl)`");
            return kErrorType;
        }

        if (m_out.types.kindOf(bt) == TypeKind::SimdVec) {
            const auto& sv = m_out.types.simdVecInfo(bt);
            if (sv.lanes <= 4U) {
                uint32_t laneIdx = 4U;
                if (fname == "x") {
                    laneIdx = 0U;
                } else if (fname == "y") {
                    laneIdx = 1U;
                } else if (fname == "z") {
                    laneIdx = 2U;
                } else if (fname == "w") {
                    laneIdx = 3U;
                }
                if (laneIdx < sv.lanes) {
                    setNode(id, sv.elem, TargetKind::SimdLane, laneIdx);
                    return sv.elem;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_FIELD", m_ast.spans[id],
                          "SIMD vector '" + m_out.types.format(bt, m_strings) + "' has no lane field '"
                              + std::string(fname) + "'");
            return kErrorType;
        }

        if (m_out.types.kindOf(bt) == TypeKind::Struct) {
            if (m_out.types.isLinear(bt) && !inspectPlaceMutability(base).isPlace) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[base],
                              "cannot project field from temporary linear struct '" + m_out.types.format(bt, m_strings)
                                  + "'",
                              "bind the linear struct to a variable before reading its fields");
            }
            const auto& si = m_out.types.structInfo(bt);
            for (const auto& f : si.fields) {
                if (f.name == field) {
                    if (si.isUnion && !forPlaceWrite) {
                        bool allBitValid = true;
                        for (const auto& uf : si.fields) {
                            if (!m_out.types.isBitValid(uf.type)) {
                                allBitValid = false;
                                break;
                            }
                        }
                        if (!allBitValid && !m_activeCaps.contains(kCapFfi)) {
                            m_diags.error("E_SEMA_UNION_UNSAFE_READ", m_ast.spans[id],
                                          "reading field '" + std::string(fname) + "' of C union '"
                                              + std::string(m_strings.view(si.name))
                                              + "' with non-BitValid fields requires `needs Ffi` or `trust(...)`");
                        }
                    }
                    setNode(id, f.type);
                    if (containsNonEscapingFn(f.type)) {
                        setNodeClosureDepth(id, nodeClosureDepth(base));
                    }
                    if (containsAnyView(f.type)) {
                        appendNodeBorrowOrigins(id, base);
                        mergeNodeScratchRegion(id, nodeScratchRegion(base));
                    }
                    return f.type;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_FIELD", m_ast.spans[id],
                          "struct '" + std::string(m_strings.view(si.name)) + "' has no field '" + std::string(fname)
                              + "'");
            return kErrorType;
        }
        if (m_out.types.kindOf(bt) == TypeKind::TableRow) {
            const auto& ti = m_out.types.tableInfo(m_out.types.tableRowTarget(bt));
            for (const auto& col : ti.cols) {
                if (col.name == field) {
                    setNode(id, col.type);
                    if (containsAnyView(col.type)) {
                        appendNodeBorrowOrigins(id, base);
                        mergeNodeScratchRegion(id, nodeScratchRegion(base));
                    }
                    return col.type;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_COLUMN", m_ast.spans[id],
                          "table row '" + std::string(m_strings.view(ti.name)) + "' has no column '"
                              + std::string(fname) + "'");
            return kErrorType;
        }

        m_diags.error("E_SEMA_NO_FIELD", m_ast.spans[id],
                      "type '" + m_out.types.format(bt, m_strings) + "' has no field '" + std::string(fname)
                          + "' (Stria uses Type.func(x) instead of value methods)");
        return kErrorType;
    }

    struct SliceDstCheckResult
    {
        TypeId dstType = kErrorType;
        TypeId elemType = kErrorType;
        bool diverged = false;
    };

    SliceDstCheckResult checkMutSliceOrArrayDstArg(NodeId argNode, std::string_view fnLabel,
                                                   std::unordered_set<uint32_t>& mutRoots,
                                                   std::unordered_set<uint32_t>& readRoots)
    {
        SliceDstCheckResult res;
        const NodeId argExpr = m_ast.a[argNode];
        if ((m_ast.flags[argNode] & kFlagInout) == 0) {
            m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[argNode],
                          "first argument to '" + std::string(fnLabel) + "' must be passed as `inout`");
        }
        m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
        m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
        const TypeId dstTy = checkExpr(argExpr, kErrorType);
        const auto argLocals = std::move(m_callArgTrackers.back().locals);
        auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
        m_callArgTrackers.pop_back();
        const auto argDirectMut = std::move(m_mutatedTrackers.back().locals);
        m_mutatedTrackers.pop_back();
        for (uint32_t dm : argDirectMut) {
            argMutLocals.insert(dm);
        }
        res.dstType = dstTy;
        if (dstTy == kNeverType) {
            res.diverged = true;
            return res;
        }
        if (isPackedFieldProjection(argExpr)) {
            m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[argNode],
                          "cannot take 'inout' borrow of field inside '@packed' struct");
        } else if (isStridedStd140ArrayField(argExpr)) {
            m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[argNode],
                          "cannot take contiguous 'inout' borrow of strided '@layout(std140)' array");
        }
        const NodeId placeTarget =
            (m_out.nodeTargetKinds[argExpr] == TargetKind::TableColField) ? m_ast.a[m_ast.a[argExpr]] : argExpr;
        const uint32_t lid = checkMutablePlace(placeTarget);
        std::unordered_set<uint32_t> lidOriginMutLocals;
        if (lid != 0) {
            if (mutRoots.contains(lid) || readRoots.contains(lid)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                              "conflicting 'inout' borrow of '" + std::string(m_strings.view(m_out.locals[lid].name))
                                  + "' in '" + std::string(fnLabel) + "'");
            }
            mutRoots.insert(lid);
            CallArgTracker lidOrigins{m_out.locals.size(), {}, {}, {}, false};
            expandTrackedOrigins(lid, /*asMut=*/true, lidOrigins);
            lidOriginMutLocals = std::move(lidOrigins.mutLocals);
            for (uint32_t ml : lidOriginMutLocals) {
                if (ml != lid && !argMutLocals.contains(ml)) {
                    if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable borrow of '"
                                          + std::string(m_strings.view(m_out.locals[ml].name)) + "' in '"
                                          + std::string(fnLabel) + "'");
                    }
                    mutRoots.insert(ml);
                }
            }
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[argNode]);
            recordMutatedLocal(lid, m_ast.spans[argNode]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[argNode]);
        }
        for (uint32_t ml : argMutLocals) {
            if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                              "conflicting mutable capture or borrow of '"
                                  + std::string(m_strings.view(m_out.locals[ml].name)) + "' in '" + std::string(fnLabel)
                                  + "'");
            }
        }
        for (uint32_t other : argLocals) {
            if (other == lid || argMutLocals.contains(other) || lidOriginMutLocals.contains(other)) {
                continue;
            }
            if (mutRoots.contains(other)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                              "cannot borrow '" + std::string(m_strings.view(m_out.locals[other].name))
                                  + "' while it is also borrowed 'inout' in '" + std::string(fnLabel) + "'");
            }
        }
        for (uint32_t ml : argMutLocals) {
            mutRoots.insert(ml);
        }
        for (uint32_t other : argLocals) {
            if (other != lid && !argMutLocals.contains(other) && !lidOriginMutLocals.contains(other)) {
                readRoots.insert(other);
            }
        }

        const TypeKind dk = m_out.types.kindOf(dstTy);
        if (dk == TypeKind::ViewSlice && m_out.types.viewSliceInfo(dstTy).isMut) {
            res.elemType = m_out.types.viewSliceInfo(dstTy).elem;
        } else if (dk == TypeKind::Array) {
            res.elemType = m_out.types.arrayInfo(dstTy).elem;
        } else if (dstTy != kErrorType) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[argNode],
                          "'" + std::string(fnLabel)
                              + "' destination must be a mutable slice ('view mut [T]') or array, got '"
                              + m_out.types.format(dstTy, m_strings) + "'");
        }
        return res;
    }

    TypeId checkTrackedValueArg(NodeId argNode, TypeId expected, std::string_view fnLabel,
                                std::unordered_set<uint32_t>& mutRoots, std::unordered_set<uint32_t>& readRoots)
    {
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                          "argument to '" + std::string(fnLabel) + "' must not be marked 'inout'");
        }
        const NodeId argExpr = m_ast.a[argNode];
        m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
        m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
        const TypeId at = checkExpr(argExpr, expected);
        if (const auto boIt = m_nodeBorrowOrigins.find(argExpr); boIt != m_nodeBorrowOrigins.end()) {
            auto& tr = m_callArgTrackers.back();
            for (const auto& bo : boIt->second) {
                if (bo.ownerLocalId != 0 && bo.ownerLocalId < tr.outerLocalLimit) {
                    if (bo.isMut) {
                        tr.mutLocals.insert(bo.ownerLocalId);
                    } else {
                        tr.locals.insert(bo.ownerLocalId);
                    }
                }
                expandTrackedOrigins(bo.ownerLocalId, bo.isMut, tr);
            }
        }
        const auto argLocals = std::move(m_callArgTrackers.back().locals);
        auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
        m_callArgTrackers.pop_back();
        const auto argDirectMut = std::move(m_mutatedTrackers.back().locals);
        m_mutatedTrackers.pop_back();
        for (uint32_t dm : argDirectMut) {
            argMutLocals.insert(dm);
        }
        for (uint32_t ml : argMutLocals) {
            if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                              "conflicting mutable capture or borrow of '"
                                  + std::string(m_strings.view(m_out.locals[ml].name)) + "' in '" + std::string(fnLabel)
                                  + "'");
            }
        }
        for (uint32_t usedLid : argLocals) {
            if (argMutLocals.contains(usedLid)) {
                continue;
            }
            if (mutRoots.contains(usedLid)) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                              "cannot borrow '" + std::string(m_strings.view(m_out.locals[usedLid].name))
                                  + "' while it is also borrowed 'inout' in '" + std::string(fnLabel) + "'");
            }
        }
        for (uint32_t ml : argMutLocals) {
            mutRoots.insert(ml);
        }
        for (uint32_t usedLid : argLocals) {
            if (!argMutLocals.contains(usedLid)) {
                readRoots.insert(usedLid);
            }
        }
        return at;
    }

    TypeId extractReadableSliceElem(NodeId argNode, TypeId srcTy, std::string_view fnLabel)
    {
        if (srcTy == kErrorType || srcTy == kNeverType) {
            return kErrorType;
        }
        if (srcTy == kStrType) {
            return kU8Type;
        }
        const TypeKind sk = m_out.types.kindOf(srcTy);
        if (sk == TypeKind::ViewSlice) {
            return m_out.types.viewSliceInfo(srcTy).elem;
        }
        if (sk == TypeKind::Array) {
            const NodeId argExpr = m_ast.a[argNode];
            if (isPackedFieldProjection(argExpr)) {
                m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[argNode],
                              "cannot read contiguous slice from field inside '@packed' struct");
            } else if (isStridedStd140ArrayField(argExpr)) {
                m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[argNode],
                              "cannot read contiguous slice from strided '@layout(std140)' array");
            }
            return m_out.types.arrayInfo(srcTy).elem;
        }
        m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[argNode],
                      "'" + std::string(fnLabel) + "' source must be a slice, array or Str, got '"
                          + m_out.types.format(srcTy, m_strings) + "'");
        return kErrorType;
    }

    TypeId checkSimdLoadCall(NodeId callId, TypeId vecTy, std::string_view typeLabel, uint32_t s, uint32_t c)
    {
        const SimdVecInfo sv = m_out.types.simdVecInfo(vecTy);
        const std::string fnLabel = std::string(typeLabel) + ".load";
        if (c != 2) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          "'" + fnLabel + "' takes 2 arguments: `(src, offset)`");
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return vecTy;
        }
        std::unordered_set<uint32_t> mutRoots;
        std::unordered_set<uint32_t> readRoots;
        const NodeId srcArg = listItem(s, 0);
        const NodeId offArg = listItem(s, 1);
        const NodeId srcExpr = m_ast.a[srcArg];
        const TypeId srcHint = (m_ast.kinds[srcExpr] == NodeKind::ArrayExpr)
            ? m_out.types.internArray(sv.elem, m_ast.b[srcExpr])
            : kErrorType;
        const TypeId srcTy = checkTrackedValueArg(srcArg, srcHint, fnLabel, mutRoots, readRoots);
        const TypeId srcElem = extractReadableSliceElem(srcArg, srcTy, fnLabel);
        if (srcElem != kErrorType && srcElem != sv.elem) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[srcArg],
                          "'" + fnLabel + "' expects element type '" + m_out.types.format(sv.elem, m_strings)
                              + "', got '" + m_out.types.format(srcElem, m_strings) + "'");
        }
        const NodeId offExpr = m_ast.a[offArg];
        const TypeId offTy = checkTrackedValueArg(offArg, kUSizeType, fnLabel, mutRoots, readRoots);
        checkAssignable(kUSizeType, offTy, m_ast.spans[offExpr], "'" + fnLabel + "' offset");
        const TypeId res = (srcTy == kNeverType || offTy == kNeverType) ? kNeverType : vecTy;
        setNode(callId, res, TargetKind::SimdLoad, vecTy);
        return res;
    }

    TypeId checkSimdStoreCall(NodeId callId, TypeId expectedVecTy, std::string_view typeLabel, uint32_t s, uint32_t c)
    {
        const std::string fnLabel = std::string(typeLabel) + ".store";
        if (c != 3) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          "'" + fnLabel + "' takes 3 arguments: `(inout dst, offset, val)`");
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return kUnitType;
        }
        std::unordered_set<uint32_t> mutRoots;
        std::unordered_set<uint32_t> readRoots;
        const NodeId dstArg = listItem(s, 0);
        const NodeId offArg = listItem(s, 1);
        const NodeId valArg = listItem(s, 2);

        const SliceDstCheckResult dst = checkMutSliceOrArrayDstArg(dstArg, fnLabel, mutRoots, readRoots);
        const TypeId offTy = checkTrackedValueArg(offArg, kUSizeType, fnLabel, mutRoots, readRoots);
        checkAssignable(kUSizeType, offTy, m_ast.spans[m_ast.a[offArg]], "'" + fnLabel + "' offset");
        const TypeId valTy = checkTrackedValueArg(valArg, expectedVecTy, fnLabel, mutRoots, readRoots);

        TypeId vecTy = expectedVecTy;
        if (expectedVecTy != kErrorType) {
            checkAssignable(expectedVecTy, valTy, m_ast.spans[m_ast.a[valArg]], "'" + fnLabel + "' value");
        } else if (valTy != kErrorType && valTy != kNeverType) {
            if (!m_out.types.isSimdVec(valTy)) {
                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[m_ast.a[valArg]],
                              "'" + fnLabel + "' expects a SIMD vector value, got '"
                                  + m_out.types.format(valTy, m_strings) + "'");
            } else {
                vecTy = valTy;
            }
        }
        if (vecTy != kErrorType && dst.elemType != kErrorType) {
            const TypeId vecElem = m_out.types.simdVecInfo(vecTy).elem;
            if (dst.elemType != vecElem) {
                m_diags.error(
                    "E_SEMA_TYPE_MISMATCH", m_ast.spans[dstArg],
                    "'" + fnLabel + "' destination element type '" + m_out.types.format(dst.elemType, m_strings)
                        + "' does not match vector element type '" + m_out.types.format(vecElem, m_strings) + "'");
            }
        }
        const TypeId res = (dst.diverged || offTy == kNeverType || valTy == kNeverType) ? kNeverType : kUnitType;
        setNode(callId, res, TargetKind::SimdStore, vecTy);
        return res;
    }

    TypeId checkSimdCtorCall(NodeId callId, TypeId vecTy, std::string_view typeLabel, std::string_view methodName,
                             uint32_t s, uint32_t c)
    {
        // Copy by value: checking lane arguments may intern additional SimdVec types and reallocate m_simdVecs.
        const SimdVecInfo sv = m_out.types.simdVecInfo(vecTy);
        if (methodName == "splat") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                              "'" + std::string(typeLabel) + ".splat' takes 1 argument");
                return vecTy;
            }
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId at = checkExpr(argExpr, sv.elem);
            checkAssignable(sv.elem, at, m_ast.spans[argExpr], "SIMD splat");
            const TypeId res = (at == kNeverType) ? kNeverType : vecTy;
            setNode(callId, res, TargetKind::SimdSplat, vecTy);
            return res;
        }
        const std::string label = methodName.empty()
            ? ("'" + std::string(typeLabel) + "' constructor")
            : ("'" + std::string(typeLabel) + "." + std::string(methodName) + "'");
        if (c != sv.lanes) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          label + " expects " + std::to_string(sv.lanes) + " arguments, got " + std::to_string(c));
        }
        bool diverged = false;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId argExpr = m_ast.a[listItem(s, i)];
            const TypeId at = checkExpr(argExpr, sv.elem);
            if (at == kNeverType) {
                diverged = true;
            }
            checkAssignable(sv.elem, at, m_ast.spans[argExpr], "SIMD lane");
        }
        const TypeId res = diverged ? kNeverType : vecTy;
        setNode(callId, res, TargetKind::SimdNew, vecTy);
        return res;
    }

    TypeId checkDistinctCall(NodeId callId, TypeId distTy, std::string_view mname, uint32_t s, uint32_t c)
    {
        const TypeId underlying = m_out.types.distinctInfo(distTy).underlying;
        const std::string tname(m_strings.view(m_out.types.distinctInfo(distTy).name));
        if (mname == "new") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId], "'" + tname + ".new' takes 1 argument");
                return distTy;
            }
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId at = checkExpr(argExpr, underlying);
            checkAssignable(underlying, at, m_ast.spans[argExpr], "'" + tname + ".new' argument");
            consumeValueIfAffine(argExpr);
            const TypeId res = (at == kNeverType) ? kNeverType : distTy;
            setNode(callId, res, TargetKind::DistinctNew, distTy);
            appendNodeBorrowOrigins(callId, argExpr);
            mergeNodeScratchRegion(callId, nodeScratchRegion(argExpr));
            return res;
        }
        if (mname == "raw") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId], "'" + tname + ".raw' takes 1 argument");
                return underlying;
            }
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId at = checkExpr(argExpr, distTy);
            checkAssignable(distTy, at, m_ast.spans[argExpr], "'" + tname + ".raw' argument");
            consumeValueIfAffine(argExpr);
            const TypeId res = (at == kNeverType) ? kNeverType : underlying;
            setNode(callId, res, TargetKind::DistinctRaw, distTy);
            appendNodeBorrowOrigins(callId, argExpr);
            mergeNodeScratchRegion(callId, nodeScratchRegion(argExpr));
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_FN", m_ast.spans[callId],
                      "distinct type '" + tname + "' has no function '" + std::string(mname)
                          + "' (use `.new` or `.raw`)");
        for (uint32_t i = 0; i < c; ++i) {
            (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
        }
        return kErrorType;
    }

    TypeId checkCapMethodCall(NodeId callId, CapId capId, std::string_view mname, uint32_t s, uint32_t c,
                              bool allowFallible)
    {
        const CapInfo cap = m_out.caps[capId];
        uint32_t methodIdx = std::numeric_limits<uint32_t>::max();
        for (uint32_t i = 0; i < cap.methods.size(); ++i) {
            if (cap.methods[i].nameStr == mname) {
                methodIdx = i;
                break;
            }
        }
        if (methodIdx == std::numeric_limits<uint32_t>::max()) {
            m_diags.error("E_SEMA_UNKNOWN_FN", m_ast.spans[callId],
                          "capability '" + cap.nameStr + "' has no method '" + std::string(mname) + "'");
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return kErrorType;
        }
        checkNeedsSatisfied({capId}, m_ast.spans[callId], cap.nameStr + "." + std::string(mname));
        const CapMethodInfo method = cap.methods[methodIdx];
        const bool argDiverged = checkCallArguments(callId, method.params, s, c, nullptr, nullptr,
                                                    /*calleeNeedsScratch=*/capId == kCapScratch,
                                                    /*returnsView=*/containsAnyView(method.returnType));
        if (!method.failTypes.empty()) {
            if (!allowFallible) {
                m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[callId],
                              "call to fallible capability method '" + cap.nameStr + "." + std::string(mname)
                                  + "' must be handled with `?` or `catch`");
            }
            m_out.fallibleErrTypes[callId] = method.errorType;
        }
        const auto capCallIdx = static_cast<uint32_t>(m_out.capCalls.size());
        m_out.capCalls.push_back(CapCallInfo{capId, methodIdx});
        const TypeId res = argDiverged ? kNeverType : method.returnType;
        setNode(callId, res, TargetKind::CapCall, capCallIdx);
        propagateCallResultBorrowsAndScratch(callId, res, s, c, /*calleeNeedsScratch=*/capId == kCapScratch);
        return res;
    }

    TypeId checkLinearUnpackCall(NodeId callId, TypeId structTy, uint32_t s, uint32_t c)
    {
        const uint32_t defMod = m_out.types.structInfo(structTy).moduleId;
        const std::string tname(m_strings.view(m_out.types.structInfo(structTy).name));
        const std::vector<FieldInfo> fields = m_out.types.structInfo(structTy).fields;
        if (defMod != m_curMod) {
            m_diags.error("E_SEMA_PRIVATE_UNPACK", m_ast.spans[callId],
                          "cannot unpack linear struct '" + tname + "' outside its defining module",
                          "call a consuming function exported by '" + m_modules[defMod].pathStr + "'");
        }
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId], "'" + tname + ".unpack' takes 1 argument");
            return kErrorType;
        }
        const NodeId argExpr = m_ast.a[listItem(s, 0)];
        const TypeId at = checkExpr(argExpr, structTy);
        checkAssignable(structTy, at, m_ast.spans[argExpr], "'" + tname + ".unpack' argument");
        consumeValueIfAffine(argExpr);
        TypeId resTy = kUnitType;
        if (fields.size() == 1) {
            resTy = fields[0].type;
        } else if (fields.size() > 1) {
            std::vector<TypeId> elems;
            elems.reserve(fields.size());
            for (const auto& f : fields) {
                elems.push_back(f.type);
            }
            resTy = m_out.types.internTuple(elems);
        }
        const TypeId outTy = (at == kNeverType) ? kNeverType : resTy;
        setNode(callId, outTy, TargetKind::LinearUnpack, structTy);
        return outTy;
    }

    TypeId checkGenericFnCall(NodeId callId, NodeId calleeNode, const GenericTemplate& tmpl, uint32_t argStart,
                              uint32_t argCount, TypeId expected, bool hasExplicitArgs, uint32_t genArgStart,
                              uint32_t genArgCount, bool allowFallible)
    {
        const SymId fnName = m_ast.names[tmpl.declNode];
        if (tmpl.moduleId != m_curMod && !tmpl.isPub) {
            m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[calleeNode],
                          "function '" + std::string(m_strings.view(fnName)) + "' in module '"
                              + m_modules[tmpl.moduleId].pathStr + "' is private",
                          "mark the declaration `pub` to export it");
        }

        if (hasExplicitArgs) {
            std::vector<TypeId> tArgs;
            std::vector<uint64_t> cArgs;
            std::vector<GenericArgDisplay> disp;
            if (!resolveGenericArgList(tmpl, genArgStart, genArgCount, m_ast.spans[calleeNode], tArgs, cArgs, disp)) {
                for (uint32_t i = 0; i < argCount; ++i) {
                    (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
                }
                return kErrorType;
            }
            const uint32_t fnIdx = instantiateGenericFn(tmpl, tArgs, cArgs, m_ast.spans[calleeNode]);
            if (fnIdx == std::numeric_limits<uint32_t>::max()) {
                for (uint32_t i = 0; i < argCount; ++i) {
                    (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
                }
                return kErrorType;
            }
            const bool hasBody = m_out.fns[fnIdx].hasBody;
            const TypeId retTy = m_out.fns[fnIdx].returnType;
            const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
            const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
            const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
            const TypeId errTy = m_out.fns[fnIdx].errorType;
            if (!hasBody) {
                m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[calleeNode],
                              "function '" + std::string(m_strings.view(fnName)) + "' has no body");
            }
            checkNeedsSatisfied(needsCaps, m_ast.spans[callId], m_strings.view(fnName));
            if (!failTypes.empty()) {
                if (!allowFallible) {
                    m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[callId],
                                  "call to fallible function '" + std::string(m_strings.view(fnName))
                                      + "' must be handled with `?` or `catch`");
                }
                m_out.fallibleErrTypes[callId] = errTy;
            }
            setNode(calleeNode, retTy, TargetKind::Fn, fnIdx);
            const bool calleeNeedsScratch =
                std::find(needsCaps.begin(), needsCaps.end(), kCapScratch) != needsCaps.end();
            const bool argDiverged =
                checkCallArguments(callId, params, argStart, argCount, nullptr, nullptr, calleeNeedsScratch,
                                   /*returnsView=*/containsAnyView(retTy));
            const TypeId res = argDiverged ? kNeverType : retTy;
            setNode(callId, res, TargetKind::Fn, fnIdx);
            propagateCallResultBorrowsAndScratch(callId, res, argStart, argCount, calleeNeedsScratch);
            return res;
        }

        // Implicit type inference: collect AST param nodes and modes from template decl.
        std::vector<NodeId> paramNodes;
        const uint32_t ps = m_ast.a[tmpl.declNode];
        const uint32_t pc = m_ast.b[tmpl.declNode];
        for (uint32_t i = 0; i < pc; ++i) {
            const NodeId item = listItem(ps, i);
            if (item != kInvalidNode && m_ast.kinds[item] == NodeKind::Param) {
                paramNodes.push_back(item);
            }
        }
        if (argCount != paramNodes.size()) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          "expected " + std::to_string(paramNodes.size()) + " arguments, got "
                              + std::to_string(argCount));
        }

        std::unordered_set<uint32_t> readRoots;
        std::unordered_set<uint32_t> mutRoots;
        bool anyDiverged = false;
        const uint32_t n = std::min(argCount, static_cast<uint32_t>(paramNodes.size()));
        std::vector<TypeId> argTypes(n, kErrorType);
        std::vector<uint32_t> inoutArgLids(n, 0);
        const size_t linTempMark = m_liveLinearTempScopes.size();
        std::unordered_map<SymId, TypeId> inferredTypes;
        std::unordered_map<SymId, uint64_t> inferredConsts;
        if (m_ast.c[tmpl.declNode] != kInvalidNode && expected != kErrorType) {
            unifyPatternType(m_ast.c[tmpl.declNode], expected, tmpl, inferredTypes, inferredConsts);
        }

        auto mergeExprOriginsGen = [&](NodeId exprNode, CallArgTracker& tr) {
            if (const auto boIt = m_nodeBorrowOrigins.find(exprNode); boIt != m_nodeBorrowOrigins.end()) {
                for (const auto& bo : boIt->second) {
                    if (bo.ownerLocalId != 0 && bo.ownerLocalId < tr.outerLocalLimit) {
                        if (bo.isMut) {
                            tr.mutLocals.insert(bo.ownerLocalId);
                        } else {
                            tr.locals.insert(bo.ownerLocalId);
                        }
                    }
                    expandTrackedOrigins(bo.ownerLocalId, bo.isMut, tr);
                }
            }
        };

        for (uint32_t i = 0; i < n; ++i) {
            const NodeId argNode = listItem(argStart, i);
            const NodeId argExpr = m_ast.a[argNode];
            const bool argInout = (m_ast.flags[argNode] & kFlagInout) != 0;
            const NodeId pNode = paramNodes[i];
            const bool paramIsInout = (m_ast.flags[pNode] & kFlagInout) != 0;
            const NodeId pTyNode = m_ast.a[pNode];
            const bool isFnParam = (pTyNode != kInvalidNode && m_ast.kinds[pTyNode] == NodeKind::TypeFn);
            FnTypeInfo partialFn;
            const FnTypeInfo* partialFnPtr = nullptr;
            if (isFnParam) {
                partialFn = resolvePartialFnTypeHint(pTyNode, tmpl, inferredTypes, inferredConsts);
                partialFnPtr = &partialFn;
            }

            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            if (paramIsInout) {
                if (!argInout) {
                    m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[argNode],
                                  "argument for 'inout' parameter '" + std::string(m_strings.view(m_ast.names[pNode]))
                                      + "' must be prefixed with `inout`");
                }
                const TypeId at = checkExpr(argExpr, kErrorType, false, false, false, false, isFnParam, partialFnPtr);
                mergeExprOriginsGen(argExpr, m_callArgTrackers.back());
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                const auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
                m_callArgTrackers.pop_back();
                argTypes[i] = at;
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                if (isPackedFieldProjection(argExpr)) {
                    m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[argNode],
                                  "cannot take 'inout' borrow of field inside '@packed' struct");
                } else if (isStridedStd140ArrayField(argExpr)) {
                    m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[argNode],
                                  "cannot take contiguous 'inout' borrow of strided '@layout(std140)' array");
                }
                const uint32_t lid = checkMutablePlace(argExpr);
                inoutArgLids[i] = lid;
                std::unordered_set<uint32_t> lidOriginMutLocals;
                if (lid != 0) {
                    if (mutRoots.contains(lid) || readRoots.contains(lid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting 'inout' borrow of '"
                                          + std::string(m_strings.view(m_out.locals[lid].name)) + "' in the same call");
                    }
                    mutRoots.insert(lid);
                    CallArgTracker lidOrigins{m_out.locals.size(), {}, {}, {}, false};
                    expandTrackedOrigins(lid, /*asMut=*/true, lidOrigins);
                    lidOriginMutLocals = std::move(lidOrigins.mutLocals);
                    for (uint32_t ml : lidOriginMutLocals) {
                        if (ml != lid && !argMutLocals.contains(ml)) {
                            if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                              "conflicting mutable borrow of '"
                                                  + std::string(m_strings.view(m_out.locals[ml].name))
                                                  + "' in the same call");
                            }
                            mutRoots.insert(ml);
                        }
                    }
                    checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                              m_ast.spans[argNode]);
                    recordMutatedLocal(lid, m_ast.spans[argNode]);
                    recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[argNode]);
                }
                for (uint32_t ml : argMutLocals) {
                    if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable capture or borrow of '"
                                          + std::string(m_strings.view(m_out.locals[ml].name)) + "' in the same call");
                    }
                    mutRoots.insert(ml);
                }
                for (uint32_t rl : argLocals) {
                    if (rl == lid || argMutLocals.contains(rl) || lidOriginMutLocals.contains(rl)) {
                        continue;
                    }
                    if (mutRoots.contains(rl)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot read '" + std::string(m_strings.view(m_out.locals[rl].name))
                                          + "' while it is borrowed 'inout' in the same call");
                    }
                    readRoots.insert(rl);
                }
            } else {
                if (argInout) {
                    m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                                  "parameter '" + std::string(m_strings.view(m_ast.names[pNode])) + "' is not 'inout'");
                }
                const TypeId at = checkExpr(argExpr, kErrorType, false, false, false, false, isFnParam, partialFnPtr);
                mergeExprOriginsGen(argExpr, m_callArgTrackers.back());
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                const auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
                m_callArgTrackers.pop_back();
                argTypes[i] = at;
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                for (uint32_t ml : argMutLocals) {
                    if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable capture or borrow of '"
                                          + std::string(m_strings.view(m_out.locals[ml].name)) + "' in the same call");
                    }
                    mutRoots.insert(ml);
                }
                for (uint32_t rl : argLocals) {
                    if (argMutLocals.contains(rl)) {
                        continue;
                    }
                    if (mutRoots.contains(rl)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot read '" + std::string(m_strings.view(m_out.locals[rl].name))
                                          + "' while it is borrowed 'inout' in the same call");
                    }
                    readRoots.insert(rl);
                }
                const bool paramIsMove = (m_ast.flags[pNode] & kFlagMove) != 0;
                const bool paramIsExplicitIn = (m_ast.flags[pNode] & kFlagIn) != 0;
                const ParamMode inferredMode =
                    paramIsMove ? ParamMode::Move : (paramIsExplicitIn ? ParamMode::InBorrow : ParamMode::In);
                if (!paramIsMove && at != kNeverType && at != kErrorType && m_out.types.isLinear(at)) {
                    if (m_ast.kinds[argExpr] == NodeKind::MoveExpr || !inspectPlaceMutability(argExpr).isPlace) {
                        m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[argExpr],
                                      "cannot pass a temporary or moved linear value to borrowed 'in' parameter '"
                                          + std::string(m_strings.view(m_ast.names[pNode])) + "'",
                                      "bind the linear value to a variable before borrowing it");
                    }
                }
                const bool borrowByPtr = !paramIsMove && isParamPassedByPtr(m_out.types, at, inferredMode);
                if ((inferredMode == ParamMode::InBorrow || borrowByPtr) && at != kNeverType && at != kErrorType
                    && m_ast.kinds[argExpr] == NodeKind::MoveExpr) {
                    m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[argExpr],
                                  "cannot 'move' into borrowed 'in' parameter '"
                                      + std::string(m_strings.view(m_ast.names[pNode])) + "'",
                                  "pass the value directly without `move`");
                }
                if (paramIsMove
                    || (!paramIsExplicitIn && !borrowByPtr && !m_out.types.isPlain(at) && !isCopyableView(at)
                        && !m_out.types.isLinear(at))) {
                    consumeValueIfAffine(argExpr);
                }
                if (paramIsMove && at != kNeverType && at != kErrorType && m_out.types.isLinear(at)) {
                    m_liveLinearTempScopes.push_back(m_scopes.size());
                }
            }
            unifyPatternType(pTyNode, argTypes[i], tmpl, inferredTypes, inferredConsts);
        }
        m_liveLinearTempScopes.resize(linTempMark);
        for (uint32_t i = n; i < argCount; ++i) {
            (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
        }

        std::vector<TypeId> tArgs;
        std::vector<uint64_t> cArgs;
        std::unordered_map<SymId, TypeId> resolvedTSubst;
        std::unordered_map<SymId, uint64_t> resolvedCSubst;
        bool missing = false;
        for (const auto& gp : tmpl.params) {
            if (gp.isConst) {
                const auto it = inferredConsts.find(gp.name);
                if (it == inferredConsts.end()) {
                    m_diags.error("E_SEMA_INFER_GENERIC", m_ast.spans[calleeNode],
                                  "cannot infer const generic argument '" + std::string(m_strings.view(gp.name))
                                      + "' for '" + std::string(m_strings.view(fnName)) + "'; specify `"
                                      + std::string(m_strings.view(fnName)) + ".[...](...)`");
                    missing = true;
                } else {
                    cArgs.push_back(it->second);
                    resolvedCSubst[gp.name] = it->second;
                }
            } else {
                const auto it = inferredTypes.find(gp.name);
                if (it != inferredTypes.end()) {
                    tArgs.push_back(it->second);
                    resolvedTSubst[gp.name] = it->second;
                } else if (gp.constOrDefaultType != kInvalidNode) {
                    const uint32_t prevMod = m_curMod;
                    auto prevTSubst = std::move(m_typeParamSubst);
                    auto prevCSubst = std::move(m_constParamSubst);
                    m_curMod = tmpl.moduleId;
                    m_typeParamSubst = resolvedTSubst;
                    m_constParamSubst = resolvedCSubst;
                    const TypeId defTy = resolveType(gp.constOrDefaultType);
                    m_curMod = prevMod;
                    m_typeParamSubst = std::move(prevTSubst);
                    m_constParamSubst = std::move(prevCSubst);
                    tArgs.push_back(defTy);
                    resolvedTSubst[gp.name] = defTy;
                } else {
                    m_diags.error("E_SEMA_INFER_GENERIC", m_ast.spans[calleeNode],
                                  "cannot infer generic type argument '" + std::string(m_strings.view(gp.name))
                                      + "' for '" + std::string(m_strings.view(fnName)) + "'; specify `"
                                      + std::string(m_strings.view(fnName)) + ".[...](...)`");
                    missing = true;
                }
            }
        }
        if (missing) {
            return kErrorType;
        }

        checkGenParamBounds(tmpl, tArgs, m_ast.spans[calleeNode]);
        const uint32_t fnIdx = instantiateGenericFn(tmpl, tArgs, cArgs, m_ast.spans[calleeNode]);
        if (fnIdx == std::numeric_limits<uint32_t>::max()) {
            return kErrorType;
        }
        const bool hasBody = m_out.fns[fnIdx].hasBody;
        const TypeId retTy = m_out.fns[fnIdx].returnType;
        const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
        const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
        const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
        const TypeId errTy = m_out.fns[fnIdx].errorType;
        if (!hasBody) {
            m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[calleeNode],
                          "function '" + std::string(m_strings.view(fnName)) + "' has no body");
        }
        checkNeedsSatisfied(needsCaps, m_ast.spans[callId], m_strings.view(fnName));
        if (!failTypes.empty()) {
            if (!allowFallible) {
                m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[callId],
                              "call to fallible function '" + std::string(m_strings.view(fnName))
                                  + "' must be handled with `?` or `catch`");
            }
            m_out.fallibleErrTypes[callId] = errTy;
        }
        const bool calleeNeedsScratch = std::find(needsCaps.begin(), needsCaps.end(), kCapScratch) != needsCaps.end();
        for (uint32_t i = 0; i < n && i < params.size(); ++i) {
            const NodeId argNode = listItem(argStart, i);
            if (params[i].mode == ParamMode::Inout) {
                checkInoutAssignable(params[i].type, argTypes[i], m_ast.spans[argNode],
                                     "argument '" + std::string(m_strings.view(params[i].name)) + "'");
                const uint32_t lid = inoutArgLids[i];
                if (calleeNeedsScratch && lid != 0 && lid < m_localScratchRegion.size()
                    && m_localScratchRegion[lid] != 0 && m_activeScratchRegion != 0
                    && m_localScratchRegion[lid] != m_activeScratchRegion
                    && (containsTempArena(params[i].type) || containsTempArena(argTypes[i]))) {
                    m_diags.error("E_SEMA_SCRATCH_REGION", m_ast.spans[argNode],
                                  "cannot pass outer-region scratch value '"
                                      + std::string(m_strings.view(m_out.locals[lid].name))
                                      + "' as 'inout' to callee requiring 'Scratch' inside an inner 'with Scratch' "
                                        "block");
                }
            } else {
                checkAssignable(params[i].type, argTypes[i], m_ast.spans[argNode],
                                "argument '" + std::string(m_strings.view(params[i].name)) + "'");
                if (containsAnyView(retTy)) {
                    checkTempBorrowedInViewReturn(params[i], m_ast.a[argNode], argTypes[i]);
                }
            }
        }
        setNode(calleeNode, retTy, TargetKind::Fn, fnIdx);
        const TypeId res = anyDiverged ? kNeverType : retTy;
        setNode(callId, res, TargetKind::Fn, fnIdx);
        propagateCallResultBorrowsAndScratch(callId, res, argStart, argCount, calleeNeedsScratch);
        return res;
    }

    bool parseAtomicOrderArg(NodeId argNode, AtomicOrder& outOrder)
    {
        if (argNode == kInvalidNode) {
            return false;
        }
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                          "atomic ordering argument cannot be 'inout'");
        }
        const NodeId expr = m_ast.a[argNode];
        if (expr != kInvalidNode && m_ast.kinds[expr] == NodeKind::DotVariantExpr) {
            const std::string_view name = m_strings.view(m_ast.names[expr]);
            setNode(expr, kUnitType);
            if (name == "relaxed") {
                outOrder = AtomicOrder::Relaxed;
                return true;
            }
            if (name == "acquire") {
                outOrder = AtomicOrder::Acquire;
                return true;
            }
            if (name == "release") {
                outOrder = AtomicOrder::Release;
                return true;
            }
            if (name == "acq_rel") {
                outOrder = AtomicOrder::AcqRel;
                return true;
            }
            if (name == "seq_cst") {
                outOrder = AtomicOrder::SeqCst;
                return true;
            }
            m_diags.error("E_SEMA_ATOMIC_ORDERING", m_ast.spans[expr],
                          "invalid atomic memory ordering '." + std::string(name)
                              + "' (expected '.relaxed', '.acquire', '.release', '.acq_rel', or '.seq_cst')");
            return false;
        }
        m_diags.error(
            "E_SEMA_ATOMIC_ORDERING", m_ast.spans[argNode],
            "expected atomic memory ordering ('.relaxed', '.acquire', '.release', '.acq_rel', or '.seq_cst')");
        return false;
    }

    TypeId checkAtomicNewCall(NodeId id, TypeId explicitAtomicTy, uint32_t s, uint32_t c, TypeId expected)
    {
        m_out.usesAtomics = true;
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Atomic.new' takes 1 argument");
            return explicitAtomicTy != kErrorType ? explicitAtomicTy : kErrorType;
        }
        const NodeId argNode = listItem(s, 0);
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode], "'Atomic.new' argument is not 'inout'");
        }
        TypeId elemHint = kErrorType;
        if (explicitAtomicTy != kErrorType && m_out.types.kindOf(explicitAtomicTy) == TypeKind::Atomic) {
            elemHint = m_out.types.atomicInfo(explicitAtomicTy).elem;
        } else if (m_out.types.kindOf(expected) == TypeKind::Atomic) {
            elemHint = m_out.types.atomicInfo(expected).elem;
        }
        const NodeId valExpr = m_ast.a[argNode];
        const TypeId vt = checkExpr(valExpr, elemHint);
        if (vt == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (vt == kErrorType) {
            return kErrorType;
        }
        if (elemHint != kErrorType) {
            checkAssignable(elemHint, vt, m_ast.spans[valExpr], "'Atomic.new' initial value");
        }
        const TypeId finalElem = (elemHint != kErrorType) ? elemHint : vt;
        if (!m_out.types.isValidAtomicElem(finalElem)) {
            m_diags.error("E_SEMA_ATOMIC_INVALID", m_ast.spans[valExpr],
                          "'Atomic[T]' requires a lock-free scalar type (bool, i8..i64, isize, u8..u64, usize), got '"
                              + m_out.types.format(finalElem, m_strings) + "'");
            return kErrorType;
        }
        const TypeId atomicTy = m_out.types.internAtomic(finalElem);
        setNode(id, atomicTy, TargetKind::AtomicNew, atomicTy);
        return atomicTy;
    }

    TypeId checkAtomicOpCall(NodeId id, std::string_view mname, uint32_t s, uint32_t c, TypeId expected)
    {
        if (mname == "new") {
            return checkAtomicNewCall(id, kErrorType, s, c, expected);
        }
        m_out.usesAtomics = true;
        auto checkAtomicTargetArg = [&](NodeId aArg, TypeId& elemOut) -> TypeId {
            if ((m_ast.flags[aArg] & kFlagInout) != 0) {
                m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[aArg],
                              "'Atomic." + std::string(mname) + "' takes 'in a: Atomic[T]', not 'inout'",
                              "remove `inout`; Atomic[T] uses interior mutability");
            }
            const NodeId aExpr = m_ast.a[aArg];
            if (aExpr != kInvalidNode && m_ast.kinds[aExpr] == NodeKind::MoveExpr) {
                m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[aExpr],
                              "cannot 'move' Atomic into 'Atomic." + std::string(mname) + "'; it borrows the atomic");
            }
            const TypeId at = checkExpr(aExpr, kErrorType);
            if (at == kNeverType || at == kErrorType) {
                return at;
            }
            if (m_out.types.kindOf(at) != TypeKind::Atomic) {
                m_diags.error("E_SEMA_ATOMIC_INVALID", m_ast.spans[aArg],
                              "'Atomic." + std::string(mname) + "' expects 'Atomic[T]', got '"
                                  + m_out.types.format(at, m_strings) + "'");
                return kErrorType;
            }
            elemOut = m_out.types.atomicInfo(at).elem;
            return at;
        };

        if (mname == "load") {
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Atomic.load' takes 2 arguments: `Atomic.load(a, .ord)`");
                return kErrorType;
            }
            TypeId elemTy = kErrorType;
            const TypeId at = checkAtomicTargetArg(listItem(s, 0), elemTy);
            AtomicOrder ord = AtomicOrder::SeqCst;
            if (parseAtomicOrderArg(listItem(s, 1), ord)) {
                if (ord == AtomicOrder::Release || ord == AtomicOrder::AcqRel) {
                    m_diags.error("E_SEMA_ATOMIC_ORDERING", m_ast.spans[listItem(s, 1)],
                                  "'Atomic.load' forbids '.release' and '.acq_rel' memory orderings");
                }
            }
            if (at == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (at == kErrorType) {
                return kErrorType;
            }
            const auto opIdx = static_cast<uint32_t>(m_out.atomicOps.size());
            m_out.atomicOps.push_back(AtomicOpInfo{at, ord, AtomicOrder::Relaxed});
            setNode(id, elemTy, TargetKind::AtomicLoad, opIdx);
            return elemTy;
        }
        if (mname == "store") {
            if (c != 3) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Atomic.store' takes 3 arguments: `Atomic.store(a, val, .ord)`");
                return kUnitType;
            }
            TypeId elemTy = kErrorType;
            const TypeId at = checkAtomicTargetArg(listItem(s, 0), elemTy);
            const NodeId valArg = listItem(s, 1);
            if ((m_ast.flags[valArg] & kFlagInout) != 0) {
                m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[valArg],
                              "'Atomic.store' value argument is not 'inout'");
            }
            const TypeId vt = checkExpr(m_ast.a[valArg], elemTy);
            if (elemTy != kErrorType) {
                checkAssignable(elemTy, vt, m_ast.spans[valArg], "'Atomic.store' value");
            }
            AtomicOrder ord = AtomicOrder::SeqCst;
            if (parseAtomicOrderArg(listItem(s, 2), ord)) {
                if (ord == AtomicOrder::Acquire || ord == AtomicOrder::AcqRel) {
                    m_diags.error("E_SEMA_ATOMIC_ORDERING", m_ast.spans[listItem(s, 2)],
                                  "'Atomic.store' forbids '.acquire' and '.acq_rel' memory orderings");
                }
            }
            if (at == kNeverType || vt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (at == kErrorType) {
                return kUnitType;
            }
            const auto opIdx = static_cast<uint32_t>(m_out.atomicOps.size());
            m_out.atomicOps.push_back(AtomicOpInfo{at, ord, AtomicOrder::Relaxed});
            setNode(id, kUnitType, TargetKind::AtomicStore, opIdx);
            return kUnitType;
        }
        if (mname == "swap" || mname == "fetch_add" || mname == "fetch_sub") {
            if (c != 3) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Atomic." + std::string(mname) + "' takes 3 arguments");
                return kErrorType;
            }
            TypeId elemTy = kErrorType;
            const TypeId at = checkAtomicTargetArg(listItem(s, 0), elemTy);
            if ((mname == "fetch_add" || mname == "fetch_sub") && elemTy != kErrorType && !m_out.types.isInt(elemTy)) {
                m_diags.error("E_SEMA_ATOMIC_INVALID", m_ast.spans[listItem(s, 0)],
                              "'Atomic." + std::string(mname) + "' requires an integer Atomic[T], got '"
                                  + m_out.types.format(at, m_strings) + "'");
            }
            const NodeId valArg = listItem(s, 1);
            if ((m_ast.flags[valArg] & kFlagInout) != 0) {
                m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[valArg],
                              "'Atomic." + std::string(mname) + "' operand is not 'inout'");
            }
            const TypeId vt = checkExpr(m_ast.a[valArg], elemTy);
            if (elemTy != kErrorType) {
                checkAssignable(elemTy, vt, m_ast.spans[valArg], "'Atomic." + std::string(mname) + "' operand");
            }
            AtomicOrder ord = AtomicOrder::SeqCst;
            (void)parseAtomicOrderArg(listItem(s, 2), ord);
            if (at == kNeverType || vt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (at == kErrorType) {
                return kErrorType;
            }
            const auto opIdx = static_cast<uint32_t>(m_out.atomicOps.size());
            m_out.atomicOps.push_back(AtomicOpInfo{at, ord, AtomicOrder::Relaxed});
            const TargetKind tk = (mname == "swap")
                ? TargetKind::AtomicSwap
                : ((mname == "fetch_add") ? TargetKind::AtomicFetchAdd : TargetKind::AtomicFetchSub);
            setNode(id, elemTy, tk, opIdx);
            return elemTy;
        }
        if (mname == "compare_exchange") {
            if (c != 5) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Atomic.compare_exchange' takes 5 arguments: "
                              "`Atomic.compare_exchange(a, expected, desired, .succ, .fail)`");
                return kBoolType;
            }
            TypeId elemTy = kErrorType;
            const TypeId at = checkAtomicTargetArg(listItem(s, 0), elemTy);
            const NodeId expArg = listItem(s, 1);
            const NodeId desArg = listItem(s, 2);
            if ((m_ast.flags[expArg] & kFlagInout) != 0 || (m_ast.flags[desArg] & kFlagInout) != 0) {
                m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[id],
                              "'Atomic.compare_exchange' operands are not 'inout'");
            }
            const TypeId et = checkExpr(m_ast.a[expArg], elemTy);
            const TypeId dt = checkExpr(m_ast.a[desArg], elemTy);
            if (elemTy != kErrorType) {
                checkAssignable(elemTy, et, m_ast.spans[expArg], "'Atomic.compare_exchange' expected");
                checkAssignable(elemTy, dt, m_ast.spans[desArg], "'Atomic.compare_exchange' desired");
            }
            AtomicOrder succOrd = AtomicOrder::SeqCst;
            AtomicOrder failOrd = AtomicOrder::Relaxed;
            const bool succOk = parseAtomicOrderArg(listItem(s, 3), succOrd);
            const bool failOk = parseAtomicOrderArg(listItem(s, 4), failOrd);
            if (succOk && failOk) {
                bool validFail = (failOrd == AtomicOrder::Relaxed || failOrd == AtomicOrder::Acquire
                                  || failOrd == AtomicOrder::SeqCst);
                if (validFail) {
                    if ((succOrd == AtomicOrder::Relaxed || succOrd == AtomicOrder::Release)
                        && failOrd != AtomicOrder::Relaxed) {
                        validFail = false;
                    } else if ((succOrd == AtomicOrder::Acquire || succOrd == AtomicOrder::AcqRel)
                               && failOrd == AtomicOrder::SeqCst) {
                        validFail = false;
                    }
                }
                if (!validFail) {
                    m_diags.error("E_SEMA_ATOMIC_ORDERING", m_ast.spans[listItem(s, 4)],
                                  "invalid failure ordering for 'Atomic.compare_exchange': must be '.relaxed', "
                                  "'.acquire' or '.seq_cst' and no stronger than success ordering");
                }
            }
            if (at == kNeverType || et == kNeverType || dt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (at == kErrorType) {
                return kBoolType;
            }
            const auto opIdx = static_cast<uint32_t>(m_out.atomicOps.size());
            m_out.atomicOps.push_back(AtomicOpInfo{at, succOrd, failOrd});
            setNode(id, kBoolType, TargetKind::AtomicCompareExchange, opIdx);
            return kBoolType;
        }
        m_diags.error("E_SEMA_UNKNOWN_FN", m_ast.spans[id], "'Atomic' has no operation '" + std::string(mname) + "'");
        for (uint32_t i = 0; i < c; ++i) {
            (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
        }
        return kErrorType;
    }

    TypeId checkWeakLockNewCall(NodeId id, TypeId explicitLockTy, uint32_t s, uint32_t c, TypeId expected)
    {
        m_out.usesConcurrency = true;
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'WeakLock.new' takes 1 argument");
            return explicitLockTy != kErrorType ? explicitLockTy : kErrorType;
        }
        const NodeId argNode = listItem(s, 0);
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode], "'WeakLock.new' argument is not 'inout'");
        }
        TypeId innerHint = kErrorType;
        if (explicitLockTy != kErrorType && m_out.types.kindOf(explicitLockTy) == TypeKind::WeakLock) {
            innerHint = m_out.types.weakLockInfo(explicitLockTy).inner;
        } else if (m_out.types.kindOf(expected) == TypeKind::WeakLock) {
            innerHint = m_out.types.weakLockInfo(expected).inner;
        }
        const NodeId valExpr = m_ast.a[argNode];
        const TypeId vt = checkExpr(valExpr, innerHint);
        if (vt == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (vt == kErrorType) {
            return kErrorType;
        }
        if (innerHint != kErrorType) {
            checkAssignable(innerHint, vt, m_ast.spans[valExpr], "'WeakLock.new' initial value");
        }
        const TypeId finalInner = (innerHint != kErrorType) ? innerHint : vt;
        if (m_out.types.isView(finalInner) || m_out.types.isLinear(finalInner) || !m_out.types.isSend(finalInner)) {
            m_diags.error("E_SEMA_WEAKLOCK_INVALID", m_ast.spans[valExpr],
                          "'WeakLock[T]' requires a non-view, non-linear Send type, got '"
                              + m_out.types.format(finalInner, m_strings) + "'");
            return kErrorType;
        }
        consumeValueIfAffine(valExpr);
        const TypeId lockTy = m_out.types.internWeakLock(finalInner);
        setNode(id, lockTy, TargetKind::WeakLockNew, lockTy);
        return lockTy;
    }

    TypeId checkScopeSpawnCall(NodeId id, uint32_t s, uint32_t c)
    {
        m_out.usesConcurrency = true;
        if (c != 2) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Scope.spawn' takes 2 arguments: `Scope.spawn(inout s, par || { ... })`");
            return kErrorType;
        }
        const NodeId scopeArg = listItem(s, 0);
        const NodeId fnArg = listItem(s, 1);
        if ((m_ast.flags[scopeArg] & kFlagInout) == 0) {
            m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[scopeArg],
                          "first argument to 'Scope.spawn' must be passed as `inout`");
        }
        if ((m_ast.flags[fnArg] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[fnArg],
                          "closure argument to 'Scope.spawn' cannot be 'inout'");
        }
        const NodeId scopeExpr = m_ast.a[scopeArg];
        const TypeId scopeTy = checkExpr(scopeExpr, kScopeHandleType);
        uint32_t handleLid = 0;
        if (scopeTy != kErrorType && scopeTy != kNeverType) {
            if (scopeTy != kScopeHandleType) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[scopeArg],
                              "'Scope.spawn' expects 'ScopeHandle' as first argument, got '"
                                  + m_out.types.format(scopeTy, m_strings) + "'");
            } else {
                handleLid = checkMutablePlace(scopeExpr);
            }
        }
        if (handleLid != 0) {
            checkPinnedBorrowConflict(handleLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                      m_ast.spans[scopeArg]);
            recordMutatedLocal(handleLid, m_ast.spans[scopeArg]);
            recordLambdaCapture(handleLid, CaptureMode::Inout, m_ast.spans[scopeArg]);
        }
        size_t targetScopeIdx = std::numeric_limits<size_t>::max();
        for (size_t idx = m_scopeBlocks.size(); idx-- > 0;) {
            if (m_scopeBlocks[idx].handleLocalId == handleLid) {
                targetScopeIdx = idx;
                break;
            }
        }
        if (handleLid != 0 && targetScopeIdx == std::numeric_limits<size_t>::max()) {
            m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[scopeArg],
                          "ScopeHandle '" + std::string(m_strings.view(m_out.locals[handleLid].name))
                              + "' is not bound to an active enclosing 'scope' block");
        }

        const NodeId fnExpr = m_ast.a[fnArg];
        NodeId rawFnExpr = fnExpr;
        while (rawFnExpr != kInvalidNode && m_ast.kinds[rawFnExpr] == NodeKind::MoveExpr) {
            rawFnExpr = m_ast.a[rawFnExpr];
        }
        FnTypeInfo hint;
        hint.kind = ClosureKind::ParFnOnce;
        hint.retType = kErrorType;
        const bool isDirectLambda = (rawFnExpr != kInvalidNode && m_ast.kinds[rawFnExpr] == NodeKind::LambdaExpr);
        if (isDirectLambda && (m_ast.flags[rawFnExpr] & kFlagPar) == 0) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[rawFnExpr],
                          "'Scope.spawn' requires a `par || { ... }` closure", "prefix the closure with `par`");
        }
        m_forbiddenCapStack.push_back(ForbiddenCapFrame{{kCapBlocking, kCapScratch, kCapRng},
                                                        "E_SEMA_TASK_FORBIDDEN_CAP",
                                                        "inside a spawned task",
                                                        /*forbidMutUserCaps=*/true});
        const TypeId fnTy = isDirectLambda ? checkExpr(rawFnExpr, kErrorType, false, false, false, false, false, &hint)
                                           : checkExpr(fnExpr, kErrorType);
        if (isDirectLambda && rawFnExpr != fnExpr) {
            setNode(fnExpr, fnTy);
        }
        m_forbiddenCapStack.pop_back();

        if (!isDirectLambda && fnTy != kNeverType) {
            m_diags.error("E_SEMA_SCOPE_SPAWN_LAMBDA", m_ast.spans[fnArg],
                          "'Scope.spawn' requires a direct `par || { ... }` closure expression",
                          "pass the `par || { ... }` closure directly to `Scope.spawn`");
        }

        if (scopeTy == kNeverType || fnTy == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (fnTy == kErrorType) {
            return kErrorType;
        }
        if (m_out.types.kindOf(fnTy) != TypeKind::FnType) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[fnArg],
                          "'Scope.spawn' expects a `par fn once()` closure, got '" + m_out.types.format(fnTy, m_strings)
                              + "'");
            return kErrorType;
        }
        const FnTypeInfo fti = m_out.types.fnTypeInfo(fnTy);
        if (fti.kind != ClosureKind::ParFnOnce && fti.kind != ClosureKind::ParFn) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[fnArg],
                          "'Scope.spawn' requires `par fn once()` or `par fn()`, got '"
                              + m_out.types.format(fnTy, m_strings) + "'");
        }
        if (!fti.paramTypes.empty()) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[fnArg], "'Scope.spawn' task closure must take 0 parameters");
        }
        for (CapId cid : fti.needsCaps) {
            if (cid == kCapBlocking || cid == kCapScratch || cid == kCapRng
                || (cid < m_out.caps.size() && (!m_out.caps[cid].isPar || m_out.caps[cid].hasMutMethod))) {
                m_diags.error("E_SEMA_TASK_FORBIDDEN_CAP", m_ast.spans[fnArg],
                              "capability '" + m_out.caps[cid].nameStr + "' is forbidden inside a spawned task");
            }
        }
        checkNeedsSatisfied(fti.needsCaps, m_ast.spans[id], "Scope.spawn");

        if (fti.retType != kErrorType
            && (m_out.types.isView(fti.retType) || m_out.types.isLinear(fti.retType)
                || !m_out.types.isSend(fti.retType))) {
            m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[fnArg],
                          "spawned task return type '" + m_out.types.format(fti.retType, m_strings)
                              + "' must be a non-view, non-linear Send type");
        }
        if (fti.errorType != kErrorType && !m_out.types.isSend(fti.errorType)) {
            m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[fnArg],
                          "spawned task error type '" + m_out.types.format(fti.errorType, m_strings)
                              + "' must satisfy Send");
        }

        uint32_t directLamId = std::numeric_limits<uint32_t>::max();
        if (isDirectLambda && m_out.nodeTargetKinds[rawFnExpr] == TargetKind::Lambda) {
            directLamId = m_out.nodeTargets[rawFnExpr];
            if (targetScopeIdx < m_scopeBlocks.size()) {
                auto& targetScope = m_scopeBlocks[targetScopeIdx];
                const auto& lam = m_out.lambdas[directLamId];
                for (const auto& cap : lam.captures) {
                    if (cap.localId < m_localScopeDepth.size()
                        && m_localScopeDepth[cap.localId] >= targetScope.scopeBlockDepth) {
                        m_diags.error("E_SEMA_SCOPE_CAPTURE", m_ast.spans[rawFnExpr],
                                      "spawned task cannot capture local '"
                                          + std::string(m_strings.view(m_out.locals[cap.localId].name))
                                          + "' declared inside the 'scope' block",
                                      "declare captured variables outside the `scope |s| { ... }` block");
                    }
                }
                if (const auto pit = m_lambdaProjectedCaptures.find(directLamId);
                    pit != m_lambdaProjectedCaptures.end()) {
                    const bool inLoopInsideScope =
                        (!m_loops.empty() && m_loops.back().scopeDepth > targetScope.scopeBlockDepth);
                    for (const auto& pc : pit->second) {
                        if (pc.mode == CaptureMode::Move) {
                            continue;
                        }
                        const bool pcMut = (pc.mode == CaptureMode::Inout);
                        if (pcMut && inLoopInsideScope && pc.localId < m_localScopeDepth.size()
                            && m_localScopeDepth[pc.localId] < m_loops.back().scopeDepth) {
                            m_diags.error("E_SEMA_ALIAS_CONFLICT", pc.span,
                                          "cannot mutably capture outer variable '"
                                              + std::string(m_strings.view(m_out.locals[pc.localId].name))
                                              + "' in a task spawned inside a loop");
                        }
                        // Check loop back-edges: accesses earlier in a loop inside this scope will run again
                        // while this spawned task is still alive.
                        for (const auto& lf : m_loops) {
                            if (lf.scopeDepth <= targetScope.scopeBlockDepth) {
                                continue;
                            }
                            for (const auto& la : lf.loopAccesses) {
                                if (la.localId != pc.localId) {
                                    continue;
                                }
                                if (!la.isInout && !pcMut) {
                                    continue;
                                }
                                if (la.colIndex != std::numeric_limits<uint32_t>::max()
                                    && pc.colIndex != std::numeric_limits<uint32_t>::max()
                                    && la.colIndex != pc.colIndex) {
                                    continue;
                                }
                                m_diags.error("E_SEMA_ALIAS_CONFLICT", pc.span,
                                              "spawned task capture of '"
                                                  + std::string(m_strings.view(m_out.locals[pc.localId].name))
                                                  + "' conflicts with access in enclosing loop inside 'scope'");
                                break;
                            }
                        }
                        // Check pre-spawn defer/errdefer statements registered inside this scope (they execute
                        // before `stria_scope_finish` joins spawned tasks).
                        for (size_t d = targetScope.scopeBlockDepth; d < m_scopes.size(); ++d) {
                            for (const auto& def : m_scopes[d].defers) {
                                const bool defMuts = std::find(def.mutLocals.begin(), def.mutLocals.end(), pc.localId)
                                        != def.mutLocals.end()
                                    || std::find(def.rebindLocals.begin(), def.rebindLocals.end(), pc.localId)
                                        != def.rebindLocals.end()
                                    || std::find(def.movedLocals.begin(), def.movedLocals.end(), pc.localId)
                                        != def.movedLocals.end();
                                const bool defReads =
                                    std::find(def.readLocals.begin(), def.readLocals.end(), pc.localId)
                                    != def.readLocals.end();
                                if (defMuts || (pcMut && defReads)) {
                                    m_diags.error("E_SEMA_ALIAS_CONFLICT", def.span,
                                                  "deferred access to '"
                                                      + std::string(m_strings.view(m_out.locals[pc.localId].name))
                                                      + "' conflicts with borrow pinned by spawned task in this "
                                                        "'scope'");
                                }
                            }
                        }
                        targetScope.pinnedBorrows.push_back(PinnedBorrow{pc.localId, pc.colIndex, pcMut, pc.span});
                    }
                }
            }
        } else {
            consumeValueIfAffine(fnExpr);
        }

        const TypeId taskTy = m_out.types.internTask(fti.retType, fti.errorType);
        const auto spawnIdx = static_cast<uint32_t>(m_out.scopeSpawns.size());
        m_out.scopeSpawns.push_back(ScopeSpawnInfo{handleLid, taskTy, fnTy, rawFnExpr, directLamId});
        setNode(id, taskTy, TargetKind::ScopeSpawn, spawnIdx);
        return taskTy;
    }

    TypeId checkScopeCancelCall(NodeId id, uint32_t s, uint32_t c)
    {
        m_out.usesConcurrency = true;
        m_out.usesAtomics = true;
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Scope.cancel' takes 1 argument: `Scope.cancel(in s)`");
            return kUnitType;
        }
        const NodeId argNode = listItem(s, 0);
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                          "'Scope.cancel' borrows the handle as `in`, not `inout`");
        }
        const NodeId argExpr = m_ast.a[argNode];
        if (argExpr != kInvalidNode && m_ast.kinds[argExpr] == NodeKind::MoveExpr) {
            m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[argExpr],
                          "cannot 'move' ScopeHandle into 'Scope.cancel' because it borrows the handle");
        }
        const TypeId argTy = checkExpr(argExpr, kScopeHandleType);
        if (argTy == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (argTy != kErrorType && argTy != kScopeHandleType) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[argNode],
                          "'Scope.cancel' expects 'ScopeHandle', got '" + m_out.types.format(argTy, m_strings) + "'");
        }
        setNode(id, kUnitType, TargetKind::ScopeCancel, 0);
        return kUnitType;
    }

    TypeId checkScopeCancelledCall(NodeId id, uint32_t s, uint32_t c)
    {
        m_out.usesConcurrency = true;
        m_out.usesAtomics = true;
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Scope.cancelled' takes 1 argument: `Scope.cancelled(in s)`");
            return kBoolType;
        }
        const NodeId argNode = listItem(s, 0);
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                          "'Scope.cancelled' borrows the handle as `in`, not `inout`");
        }
        const NodeId argExpr = m_ast.a[argNode];
        if (argExpr != kInvalidNode && m_ast.kinds[argExpr] == NodeKind::MoveExpr) {
            m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[argExpr],
                          "cannot 'move' ScopeHandle into 'Scope.cancelled' because it borrows the handle");
        }
        const TypeId argTy = checkExpr(argExpr, kScopeHandleType);
        if (argTy == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (argTy != kErrorType && argTy != kScopeHandleType) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[argNode],
                          "'Scope.cancelled' expects 'ScopeHandle', got '" + m_out.types.format(argTy, m_strings)
                              + "'");
        }
        setNode(id, kBoolType, TargetKind::ScopeCancelled, 0);
        return kBoolType;
    }

    TypeId checkRaceExpr(NodeId id, TypeId expected)
    {
        if (m_inKernel) {
            m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[id],
                          "'@kernel' functions forbid 'race' expressions");
        }
        if (m_scopeBlocks.empty()) {
            m_diags.error("E_SEMA_RACE_OUTSIDE_SCOPE", m_ast.spans[id],
                          "'race' expression must appear inside an enclosing 'scope' block",
                          "wrap 'race { ... }' inside `scope |s| { ... }`");
        } else if (!m_lambdaStack.empty()) {
            const size_t enclosingDepth = m_scopeBlocks.back().scopeBlockDepth;
            for (auto& lf : m_lambdaStack) {
                if (enclosingDepth <= lf.creationScopeDepth) {
                    lf.minScopeDepth = std::max(lf.minScopeDepth, enclosingDepth);
                }
            }
        }
        checkNeedsSatisfied({kCapTasks}, m_ast.spans[id], "race");
        m_out.usesConcurrency = true;
        m_out.usesAtomics = true;

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        if (c < 2) {
            m_diags.error("E_SEMA_RACE_BRANCHES", m_ast.spans[id], "'race' requires at least 2 branches");
        }

        RaceExprInfo info;
        const TypeId expectedHint = (expected != kErrorType && expected != kNeverType) ? expected : kErrorType;
        TypeId inferredTy = kErrorType;
        bool allNever = (c > 0);
        std::vector<PinnedBorrow> racePins;

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId branchNode = listItem(s, i);
            NodeId rawBranch = branchNode;
            while (rawBranch != kInvalidNode && m_ast.kinds[rawBranch] == NodeKind::MoveExpr) {
                rawBranch = m_ast.a[rawBranch];
            }
            const bool isDirectLambda = (rawBranch != kInvalidNode && m_ast.kinds[rawBranch] == NodeKind::LambdaExpr);
            if (!isDirectLambda) {
                m_diags.error("E_SEMA_RACE_BRANCH_LAMBDA", m_ast.spans[branchNode],
                              "'race' branch must be a direct `par || { ... }` or `par |r| { ... }` closure");
                (void)checkExpr(branchNode, kErrorType);
                allNever = false;
                continue;
            }
            if ((m_ast.flags[rawBranch] & kFlagPar) == 0) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[rawBranch], "'race' branch requires a `par` closure",
                              "prefix the branch closure with `par`");
            }
            std::vector<NodeId> pNodes;
            for (uint32_t pi = 0; pi < m_ast.b[rawBranch]; ++pi) {
                const NodeId item = listItem(m_ast.a[rawBranch], pi);
                if (item != kInvalidNode && m_ast.kinds[item] == NodeKind::Param) {
                    pNodes.push_back(item);
                }
            }
            if (pNodes.size() > 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[rawBranch],
                              "'race' branch closure takes 0 or 1 parameters (optional 'ScopeHandle')");
            } else if (pNodes.size() == 1 && (m_ast.flags[pNodes[0]] & (kFlagInout | kFlagMove)) != 0) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[pNodes[0]],
                              "'race' branch scope handle parameter must be passed `in`, not `inout` or `move`");
            }

            FnTypeInfo hint;
            hint.kind = ClosureKind::ParFnOnce;
            if (pNodes.size() == 1) {
                hint.paramTypes.push_back(kScopeHandleType);
                hint.paramModes.push_back(ParamMode::In);
            }
            hint.retType = (inferredTy != kErrorType) ? inferredTy : expectedHint;

            m_forbiddenCapStack.push_back(ForbiddenCapFrame{{kCapBlocking, kCapScratch, kCapRng},
                                                            "E_SEMA_TASK_FORBIDDEN_CAP",
                                                            "inside a 'race' branch",
                                                            /*forbidMutUserCaps=*/true});
            const bool savedAllowScopeParam = m_allowScopeHandleLambdaParam;
            m_allowScopeHandleLambdaParam = (pNodes.size() == 1);
            const TypeId fnTy = checkExpr(rawBranch, kErrorType, false, false, false, false, false, &hint);
            m_allowScopeHandleLambdaParam = savedAllowScopeParam;
            m_forbiddenCapStack.pop_back();

            if (rawBranch != branchNode) {
                setNode(branchNode, fnTy);
            }
            if (fnTy == kErrorType || fnTy == kNeverType || m_out.types.kindOf(fnTy) != TypeKind::FnType) {
                allNever = false;
                continue;
            }
            const FnTypeInfo fti = m_out.types.fnTypeInfo(fnTy);
            for (CapId cid : fti.needsCaps) {
                if (cid == kCapBlocking || cid == kCapScratch || cid == kCapRng
                    || (cid < m_out.caps.size() && (!m_out.caps[cid].isPar || m_out.caps[cid].hasMutMethod))) {
                    m_diags.error("E_SEMA_TASK_FORBIDDEN_CAP", m_ast.spans[branchNode],
                                  "capability '" + m_out.caps[cid].nameStr + "' is forbidden inside a 'race' branch");
                }
            }
            checkNeedsSatisfied(fti.needsCaps, m_ast.spans[branchNode], "race");
            if (fti.errorType != kErrorType) {
                m_diags.error("E_SEMA_RACE_FALLIBLE", m_ast.spans[rawBranch], "'race' branch cannot declare 'fails'",
                              "handle errors inside the branch");
            }
            if (fti.retType != kNeverType) {
                allNever = false;
            }
            if (fti.retType != kErrorType && fti.retType != kNeverType) {
                if (inferredTy == kErrorType) {
                    inferredTy = fti.retType;
                    if (expectedHint != kErrorType && !typesCompatible(expectedHint, inferredTy)) {
                        checkAssignable(expectedHint, inferredTy, m_ast.spans[rawBranch], "'race' branch return value");
                    }
                } else if (!typesCompatible(inferredTy, fti.retType)) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[rawBranch],
                                  "'race' branch return type '" + m_out.types.format(fti.retType, m_strings)
                                      + "' does not match previous branch type '"
                                      + m_out.types.format(inferredTy, m_strings) + "'");
                }
            }

            uint32_t directLamId = std::numeric_limits<uint32_t>::max();
            if (m_out.nodeTargetKinds[rawBranch] == TargetKind::Lambda) {
                directLamId = m_out.nodeTargets[rawBranch];
                std::vector<PinnedBorrow> branchAccesses;
                auto addExpandedAccess = [&](uint32_t rootLid, uint32_t colIndex, bool isExcl, Span sp) {
                    std::vector<std::tuple<uint32_t, uint32_t, bool>> worklist;
                    std::set<std::tuple<uint32_t, uint32_t, bool>> seen;
                    auto enqueue = [&](uint32_t lid, uint32_t col, bool excl) {
                        if (lid != 0 && seen.insert({lid, col, excl}).second) {
                            worklist.emplace_back(lid, col, excl);
                        }
                    };
                    enqueue(rootLid, colIndex, isExcl);
                    for (size_t wi = 0; wi < worklist.size(); ++wi) {
                        const auto [curLid, curCol, curExcl] = worklist[wi];
                        branchAccesses.push_back(PinnedBorrow{curLid, curCol, curExcl, sp});
                        if (const auto bit = m_localBorrowOrigins.find(curLid); bit != m_localBorrowOrigins.end()) {
                            for (const auto& bo : bit->second) {
                                const uint32_t effCol =
                                    (curCol == std::numeric_limits<uint32_t>::max()) ? bo.colIndex : curCol;
                                enqueue(bo.ownerLocalId, effCol, curExcl || bo.isMut);
                            }
                        }
                        if (const auto cit = m_localClosureCaptures.find(curLid); cit != m_localClosureCaptures.end()) {
                            for (const auto& cc : cit->second) {
                                const bool ccExcl =
                                    curExcl || (cc.mode == CaptureMode::Inout || cc.mode == CaptureMode::Move);
                                enqueue(cc.localId, std::numeric_limits<uint32_t>::max(), ccExcl);
                            }
                        }
                    }
                };
                std::unordered_set<uint32_t> coveredLocals;
                if (const auto pit = m_lambdaProjectedCaptures.find(directLamId);
                    pit != m_lambdaProjectedCaptures.end()) {
                    for (const auto& pc : pit->second) {
                        const bool isExcl = (pc.mode == CaptureMode::Inout || pc.mode == CaptureMode::Move);
                        addExpandedAccess(pc.localId, pc.colIndex, isExcl, pc.span);
                        coveredLocals.insert(pc.localId);
                    }
                }
                const auto& lam = m_out.lambdas[directLamId];
                for (const auto& cap : lam.captures) {
                    if (!coveredLocals.contains(cap.localId)) {
                        const bool isExcl = (cap.mode == CaptureMode::Inout || cap.mode == CaptureMode::Move);
                        addExpandedAccess(cap.localId, std::numeric_limits<uint32_t>::max(), isExcl,
                                          m_ast.spans[rawBranch]);
                    }
                }
                for (const auto& acc : branchAccesses) {
                    for (const auto& pin : racePins) {
                        if (pin.localId != acc.localId) {
                            continue;
                        }
                        if (!pin.isInout && !acc.isInout) {
                            continue;
                        }
                        if (pin.colIndex != std::numeric_limits<uint32_t>::max()
                            && acc.colIndex != std::numeric_limits<uint32_t>::max() && pin.colIndex != acc.colIndex) {
                            continue;
                        }
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", acc.span,
                                      "'race' branch capture of '"
                                          + std::string(m_strings.view(m_out.locals[acc.localId].name))
                                          + "' conflicts with another branch in the same 'race'");
                        break;
                    }
                }
                for (const auto& acc : branchAccesses) {
                    racePins.push_back(acc);
                }
            }

            info.branches.push_back(RaceBranchInfo{fnTy, rawBranch, directLamId, pNodes.size() == 1});
        }

        TypeId resTy = kErrorType;
        if (c >= 2) {
            if (allNever) {
                resTy = kNeverType;
            } else if (inferredTy != kErrorType) {
                resTy = inferredTy;
            } else if (expectedHint != kErrorType) {
                resTy = expectedHint;
            }
        }
        if (resTy != kErrorType && resTy != kNeverType
            && (m_out.types.isView(resTy) || m_out.types.isLinear(resTy) || !m_out.types.isSend(resTy))) {
            m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[id],
                          "'race' result type '" + m_out.types.format(resTy, m_strings)
                              + "' must be a non-view, non-linear Send type");
        }
        info.resultType = resTy;
        const auto raceIdx = static_cast<uint32_t>(m_out.raceExprs.size());
        m_out.raceExprs.push_back(std::move(info));
        setNode(id, resTy);
        m_out.nodeTargets[id] = raceIdx;
        return resTy;
    }

    TypeId checkTaskJoinCall(NodeId id, uint32_t s, uint32_t c, bool allowFallible)
    {
        if (c != 1) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Task.join' takes 1 argument: `Task.join(move t)`");
            return kErrorType;
        }
        const NodeId argNode = listItem(s, 0);
        if ((m_ast.flags[argNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode], "'Task.join' argument cannot be 'inout'");
        }
        const NodeId argExpr = m_ast.a[argNode];
        const TypeId tt = checkExpr(argExpr, kErrorType);
        if (tt == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        if (tt == kErrorType) {
            return kErrorType;
        }
        if (m_out.types.kindOf(tt) != TypeKind::Task) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[argNode],
                          "'Task.join' expects 'Task[T]', got '" + m_out.types.format(tt, m_strings) + "'");
            return kErrorType;
        }
        consumeValueIfAffine(argExpr);
        const auto& ti = m_out.types.taskInfo(tt);
        if (ti.err != kErrorType) {
            if (!allowFallible) {
                m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[id],
                              "joining a fallible task must be handled with `?` or `catch`");
            }
            m_out.fallibleErrTypes[id] = ti.err;
        }
        setNode(id, ti.ret, TargetKind::TaskJoin, tt);
        return ti.ret;
    }

    TypeId checkTableEachCall(NodeId id, bool isPar, uint32_t s, uint32_t c)
    {
        const std::string_view mname = isPar ? "par_each" : "each";
        if (isPar) {
            checkNeedsSatisfied({kCapTasks}, m_ast.spans[id], "Table.par_each");
            m_out.usesConcurrency = true;
        }
        if (c < 2) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          "'Table." + std::string(mname) + "' takes at least 1 column projection and a closure");
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return kUnitType;
        }

        TypeId firstTblTy = kErrorType;
        uint32_t firstTblRoot = 0;
        std::vector<std::pair<bool, uint32_t>> firstTblPath;
        NodeId firstTblExpr = kInvalidNode;
        bool anyMutCol = false;
        bool anyInoutCol = false;
        bool diverged = false;
        std::vector<TableEachColInfo> cols;
        std::vector<TypeId> lamParamTypes{kUSizeType};
        std::vector<ParamMode> lamParamModes{ParamMode::In};
        std::unordered_map<uint32_t, bool> seenCols;

        for (uint32_t i = 0; i + 1 < c; ++i) {
            const NodeId argNode = listItem(s, i);
            const NodeId argExpr = m_ast.a[argNode];
            const bool isInout = (m_ast.flags[argNode] & kFlagInout) != 0;

            const bool prevSuppress = m_suppressIdentCaptureAndPinCheck;
            m_suppressIdentCaptureAndPinCheck = true;
            const TypeId colSliceTy = checkExpr(argExpr, kErrorType, false, false, /*allowTempTableCol=*/false);
            m_suppressIdentCaptureAndPinCheck = prevSuppress;

            if (colSliceTy == kNeverType) {
                diverged = true;
                continue;
            }
            if (colSliceTy == kErrorType) {
                lamParamTypes.push_back(kErrorType);
                lamParamModes.push_back(isInout ? ParamMode::Inout : ParamMode::In);
                continue;
            }
            if (m_out.nodeTargetKinds[argExpr] != TargetKind::TableColField) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[argNode],
                              "'Table." + std::string(mname)
                                  + "' expects table column projections (`in tbl.col.f` or `inout tbl.col.f`)");
                lamParamTypes.push_back(kErrorType);
                lamParamModes.push_back(isInout ? ParamMode::Inout : ParamMode::In);
                continue;
            }
            const NodeId colAccessNode = m_ast.a[argExpr];
            const NodeId tblExpr = m_ast.a[colAccessNode];
            const TypeId tblTy = m_out.nodeTypes[colAccessNode];
            const uint32_t colIdx = m_out.nodeTargets[argExpr];
            const auto& ti = m_out.types.tableInfo(tblTy);
            const TypeId colElemTy = ti.cols[colIdx].type;
            uint32_t tblRoot = 0;
            std::vector<std::pair<bool, uint32_t>> tblPath;
            const bool hasStaticPath = extractStaticPlacePath(tblExpr, tblRoot, tblPath);
            if (!hasStaticPath) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[argNode],
                              "'Table." + std::string(mname)
                                  + "' requires a static table place without dynamic indexing");
            } else if (firstTblTy == kErrorType) {
                firstTblTy = tblTy;
                firstTblRoot = tblRoot;
                firstTblPath = tblPath;
                firstTblExpr = tblExpr;
            } else if (tblRoot != firstTblRoot || tblPath != firstTblPath || tblTy != firstTblTy) {
                m_diags.error("E_SEMA_TABLE_MISMATCH", m_ast.spans[argNode],
                              "all column projections in 'Table." + std::string(mname)
                                  + "' must refer to the same table binding");
            }

            if (isInout) {
                (void)checkMutablePlace(tblExpr);
                recordMutatedLocal(tblRoot, m_ast.spans[tblExpr]);
                anyInoutCol = true;
                anyMutCol = true;
            } else {
                if (!m_out.types.isPlain(colElemTy) && !m_out.types.isInteriorMut(colElemTy)) {
                    m_diags.error("E_SEMA_FOR_NON_PLAIN", m_ast.spans[argNode],
                                  "'Table." + std::string(mname) + "' cannot borrow non-Plain column '"
                                      + std::string(m_strings.view(ti.cols[colIdx].name)) + "' of type '"
                                      + m_out.types.format(colElemTy, m_strings) + "' by value",
                                  "project the column as `inout` or use a Plain/InteriorMut column type");
                }
                if (m_out.types.isInteriorMut(colElemTy)) {
                    anyMutCol = true;
                }
            }

            if (const auto sit = seenCols.find(colIdx); sit != seenCols.end()) {
                if (isInout || sit->second) {
                    m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                  "conflicting projection of column '"
                                      + std::string(m_strings.view(ti.cols[colIdx].name)) + "' in 'Table."
                                      + std::string(mname) + "'");
                }
            } else {
                seenCols[colIdx] = isInout;
            }

            checkPinnedBorrowConflict(tblRoot, colIdx, isInout, m_ast.spans[argNode]);
            recordProjectedCapture(tblRoot, colIdx, isInout ? CaptureMode::Inout : CaptureMode::In,
                                   m_ast.spans[argNode]);

            if (isPar) {
                if (isInout && !m_out.types.isSend(colElemTy)) {
                    m_diags.error("E_SEMA_NOT_SEND", m_ast.spans[argNode],
                                  "'Table.par_each' inout column '" + std::string(m_strings.view(ti.cols[colIdx].name))
                                      + "' element type '" + m_out.types.format(colElemTy, m_strings)
                                      + "' must satisfy Send");
                } else if (!isInout && !m_out.types.isShare(colElemTy)) {
                    m_diags.error("E_SEMA_NOT_SHARE", m_ast.spans[argNode],
                                  "'Table.par_each' in column '" + std::string(m_strings.view(ti.cols[colIdx].name))
                                      + "' element type '" + m_out.types.format(colElemTy, m_strings)
                                      + "' must satisfy Share");
                }
            }

            cols.push_back(TableEachColInfo{colIdx, isInout});
            lamParamTypes.push_back(colElemTy);
            lamParamModes.push_back(isInout ? ParamMode::Inout : ParamMode::In);
        }

        const NodeId lamArg = listItem(s, c - 1);
        if ((m_ast.flags[lamArg] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[lamArg],
                          "closure argument to 'Table." + std::string(mname) + "' cannot be 'inout'");
        }
        const NodeId lamExpr = m_ast.a[lamArg];
        const bool isDirectLambda = (lamExpr != kInvalidNode && m_ast.kinds[lamExpr] == NodeKind::LambdaExpr);
        if (isPar && isDirectLambda && (m_ast.flags[lamExpr] & kFlagPar) == 0) {
            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[lamExpr],
                          "'Table.par_each' requires a `par |...| { ... }` closure", "prefix the closure with `par`");
        }

        FnTypeInfo expFti;
        expFti.kind = isPar ? ClosureKind::ParFn : ClosureKind::FnMut;
        expFti.paramTypes = std::move(lamParamTypes);
        expFti.paramModes = std::move(lamParamModes);
        expFti.retType = kUnitType;
        const TypeId expFnTy = m_out.types.internFnType(expFti);

        if (isPar) {
            m_forbiddenCapStack.push_back(ForbiddenCapFrame{{kCapBlocking, kCapScratch, kCapRng},
                                                            "E_SEMA_TASK_FORBIDDEN_CAP",
                                                            "inside 'Table.par_each'",
                                                            /*forbidMutUserCaps=*/false});
        }
        const TypeId lamTy = isDirectLambda ? checkExpr(lamExpr, kErrorType, false, false, false, false, false, &expFti)
                                            : checkExpr(lamExpr, expFnTy);
        if (isPar) {
            m_forbiddenCapStack.pop_back();
        }
        TypeId storedFnTy = expFnTy;
        if (lamTy == kNeverType) {
            diverged = true;
        } else if (lamTy != kErrorType) {
            if (m_out.types.kindOf(lamTy) == TypeKind::FnType) {
                const auto& actFti = m_out.types.fnTypeInfo(lamTy);
                const bool sigOk = canCoerceClosureKind(actFti.kind, expFti.kind)
                    && actFti.paramTypes == expFti.paramTypes
                    && paramModeListsAbiCompatible(actFti.paramTypes, actFti.paramModes, expFti.paramModes)
                    && actFti.retType == kUnitType && actFti.errorType == kErrorType;
                if (!sigOk) {
                    checkAssignable(expFnTy, lamTy, m_ast.spans[lamExpr], "'Table." + std::string(mname) + "' closure");
                }
                if (isPar) {
                    for (CapId cid : actFti.needsCaps) {
                        if (cid == kCapBlocking || cid == kCapScratch || cid == kCapRng) {
                            m_diags.error("E_SEMA_TASK_FORBIDDEN_CAP", m_ast.spans[lamExpr],
                                          "capability '" + m_out.caps[cid].nameStr
                                              + "' is forbidden inside 'Table.par_each'");
                        }
                    }
                }
                checkNeedsSatisfied(actFti.needsCaps, m_ast.spans[id], "Table." + std::string(mname));
                storedFnTy = lamTy;
            } else {
                checkAssignable(expFnTy, lamTy, m_ast.spans[lamExpr], "'Table." + std::string(mname) + "' closure");
            }
            if (firstTblRoot != 0) {
                std::vector<LambdaCapture> caps;
                if (collectClosureCapturesFromExpr(lamExpr, caps)) {
                    for (const auto& cap : caps) {
                        if (cap.localId == firstTblRoot && (anyInoutCol || cap.mode != CaptureMode::In)) {
                            m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[lamExpr],
                                          "closure in 'Table." + std::string(mname) + "' cannot access table '"
                                              + std::string(m_strings.view(m_out.locals[firstTblRoot].name))
                                              + "' while its columns are projected");
                            break;
                        }
                    }
                } else {
                    const bool isParamClosure = (m_ast.kinds[lamExpr] == NodeKind::IdentExpr
                                                 && m_out.nodeTargetKinds[lamExpr] == TargetKind::Local
                                                 && m_out.locals[m_out.nodeTargets[lamExpr]].isParam);
                    if (!isParamClosure && (anyInoutCol || !isPar)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[lamExpr],
                                      "indirect closure in 'Table." + std::string(mname)
                                          + "' has unknown captures that may alias table '"
                                          + std::string(m_strings.view(m_out.locals[firstTblRoot].name)) + "'",
                                      "pass a direct closure literal or function item");
                    }
                }
            }
        }

        if (diverged) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        const auto eachIdx = static_cast<uint32_t>(m_out.tableEaches.size());
        m_out.tableEaches.push_back(
            TableEachInfo{firstTblTy, storedFnTy, firstTblExpr, lamExpr, std::move(cols), isPar, anyMutCol});
        setNode(id, kUnitType, isPar ? TargetKind::TableParEach : TargetKind::TableEach, eachIdx);
        return kUnitType;
    }

    bool isFormattableType(TypeId ty) const
    {
        if (ty == kErrorType || ty == kNeverType) {
            return true;
        }
        return ty == kStrType || ty == kStringType || ty == kTempStrType || ty == kBoolType || ty == kCStrType
            || m_out.types.isNumeric(ty) || m_out.types.isBitUInt(ty);
    }

    TypeId checkFmtCall(NodeId id, TargetKind fmtKind, uint32_t s, uint32_t c)
    {
        const bool isFmtTo = (fmtKind == TargetKind::FmtTo);
        const char* fnName = (fmtKind == TargetKind::FmtString) ? "String.fmt"
            : (fmtKind == TargetKind::FmtTempStr)               ? "TempStr.fmt"
                                                                : "fmt.to";
        const TypeId retTy = (fmtKind == TargetKind::FmtString) ? kStringType
            : (fmtKind == TargetKind::FmtTempStr)               ? kTempStrType
                                                                : m_out.types.internOption(kUSizeType);
        if (fmtKind == TargetKind::FmtString) {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], fnName);
        } else if (fmtKind == TargetKind::FmtTempStr) {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], fnName);
        }

        const uint32_t minArgs = isFmtTo ? 2U : 1U;
        if (c < minArgs) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                          std::string("'") + fnName + "' requires at least " + std::to_string(minArgs) + " argument"
                              + (minArgs > 1 ? "s" : ""));
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return retTy;
        }

        std::unordered_set<uint32_t> mutRoots;
        std::unordered_set<uint32_t> readRoots;
        bool anyDiverged = false;
        TypeId dstType = kErrorType;
        if (isFmtTo) {
            const NodeId dstArg = listItem(s, 0);
            const SliceDstCheckResult dst = checkMutSliceOrArrayDstArg(dstArg, fnName, mutRoots, readRoots);
            dstType = dst.dstType;
            if (dst.diverged) {
                anyDiverged = true;
            }
            if (dst.elemType != kErrorType && dst.elemType != kU8Type) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[dstArg],
                              "'fmt.to' destination must be 'view mut [u8]' or '[u8; N]', got '"
                                  + m_out.types.format(dst.dstType, m_strings) + "'");
            }
        }

        const uint32_t litArgIdx = isFmtTo ? 1U : 0U;
        const NodeId litArgNode = listItem(s, litArgIdx);
        const NodeId litExpr = m_ast.a[litArgNode];
        if ((m_ast.flags[litArgNode] & kFlagInout) != 0) {
            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[litArgNode],
                          std::string("format string argument to '") + fnName + "' must not be 'inout'");
        }
        const TypeId litTy = checkExpr(litExpr, kStrType);
        if (litTy == kNeverType) {
            anyDiverged = true;
        }

        std::vector<FmtSegment> segments;
        uint32_t placeholderCount = 0;
        bool litValid = false;
        if (litExpr != kInvalidNode && m_ast.kinds[litExpr] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[litExpr]) == TokenKind::StringLit) {
            std::string raw;
            if (unquoteStringLit(m_strings.view(m_ast.names[litExpr]), raw)) {
                litValid = true;
                std::string curLit;
                bool syntaxOk = true;
                for (size_t i = 0; i < raw.size(); ++i) {
                    const char ch = raw[i];
                    if (ch == '{') {
                        if (i + 1 < raw.size() && raw[i + 1] == '{') {
                            curLit.push_back('{');
                            ++i;
                        } else if (i + 1 < raw.size() && raw[i + 1] == '}') {
                            if (!curLit.empty()) {
                                segments.push_back(FmtSegment{false, std::move(curLit), 0});
                                curLit.clear();
                            }
                            segments.push_back(FmtSegment{true, {}, placeholderCount++});
                            ++i;
                        } else {
                            m_diags.error("E_SEMA_FMT_SYNTAX", m_ast.spans[litExpr],
                                          "invalid or unclosed '{' placeholder in format string",
                                          "use `{}` for a value placeholder or `{{` for a literal brace");
                            syntaxOk = false;
                            break;
                        }
                    } else if (ch == '}') {
                        if (i + 1 < raw.size() && raw[i + 1] == '}') {
                            curLit.push_back('}');
                            ++i;
                        } else {
                            m_diags.error("E_SEMA_FMT_SYNTAX", m_ast.spans[litExpr], "unmatched '}' in format string",
                                          "use `}}` for a literal closing brace");
                            syntaxOk = false;
                            break;
                        }
                    } else {
                        curLit.push_back(ch);
                    }
                }
                if (syntaxOk && !curLit.empty()) {
                    segments.push_back(FmtSegment{false, std::move(curLit), 0});
                }
            }
        } else {
            m_diags.error("E_SEMA_FMT_LITERAL", m_ast.spans[litArgNode],
                          std::string("'") + fnName + "' requires a string literal format template");
        }

        const uint32_t fmtArgStart = litArgIdx + 1U;
        const uint32_t fmtArgCount = c - fmtArgStart;
        if (litValid && fmtArgCount != placeholderCount) {
            m_diags.error("E_SEMA_FMT_ARITY", m_ast.spans[id],
                          std::string("'") + fnName + "' format string expects " + std::to_string(placeholderCount)
                              + " argument" + (placeholderCount == 1 ? "" : "s") + ", got "
                              + std::to_string(fmtArgCount));
        }

        std::vector<TypeId> argTypes;
        argTypes.reserve(fmtArgCount);
        for (uint32_t i = 0; i < fmtArgCount; ++i) {
            const NodeId argNode = listItem(s, fmtArgStart + i);
            const TypeId at = checkTrackedValueArg(argNode, kErrorType, fnName, mutRoots, readRoots);
            if (at == kNeverType) {
                anyDiverged = true;
            }
            if (!isFormattableType(at)) {
                m_diags.error("E_SEMA_FMT_TYPE", m_ast.spans[argNode],
                              std::string("'") + fnName + "' does not support formatting type '"
                                  + m_out.types.format(at, m_strings) + "'");
            }
            argTypes.push_back(at);
        }

        const auto fmtIdx = static_cast<uint32_t>(m_out.fmtCalls.size());
        m_out.fmtCalls.push_back(FmtCallInfo{std::move(segments), std::move(argTypes), retTy, dstType});
        const TypeId res = anyDiverged ? kNeverType : retTy;
        setNode(id, res, fmtKind, fmtIdx);
        if (fmtKind == TargetKind::FmtTempStr && m_activeScratchRegion != 0) {
            setNodeScratchRegion(id, m_activeScratchRegion);
        }
        return res;
    }

    TypeId checkTableCrudCall(NodeId id, std::string_view mname, uint32_t s, uint32_t c)
    {
        if (mname == "insert") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "Table.insert");
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Table.insert' takes 2 arguments: `Table.insert(inout tbl, T.{ ... })`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kErrorType;
            }
            const NodeId tblArg = listItem(s, 0);
            const NodeId rowArg = listItem(s, 1);
            rejectUnexpectedInout(rowArg, "Table.insert");
            if ((m_ast.flags[tblArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[tblArg],
                              "first argument to 'Table.insert' must be passed as `inout`");
            }
            const NodeId tblExpr = m_ast.a[tblArg];
            const TypeId tt = checkExpr(tblExpr, kErrorType);
            if (isPackedFieldProjection(tblExpr)) {
                m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[tblArg],
                              "cannot take 'inout' borrow of field inside '@packed' struct");
            }
            const uint32_t tblLid = checkMutablePlace(tblExpr);
            checkPinnedBorrowConflict(tblLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                      m_ast.spans[tblArg]);
            recordMutatedLocal(tblLid, m_ast.spans[tblArg]);
            recordLambdaCapture(tblLid, CaptureMode::Inout, m_ast.spans[tblArg]);

            const NodeId rowExpr = m_ast.a[rowArg];
            const TypeId expectedRow =
                (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internTableRow(tt) : kErrorType;
            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId rt = checkExpr(rowExpr, expectedRow);
            const auto rowLocals = std::move(m_callArgTrackers.back().locals);
            const auto rowMutLocals = std::move(m_callArgTrackers.back().mutLocals);
            m_callArgTrackers.pop_back();
            if (tblLid != 0 && (rowLocals.contains(tblLid) || rowMutLocals.contains(tblLid))) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[rowArg],
                              "cannot access '" + std::string(m_strings.view(m_out.locals[tblLid].name))
                                  + "' while it is borrowed 'inout' in 'Table.insert'");
            }
            if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[tblArg],
                              "'Table.insert' expects a table as first argument");
                return kErrorType;
            }
            if (expectedRow != kErrorType) {
                checkAssignable(expectedRow, rt, m_ast.spans[rowArg], "'Table.insert' row");
            }
            consumeValueIfAffine(rowExpr);
            const TypeId idTy = (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internId(tt) : kErrorType;
            const TypeId res = (tt == kNeverType || rt == kNeverType) ? kNeverType : idTy;
            setNode(id, res, TargetKind::TableInsert, tt);
            return res;
        }
        if (mname == "remove") {
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Table.remove' takes 2 arguments: `Table.remove(inout tbl, id)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kBoolType;
            }
            const NodeId tblArg = listItem(s, 0);
            const NodeId idArg = listItem(s, 1);
            rejectUnexpectedInout(idArg, "Table.remove");
            if ((m_ast.flags[tblArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[tblArg],
                              "first argument to 'Table.remove' must be passed as `inout`");
            }
            const NodeId tblExpr = m_ast.a[tblArg];
            const TypeId tt = checkExpr(tblExpr, kErrorType);
            const uint32_t tblLid = checkMutablePlace(tblExpr);
            checkPinnedBorrowConflict(tblLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                      m_ast.spans[tblArg]);
            recordMutatedLocal(tblLid, m_ast.spans[tblArg]);
            recordLambdaCapture(tblLid, CaptureMode::Inout, m_ast.spans[tblArg]);

            const TypeId expectedId =
                (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internId(tt) : kErrorType;
            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId it = checkExpr(m_ast.a[idArg], expectedId);
            const auto idLocals = std::move(m_callArgTrackers.back().locals);
            const auto idMutLocals = std::move(m_callArgTrackers.back().mutLocals);
            m_callArgTrackers.pop_back();
            if (tblLid != 0 && (idLocals.contains(tblLid) || idMutLocals.contains(tblLid))) {
                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[idArg],
                              "cannot access '" + std::string(m_strings.view(m_out.locals[tblLid].name))
                                  + "' while it is borrowed 'inout' in 'Table.remove'");
            }
            if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[tblArg],
                              "'Table.remove' expects a table as first argument");
            } else if (expectedId != kErrorType) {
                checkAssignable(expectedId, it, m_ast.spans[idArg], "'Table.remove' id");
            }
            const TypeId res = (tt == kNeverType || it == kNeverType) ? kNeverType : kBoolType;
            setNode(id, res, TargetKind::TableRemove, tt);
            return res;
        }
        if (mname == "is_alive") {
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Table.is_alive' takes 2 arguments: `Table.is_alive(tbl, id)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kBoolType;
            }
            const NodeId tblArg = listItem(s, 0);
            const NodeId idArg = listItem(s, 1);
            rejectUnexpectedInout(tblArg, "Table.is_alive");
            rejectUnexpectedInout(idArg, "Table.is_alive");
            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            const NodeId tblExpr = m_ast.a[tblArg];
            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId tt = checkExpr(tblExpr, kErrorType);
            auto tblTr = std::move(m_callArgTrackers.back());
            m_callArgTrackers.pop_back();
            for (uint32_t ml : tblTr.mutLocals) {
                mutRoots.insert(ml);
            }
            for (uint32_t rl : tblTr.locals) {
                if (!mutRoots.contains(rl)) {
                    readRoots.insert(rl);
                }
            }
            const TypeId expectedId =
                (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internId(tt) : kErrorType;
            const TypeId it = checkTrackedValueArg(idArg, expectedId, "Table.is_alive", mutRoots, readRoots);
            if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[tblArg],
                              "'Table.is_alive' expects a table as first argument");
            } else if (expectedId != kErrorType) {
                checkAssignable(expectedId, it, m_ast.spans[idArg], "'Table.is_alive' id");
            }
            const TypeId res = (tt == kNeverType || it == kNeverType) ? kNeverType : kBoolType;
            setNode(id, res, TargetKind::TableIsAlive, tt);
            return res;
        }
        if (mname == "get") {
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Table.get' takes 2 arguments: `Table.get(tbl, id)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kErrorType;
            }
            const NodeId tblArg = listItem(s, 0);
            const NodeId idArg = listItem(s, 1);
            rejectUnexpectedInout(tblArg, "Table.get");
            rejectUnexpectedInout(idArg, "Table.get");
            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            const NodeId tblExpr = m_ast.a[tblArg];
            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId tt = checkExpr(tblExpr, kErrorType);
            auto tblTr = std::move(m_callArgTrackers.back());
            m_callArgTrackers.pop_back();
            for (uint32_t ml : tblTr.mutLocals) {
                mutRoots.insert(ml);
            }
            for (uint32_t rl : tblTr.locals) {
                if (!mutRoots.contains(rl)) {
                    readRoots.insert(rl);
                }
            }
            const TypeId expectedId =
                (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internId(tt) : kErrorType;
            const TypeId it = checkTrackedValueArg(idArg, expectedId, "Table.get", mutRoots, readRoots);
            if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[tblArg], "'Table.get' expects a table as first argument");
                return kErrorType;
            }
            if (expectedId != kErrorType) {
                checkAssignable(expectedId, it, m_ast.spans[idArg], "'Table.get' id");
            }
            if (m_out.types.kindOf(tt) != TypeKind::Table) {
                return (tt == kNeverType || it == kNeverType) ? kNeverType : kErrorType;
            }
            const TypeId rowTy = m_out.types.internTableRow(tt);
            if (!m_out.types.isPlain(rowTy)) {
                m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[id],
                              "'Table.get' requires all columns of table '" + m_out.types.format(tt, m_strings)
                                  + "' to be Plain");
            }
            const TypeId optRowTy = m_out.types.internOption(rowTy);
            const TypeId res = (tt == kNeverType || it == kNeverType) ? kNeverType : optRowTy;
            setNode(id, res, TargetKind::TableGet, tt);
            return res;
        }
        return kErrorType;
    }

    TypeId checkVecCall(NodeId id, TypeId explicitVecTy, std::string_view mname, uint32_t s, uint32_t c,
                        TypeId expected)
    {
        if (mname == "new") {
            if (c != 0) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Vec.new' takes 0 arguments");
            }
            TypeId vt = explicitVecTy;
            if (vt == kErrorType && m_out.types.kindOf(expected) == TypeKind::Vec) {
                vt = expected;
            }
            if (vt == kErrorType || m_out.types.kindOf(vt) != TypeKind::Vec) {
                m_diags.error("E_SEMA_TYPE_INFER", m_ast.spans[id], "cannot infer element type for 'Vec.new()'",
                              "specify `Vec.[T].new()`");
                return kErrorType;
            }
            setNode(id, vt, TargetKind::VecNew, vt);
            return vt;
        }
        if (mname == "with_capacity") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "Vec.with_capacity");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Vec.with_capacity' takes 1 argument");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kErrorType;
            }
            TypeId vt = explicitVecTy;
            if (vt == kErrorType && m_out.types.kindOf(expected) == TypeKind::Vec) {
                vt = expected;
            }
            const NodeId capArg = listItem(s, 0);
            rejectUnexpectedInout(capArg, "Vec.with_capacity");
            const TypeId capTy = checkExpr(m_ast.a[capArg], kUSizeType);
            checkAssignable(kUSizeType, capTy, m_ast.spans[capArg], "'Vec.with_capacity' capacity");
            if (vt == kErrorType || m_out.types.kindOf(vt) != TypeKind::Vec) {
                m_diags.error("E_SEMA_TYPE_INFER", m_ast.spans[id], "cannot infer element type for 'Vec.with_capacity'",
                              "specify `Vec.[T].with_capacity(n)`");
                return kErrorType;
            }
            const TypeId res = (capTy == kNeverType) ? kNeverType : vt;
            setNode(id, res, TargetKind::VecWithCapacity, vt);
            return res;
        }
        if (mname == "len" || mname == "capacity" || mname == "is_empty") {
            const TypeId retTy = (mname == "is_empty") ? kBoolType : kUSizeType;
            const TargetKind tk = (mname == "len") ? TargetKind::VecLen
                : (mname == "capacity")            ? TargetKind::VecCapacity
                                                   : TargetKind::VecIsEmpty;
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Vec." + std::string(mname) + "' takes 1 argument");
                return retTy;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "Vec." + std::string(mname));
            const TypeId vt = checkExpr(m_ast.a[arg], kErrorType);
            if (vt != kErrorType && vt != kNeverType && m_out.types.kindOf(vt) != TypeKind::Vec) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                              "'Vec." + std::string(mname) + "' expects a Vec, got '"
                                  + m_out.types.format(vt, m_strings) + "'");
            }
            const TypeId res = (vt == kNeverType) ? kNeverType : retTy;
            setNode(id, res, tk, vt);
            return res;
        }
        if (mname == "as_slice") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Vec.as_slice' takes 1 argument");
                return kErrorType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "Vec.as_slice");
            const NodeId argExpr = m_ast.a[arg];
            const TypeId vt = checkExpr(argExpr, kErrorType);
            if (vt == kNeverType) {
                setNode(id, kNeverType, TargetKind::VecAsSlice, vt);
                return kNeverType;
            }
            if (m_out.types.kindOf(vt) != TypeKind::Vec) {
                if (vt != kErrorType) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                  "'Vec.as_slice' expects a Vec, got '" + m_out.types.format(vt, m_strings) + "'");
                }
                return kErrorType;
            }
            if (!inspectPlaceMutability(argExpr).isPlace) {
                m_diags.error("E_SEMA_TEMP_TABLE_SLICE", m_ast.spans[arg],
                              "cannot form a view slice from a temporary Vec",
                              "bind the Vec to a local variable first");
            }
            const TypeId elem = m_out.types.vecInfo(vt).elem;
            const TypeId sliceTy = (elem == kU8Type) ? kStrType : m_out.types.internViewSlice(elem, false);
            setNode(id, sliceTy, TargetKind::VecAsSlice, vt);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
            return sliceTy;
        }
        if (mname == "as_mut_slice") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Vec.as_mut_slice' takes 1 argument");
                return kErrorType;
            }
            const NodeId arg = listItem(s, 0);
            if ((m_ast.flags[arg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                              "argument to 'Vec.as_mut_slice' must be passed as `inout`");
            }
            const NodeId argExpr = m_ast.a[arg];
            const TypeId vt = checkExpr(argExpr, kErrorType);
            const uint32_t lid = checkMutablePlace(argExpr);
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[arg]);
            recordMutatedLocal(lid, m_ast.spans[arg]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
            if (vt == kNeverType) {
                setNode(id, kNeverType, TargetKind::VecAsMutSlice, vt);
                return kNeverType;
            }
            if (m_out.types.kindOf(vt) != TypeKind::Vec) {
                if (vt != kErrorType) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                  "'Vec.as_mut_slice' expects a mutable Vec, got '" + m_out.types.format(vt, m_strings)
                                      + "'");
                }
                return kErrorType;
            }
            const TypeId sliceTy = m_out.types.internViewSlice(m_out.types.vecInfo(vt).elem, true);
            setNode(id, sliceTy, TargetKind::VecAsMutSlice, vt);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/true, /*forceImmut=*/false));
            return sliceTy;
        }
        if (mname == "clear" || mname == "pop") {
            const bool isPop = (mname == "pop");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Vec." + std::string(mname) + "' takes 1 argument");
                return isPop ? kErrorType : kUnitType;
            }
            const NodeId arg = listItem(s, 0);
            if ((m_ast.flags[arg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                              "argument to 'Vec." + std::string(mname) + "' must be passed as `inout`");
            }
            const NodeId argExpr = m_ast.a[arg];
            const TypeId vt = checkExpr(argExpr, kErrorType);
            const uint32_t lid = checkMutablePlace(argExpr);
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[arg]);
            recordMutatedLocal(lid, m_ast.spans[arg]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
            if (vt == kNeverType) {
                setNode(id, kNeverType, isPop ? TargetKind::VecPop : TargetKind::VecClear, vt);
                return kNeverType;
            }
            if (m_out.types.kindOf(vt) != TypeKind::Vec) {
                if (vt != kErrorType) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                  "'Vec." + std::string(mname) + "' expects a mutable Vec, got '"
                                      + m_out.types.format(vt, m_strings) + "'");
                }
                return isPop ? kErrorType : kUnitType;
            }
            const TypeId retTy = isPop ? m_out.types.internOption(m_out.types.vecInfo(vt).elem) : kUnitType;
            setNode(id, retTy, isPop ? TargetKind::VecPop : TargetKind::VecClear, vt);
            return retTy;
        }
        if (mname == "push" || mname == "reserve" || mname == "extend_from_slice") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "Vec." + std::string(mname));
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Vec." + std::string(mname) + "' takes 2 arguments");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kUnitType;
            }
            const NodeId vArg = listItem(s, 0);
            const NodeId aArg = listItem(s, 1);
            if ((m_ast.flags[vArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[vArg],
                              "first argument to 'Vec." + std::string(mname) + "' must be passed as `inout`");
            }
            const NodeId vExpr = m_ast.a[vArg];
            const TypeId vt = checkExpr(vExpr, kErrorType);
            const uint32_t vLid = checkMutablePlace(vExpr);
            checkPinnedBorrowConflict(vLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[vArg]);
            recordMutatedLocal(vLid, m_ast.spans[vArg]);
            recordLambdaCapture(vLid, CaptureMode::Inout, m_ast.spans[vArg]);

            TypeId expectedA = kErrorType;
            if (m_out.types.kindOf(vt) == TypeKind::Vec) {
                const TypeId elem = m_out.types.vecInfo(vt).elem;
                if (mname == "push") {
                    expectedA = elem;
                } else if (mname == "reserve") {
                    expectedA = kUSizeType;
                } else {
                    expectedA = (elem == kU8Type) ? kStrType : m_out.types.internViewSlice(elem, false);
                    if (!m_out.types.isPlain(elem)) {
                        m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[id],
                                      "'Vec.extend_from_slice' requires a Plain element type, got '"
                                          + m_out.types.format(elem, m_strings) + "'");
                    }
                }
            } else if (vt != kErrorType && vt != kNeverType) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[vArg],
                              "'Vec." + std::string(mname) + "' expects a mutable Vec as first argument");
            }

            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            if (vLid != 0) {
                mutRoots.insert(vLid);
            }
            const TypeId at = checkTrackedValueArg(aArg, expectedA, "Vec." + std::string(mname), mutRoots, readRoots);
            if (expectedA != kErrorType) {
                checkAssignable(expectedA, at, m_ast.spans[aArg], "'Vec." + std::string(mname) + "' argument");
            }
            if (mname == "push") {
                consumeValueIfAffine(m_ast.a[aArg]);
            }
            const TargetKind tk = (mname == "push") ? TargetKind::VecPush
                : (mname == "reserve")              ? TargetKind::VecReserve
                                                    : TargetKind::VecExtendFromSlice;
            const TypeId res = (vt == kNeverType || at == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, tk, vt);
            return res;
        }
        if (mname == "resize") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "Vec.resize");
            if (c != 3) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'Vec.resize' takes 3 arguments: `Vec.resize(inout v, new_len, fill)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kUnitType;
            }
            const NodeId vArg = listItem(s, 0);
            const NodeId nArg = listItem(s, 1);
            const NodeId fArg = listItem(s, 2);
            if ((m_ast.flags[vArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[vArg],
                              "first argument to 'Vec.resize' must be passed as `inout`");
            }
            const NodeId vExpr = m_ast.a[vArg];
            const TypeId vt = checkExpr(vExpr, kErrorType);
            const uint32_t vLid = checkMutablePlace(vExpr);
            checkPinnedBorrowConflict(vLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[vArg]);
            recordMutatedLocal(vLid, m_ast.spans[vArg]);
            recordLambdaCapture(vLid, CaptureMode::Inout, m_ast.spans[vArg]);

            TypeId elem = kErrorType;
            if (m_out.types.kindOf(vt) == TypeKind::Vec) {
                elem = m_out.types.vecInfo(vt).elem;
                if (!m_out.types.isPlain(elem)) {
                    m_diags.error("E_SEMA_BOUND_VIOLATION", m_ast.spans[id],
                                  "'Vec.resize' requires a Plain element type, got '"
                                      + m_out.types.format(elem, m_strings) + "'");
                }
            } else if (vt != kErrorType && vt != kNeverType) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[vArg],
                              "'Vec.resize' expects a mutable Vec as first argument");
            }
            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            if (vLid != 0) {
                mutRoots.insert(vLid);
            }
            const TypeId nt = checkTrackedValueArg(nArg, kUSizeType, "Vec.resize", mutRoots, readRoots);
            checkAssignable(kUSizeType, nt, m_ast.spans[nArg], "'Vec.resize' length");
            const TypeId ft = checkTrackedValueArg(fArg, elem, "Vec.resize", mutRoots, readRoots);
            if (elem != kErrorType) {
                checkAssignable(elem, ft, m_ast.spans[fArg], "'Vec.resize' fill value");
            }
            const TypeId res = (vt == kNeverType || nt == kNeverType || ft == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::VecResize, vt);
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id], "'Vec' has no method '" + std::string(mname) + "'");
        return kErrorType;
    }

    TypeId checkStringCall(NodeId id, std::string_view mname, uint32_t s, uint32_t c)
    {
        if (mname == "fmt") {
            return checkFmtCall(id, TargetKind::FmtString, s, c);
        }
        if (mname == "new") {
            if (c != 0) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'String.new' takes 0 arguments");
            }
            setNode(id, kStringType, TargetKind::StringNew, 0);
            return kStringType;
        }
        if (mname == "with_capacity") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "String.with_capacity");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'String.with_capacity' takes 1 argument");
                return kStringType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "String.with_capacity");
            const TypeId ct = checkExpr(m_ast.a[arg], kUSizeType);
            checkAssignable(kUSizeType, ct, m_ast.spans[arg], "'String.with_capacity' capacity");
            const TypeId res = (ct == kNeverType) ? kNeverType : kStringType;
            setNode(id, res, TargetKind::StringWithCapacity, 0);
            return res;
        }
        if (mname == "from_str") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "String.from_str");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'String.from_str' takes 1 argument");
                return kStringType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "String.from_str");
            const TypeId st = checkExpr(m_ast.a[arg], kStrType);
            checkAssignable(kStrType, st, m_ast.spans[arg], "'String.from_str' argument");
            const TypeId res = (st == kNeverType) ? kNeverType : kStringType;
            setNode(id, res, TargetKind::StringFromStr, 0);
            return res;
        }
        if (mname == "push_str") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "String.push_str");
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'String.push_str' takes 2 arguments: `String.push_str(inout s, part)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kUnitType;
            }
            const NodeId sArg = listItem(s, 0);
            const NodeId pArg = listItem(s, 1);
            if ((m_ast.flags[sArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[sArg],
                              "first argument to 'String.push_str' must be passed as `inout`");
            }
            const NodeId sExpr = m_ast.a[sArg];
            const TypeId st = checkExpr(sExpr, kStringType);
            checkAssignable(kStringType, st, m_ast.spans[sArg], "'String.push_str' target");
            const uint32_t sLid = checkMutablePlace(sExpr);
            checkPinnedBorrowConflict(sLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[sArg]);
            recordMutatedLocal(sLid, m_ast.spans[sArg]);
            recordLambdaCapture(sLid, CaptureMode::Inout, m_ast.spans[sArg]);

            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            if (sLid != 0) {
                mutRoots.insert(sLid);
            }
            const TypeId pt = checkTrackedValueArg(pArg, kStrType, "String.push_str", mutRoots, readRoots);
            checkAssignable(kStrType, pt, m_ast.spans[pArg], "'String.push_str' part");
            const TypeId res = (st == kNeverType || pt == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::StringPushStr, 0);
            return res;
        }
        if (mname == "as_str" || mname == "as_bytes") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'String." + std::string(mname) + "' takes 1 argument");
                return kStrType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "String." + std::string(mname));
            const NodeId argExpr = m_ast.a[arg];
            const TypeId st = checkExpr(argExpr, kStringType);
            checkAssignable(kStringType, st, m_ast.spans[arg], "'String." + std::string(mname) + "' argument");
            if (st != kNeverType && !inspectPlaceMutability(argExpr).isPlace) {
                m_diags.error("E_SEMA_TEMP_TABLE_SLICE", m_ast.spans[arg],
                              "cannot form a borrowed Str view from a temporary String",
                              "bind the String to a local variable first");
            }
            const TargetKind tk = (mname == "as_str") ? TargetKind::StringAsStr : TargetKind::StringAsBytes;
            const TypeId res = (st == kNeverType) ? kNeverType : kStrType;
            setNode(id, res, tk, 0);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
            return res;
        }
        if (mname == "len" || mname == "is_empty") {
            const bool isEmpty = (mname == "is_empty");
            const TypeId retTy = isEmpty ? kBoolType : kUSizeType;
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'String." + std::string(mname) + "' takes 1 argument");
                return retTy;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "String." + std::string(mname));
            const TypeId st = checkExpr(m_ast.a[arg], kStringType);
            checkAssignable(kStringType, st, m_ast.spans[arg], "'String." + std::string(mname) + "' argument");
            const TypeId res = (st == kNeverType) ? kNeverType : retTy;
            setNode(id, res, isEmpty ? TargetKind::StringIsEmpty : TargetKind::StringLen, 0);
            return res;
        }
        if (mname == "clear") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'String.clear' takes 1 argument");
                return kUnitType;
            }
            const NodeId arg = listItem(s, 0);
            if ((m_ast.flags[arg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                              "argument to 'String.clear' must be passed as `inout`");
            }
            const NodeId argExpr = m_ast.a[arg];
            const TypeId st = checkExpr(argExpr, kStringType);
            checkAssignable(kStringType, st, m_ast.spans[arg], "'String.clear' argument");
            const uint32_t lid = checkMutablePlace(argExpr);
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[arg]);
            recordMutatedLocal(lid, m_ast.spans[arg]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
            const TypeId res = (st == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::StringClear, 0);
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id], "'String' has no method '" + std::string(mname) + "'");
        return kErrorType;
    }

    TypeId checkBumpArenaCall(NodeId id, std::string_view mname, uint32_t s, uint32_t c)
    {
        if (mname == "new") {
            checkNeedsSatisfied({kCapAlloc}, m_ast.spans[id], "BumpArena.new");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'BumpArena.new' takes 1 capacity argument");
                return kBumpArenaType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "BumpArena.new");
            const TypeId ct = checkExpr(m_ast.a[arg], kUSizeType);
            checkAssignable(kUSizeType, ct, m_ast.spans[arg], "'BumpArena.new' capacity");
            const TypeId res = (ct == kNeverType) ? kNeverType : kBumpArenaType;
            setNode(id, res, TargetKind::BumpArenaNew, 0);
            return res;
        }
        if (mname == "reset") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'BumpArena.reset' takes 1 argument");
                return kUnitType;
            }
            const NodeId arg = listItem(s, 0);
            if ((m_ast.flags[arg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                              "argument to 'BumpArena.reset' must be passed as `inout`");
            }
            const NodeId argExpr = m_ast.a[arg];
            const TypeId at = checkExpr(argExpr, kBumpArenaType);
            checkAssignable(kBumpArenaType, at, m_ast.spans[arg], "'BumpArena.reset' arena");
            const uint32_t lid = checkMutablePlace(argExpr);
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[arg]);
            recordMutatedLocal(lid, m_ast.spans[arg]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
            const TypeId res = (at == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::BumpArenaReset, 0);
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id],
                      "'BumpArena' has no method '" + std::string(mname) + "'");
        return kErrorType;
    }

    TypeId checkTempVecCall(NodeId id, TypeId explicitTvTy, std::string_view mname, uint32_t s, uint32_t c,
                            TypeId expected)
    {
        if (mname == "new" || mname == "with_capacity") {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], "TempVec." + std::string(mname));
            const bool hasCap = (mname == "with_capacity");
            if (c != (hasCap ? 1U : 0U)) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'TempVec." + std::string(mname) + "' takes " + (hasCap ? "1 argument" : "0 arguments"));
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kErrorType;
            }
            TypeId tv = explicitTvTy;
            if (tv == kErrorType && m_out.types.kindOf(expected) == TypeKind::TempVec) {
                tv = expected;
            }
            TypeId capTy = kUSizeType;
            if (hasCap) {
                const NodeId capArg = listItem(s, 0);
                rejectUnexpectedInout(capArg, "TempVec.with_capacity");
                capTy = checkExpr(m_ast.a[capArg], kUSizeType);
                checkAssignable(kUSizeType, capTy, m_ast.spans[capArg], "'TempVec.with_capacity' capacity");
            }
            if (tv == kErrorType || m_out.types.kindOf(tv) != TypeKind::TempVec) {
                m_diags.error("E_SEMA_TYPE_INFER", m_ast.spans[id],
                              "cannot infer element type for 'TempVec." + std::string(mname) + "'",
                              "specify `TempVec.[T]." + std::string(mname) + "(...)`");
                return kErrorType;
            }
            const TypeId res = (capTy == kNeverType) ? kNeverType : tv;
            setNode(id, res, hasCap ? TargetKind::TempVecWithCapacity : TargetKind::TempVecNew, tv);
            if (m_activeScratchRegion != 0) {
                setNodeScratchRegion(id, m_activeScratchRegion);
            }
            return res;
        }
        if (mname == "push") {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], "TempVec.push");
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'TempVec.push' takes 2 arguments: `TempVec.push(inout v, val)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kUnitType;
            }
            const NodeId vArg = listItem(s, 0);
            const NodeId valArg = listItem(s, 1);
            if ((m_ast.flags[vArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[vArg],
                              "first argument to 'TempVec.push' must be passed as `inout`");
            }
            const NodeId vExpr = m_ast.a[vArg];
            const TypeId tv = checkExpr(vExpr, kErrorType);
            const uint32_t vLid = checkMutablePlace(vExpr);
            checkPinnedBorrowConflict(vLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[vArg]);
            recordMutatedLocal(vLid, m_ast.spans[vArg]);
            recordLambdaCapture(vLid, CaptureMode::Inout, m_ast.spans[vArg]);

            if (vLid != 0 && vLid < m_localScratchRegion.size() && m_localScratchRegion[vLid] != 0
                && m_activeScratchRegion != 0 && m_localScratchRegion[vLid] != m_activeScratchRegion) {
                m_diags.error("E_SEMA_SCRATCH_REGION", m_ast.spans[vArg],
                              "cannot mutate outer-region 'TempVec' '"
                                  + std::string(m_strings.view(m_out.locals[vLid].name))
                                  + "' inside an inner 'with Scratch' block");
            }

            TypeId elem = kErrorType;
            if (m_out.types.kindOf(tv) == TypeKind::TempVec) {
                elem = m_out.types.tempVecInfo(tv).elem;
            } else if (tv != kErrorType && tv != kNeverType) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[vArg],
                              "'TempVec.push' expects a mutable TempVec as first argument");
            }
            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            if (vLid != 0) {
                mutRoots.insert(vLid);
            }
            const TypeId valTy = checkTrackedValueArg(valArg, elem, "TempVec.push", mutRoots, readRoots);
            if (elem != kErrorType) {
                checkAssignable(elem, valTy, m_ast.spans[valArg], "'TempVec.push' value");
            }
            consumeValueIfAffine(m_ast.a[valArg]);
            const TypeId res = (tv == kNeverType || valTy == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::TempVecPush, tv);
            return res;
        }
        if (mname == "len") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempVec.len' takes 1 argument");
                return kUSizeType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "TempVec.len");
            const TypeId tv = checkExpr(m_ast.a[arg], kErrorType);
            if (tv != kErrorType && tv != kNeverType && m_out.types.kindOf(tv) != TypeKind::TempVec) {
                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                              "'TempVec.len' expects a TempVec, got '" + m_out.types.format(tv, m_strings) + "'");
            }
            const TypeId res = (tv == kNeverType) ? kNeverType : kUSizeType;
            setNode(id, res, TargetKind::TempVecLen, tv);
            return res;
        }
        if (mname == "as_slice") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempVec.as_slice' takes 1 argument");
                return kErrorType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "TempVec.as_slice");
            const NodeId argExpr = m_ast.a[arg];
            const TypeId tv = checkExpr(argExpr, kErrorType);
            if (tv == kNeverType) {
                setNode(id, kNeverType, TargetKind::TempVecAsSlice, tv);
                return kNeverType;
            }
            if (m_out.types.kindOf(tv) != TypeKind::TempVec) {
                if (tv != kErrorType) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                  "'TempVec.as_slice' expects a TempVec, got '" + m_out.types.format(tv, m_strings)
                                      + "'");
                }
                return kErrorType;
            }
            const TypeId elem = m_out.types.tempVecInfo(tv).elem;
            const TypeId sliceTy = (elem == kU8Type) ? kStrType : m_out.types.internViewSlice(elem, false);
            setNode(id, sliceTy, TargetKind::TempVecAsSlice, tv);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
            if (const uint32_t sreg = nodeScratchRegion(argExpr); sreg != 0) {
                setNodeScratchRegion(id, sreg);
            }
            return sliceTy;
        }
        if (mname == "as_mut_slice") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempVec.as_mut_slice' takes 1 argument");
                return kErrorType;
            }
            const NodeId arg = listItem(s, 0);
            if ((m_ast.flags[arg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                              "argument to 'TempVec.as_mut_slice' must be passed as `inout`");
            }
            const NodeId argExpr = m_ast.a[arg];
            const TypeId tv = checkExpr(argExpr, kErrorType);
            const uint32_t lid = checkMutablePlace(argExpr);
            checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[arg]);
            recordMutatedLocal(lid, m_ast.spans[arg]);
            recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
            if (tv == kNeverType) {
                setNode(id, kNeverType, TargetKind::TempVecAsMutSlice, tv);
                return kNeverType;
            }
            if (m_out.types.kindOf(tv) != TypeKind::TempVec) {
                if (tv != kErrorType) {
                    m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                  "'TempVec.as_mut_slice' expects a mutable TempVec, got '"
                                      + m_out.types.format(tv, m_strings) + "'");
                }
                return kErrorType;
            }
            const TypeId sliceTy = m_out.types.internViewSlice(m_out.types.tempVecInfo(tv).elem, true);
            setNode(id, sliceTy, TargetKind::TempVecAsMutSlice, tv);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/true, /*forceImmut=*/false));
            if (const uint32_t sreg = nodeScratchRegion(argExpr); sreg != 0) {
                setNodeScratchRegion(id, sreg);
            }
            return sliceTy;
        }
        m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id], "'TempVec' has no method '" + std::string(mname) + "'");
        return kErrorType;
    }

    TypeId checkTempStrCall(NodeId id, std::string_view mname, uint32_t s, uint32_t c)
    {
        if (mname == "fmt") {
            return checkFmtCall(id, TargetKind::FmtTempStr, s, c);
        }
        if (mname == "new") {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], "TempStr.new");
            if (c != 0) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempStr.new' takes 0 arguments");
            }
            setNode(id, kTempStrType, TargetKind::TempStrNew, 0);
            if (m_activeScratchRegion != 0) {
                setNodeScratchRegion(id, m_activeScratchRegion);
            }
            return kTempStrType;
        }
        if (mname == "from_str") {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], "TempStr.from_str");
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempStr.from_str' takes 1 argument");
                return kTempStrType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "TempStr.from_str");
            const TypeId st = checkExpr(m_ast.a[arg], kStrType);
            checkAssignable(kStrType, st, m_ast.spans[arg], "'TempStr.from_str' argument");
            const TypeId res = (st == kNeverType) ? kNeverType : kTempStrType;
            setNode(id, res, TargetKind::TempStrFromStr, 0);
            if (m_activeScratchRegion != 0) {
                setNodeScratchRegion(id, m_activeScratchRegion);
            }
            return res;
        }
        if (mname == "push_str") {
            checkNeedsSatisfied({kCapScratch}, m_ast.spans[id], "TempStr.push_str");
            if (c != 2) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                              "'TempStr.push_str' takes 2 arguments: `TempStr.push_str(inout s, part)`");
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                return kUnitType;
            }
            const NodeId sArg = listItem(s, 0);
            const NodeId pArg = listItem(s, 1);
            if ((m_ast.flags[sArg] & kFlagInout) == 0) {
                m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[sArg],
                              "first argument to 'TempStr.push_str' must be passed as `inout`");
            }
            const NodeId sExpr = m_ast.a[sArg];
            const TypeId st = checkExpr(sExpr, kTempStrType);
            checkAssignable(kTempStrType, st, m_ast.spans[sArg], "'TempStr.push_str' target");
            const uint32_t sLid = checkMutablePlace(sExpr);
            checkPinnedBorrowConflict(sLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true, m_ast.spans[sArg]);
            recordMutatedLocal(sLid, m_ast.spans[sArg]);
            recordLambdaCapture(sLid, CaptureMode::Inout, m_ast.spans[sArg]);

            if (sLid != 0 && sLid < m_localScratchRegion.size() && m_localScratchRegion[sLid] != 0
                && m_activeScratchRegion != 0 && m_localScratchRegion[sLid] != m_activeScratchRegion) {
                m_diags.error("E_SEMA_SCRATCH_REGION", m_ast.spans[sArg],
                              "cannot mutate outer-region 'TempStr' '"
                                  + std::string(m_strings.view(m_out.locals[sLid].name))
                                  + "' inside an inner 'with Scratch' block");
            }

            std::unordered_set<uint32_t> mutRoots;
            std::unordered_set<uint32_t> readRoots;
            if (sLid != 0) {
                mutRoots.insert(sLid);
            }
            const TypeId pt = checkTrackedValueArg(pArg, kStrType, "TempStr.push_str", mutRoots, readRoots);
            checkAssignable(kStrType, pt, m_ast.spans[pArg], "'TempStr.push_str' part");
            const TypeId res = (st == kNeverType || pt == kNeverType) ? kNeverType : kUnitType;
            setNode(id, res, TargetKind::TempStrPushStr, 0);
            return res;
        }
        if (mname == "as_str") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempStr.as_str' takes 1 argument");
                return kStrType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "TempStr.as_str");
            const NodeId argExpr = m_ast.a[arg];
            const TypeId st = checkExpr(argExpr, kTempStrType);
            checkAssignable(kTempStrType, st, m_ast.spans[arg], "'TempStr.as_str' argument");
            const TypeId res = (st == kNeverType) ? kNeverType : kStrType;
            setNode(id, res, TargetKind::TempStrAsStr, 0);
            setNodeBorrowOrigins(id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
            if (const uint32_t sreg = nodeScratchRegion(argExpr); sreg != 0) {
                setNodeScratchRegion(id, sreg);
            }
            return res;
        }
        if (mname == "len") {
            if (c != 1) {
                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'TempStr.len' takes 1 argument");
                return kUSizeType;
            }
            const NodeId arg = listItem(s, 0);
            rejectUnexpectedInout(arg, "TempStr.len");
            const TypeId st = checkExpr(m_ast.a[arg], kTempStrType);
            checkAssignable(kTempStrType, st, m_ast.spans[arg], "'TempStr.len' argument");
            const TypeId res = (st == kNeverType) ? kNeverType : kUSizeType;
            setNode(id, res, TargetKind::TempStrLen, 0);
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_MEMBER", m_ast.spans[id], "'TempStr' has no method '" + std::string(mname) + "'");
        return kErrorType;
    }

    TypeId checkCallExpr(NodeId id, TypeId expected, bool allowFallible = false)
    {
        const NodeId callee = m_ast.c[id];
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];

        // 0. Generic-applied calls: `bitcast.[U](x)`, `size_of.[T]()`, `align_of.[T]()`, `fn.[T](...)`,
        // `mod.fn.[T](...)`.
        if (callee != kInvalidNode && m_ast.kinds[callee] == NodeKind::GenericApplyExpr) {
            const NodeId gBase = m_ast.c[callee];
            const uint32_t gs = m_ast.a[callee];
            const uint32_t gc = m_ast.b[callee];
            if (gBase != kInvalidNode && m_ast.kinds[gBase] == NodeKind::IdentExpr) {
                const SymId bsym = m_ast.names[gBase];
                const std::string_view bname = m_strings.view(bsym);
                if (bname == "size_of" || bname == "align_of") {
                    if (gc != 1) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[callee],
                                      "'" + std::string(bname) + "' requires 1 type argument");
                        return kUSizeType;
                    }
                    if (c != 0) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                      "'" + std::string(bname) + "' takes no value arguments");
                    }
                    const TypeId targetTy = resolveType(listItem(gs, 0));
                    setNode(id, kUSizeType,
                            (bname == "size_of") ? TargetKind::BuiltinSizeOf : TargetKind::BuiltinAlignOf, targetTy);
                    return kUSizeType;
                }
                if (bname == "offset_of") {
                    if (gc != 2) {
                        m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[callee],
                                      "'offset_of' requires 2 arguments: `offset_of.[StructType, field]()`");
                        return kUSizeType;
                    }
                    if (c != 0) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'offset_of' takes no value arguments");
                    }
                    const TypeId targetTy = resolveType(listItem(gs, 0));
                    const NodeId fieldArg = listItem(gs, 1);
                    uint64_t byteOff = 0;
                    if (targetTy != kErrorType) {
                        if (m_out.types.kindOf(targetTy) != TypeKind::Struct) {
                            m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[listItem(gs, 0)],
                                          "'offset_of' requires a struct type, got '"
                                              + m_out.types.format(targetTy, m_strings) + "'");
                        } else if (fieldArg == kInvalidNode || m_ast.kinds[fieldArg] != NodeKind::TypePath
                                   || m_ast.b[fieldArg] != 0
                                   || m_strings.view(m_ast.names[fieldArg]).find('.') != std::string_view::npos) {
                            m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[fieldArg],
                                          "'offset_of' second argument must be a field name");
                        } else {
                            const SymId fieldSym = m_ast.names[fieldArg];
                            const auto& si = m_out.types.structInfo(targetTy);
                            size_t fieldIdx = si.fields.size();
                            for (size_t i = 0; i < si.fields.size(); ++i) {
                                if (si.fields[i].name == fieldSym) {
                                    fieldIdx = i;
                                    break;
                                }
                            }
                            if (fieldIdx == si.fields.size()) {
                                m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[fieldArg],
                                              "struct '" + m_out.types.format(targetTy, m_strings) + "' has no field '"
                                                  + std::string(m_strings.view(fieldSym)) + "'");
                            } else {
                                const StructLayout sl = m_out.types.structLayoutOf(targetTy);
                                if (!sl.valid || fieldIdx >= sl.fields.size()) {
                                    m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[id],
                                                  "cannot compute layout for struct '"
                                                      + m_out.types.format(targetTy, m_strings) + "'");
                                } else if (si.layoutKind == StructLayoutKind::Packed
                                           && (sl.fields[fieldIdx].bitOffset % 8ULL) != 0) {
                                    m_diags.error("E_SEMA_OFFSET_OF", m_ast.spans[id],
                                                  "field '" + std::string(m_strings.view(fieldSym))
                                                      + "' in '@packed' struct '"
                                                      + m_out.types.format(targetTy, m_strings)
                                                      + "' is not byte-aligned (bit offset "
                                                      + std::to_string(sl.fields[fieldIdx].bitOffset) + ")");
                                } else {
                                    byteOff = (si.layoutKind == StructLayoutKind::Packed)
                                        ? (sl.fields[fieldIdx].bitOffset / 8ULL)
                                        : sl.fields[fieldIdx].byteOffset;
                                }
                            }
                        }
                    }
                    const auto idx = static_cast<uint32_t>(m_out.constBuiltinValues.size());
                    m_out.constBuiltinValues.push_back(byteOff);
                    setNode(id, kUSizeType, TargetKind::BuiltinOffsetOf, idx);
                    return kUSizeType;
                }
                if (bname == "abi_hash") {
                    if (gc != 1) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[callee],
                                      "'abi_hash' requires 1 type argument");
                        return kU64Type;
                    }
                    if (c != 0) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'abi_hash' takes no value arguments");
                    }
                    const TypeId targetTy = resolveType(listItem(gs, 0));
                    uint64_t hashVal = 0;
                    if (targetTy != kErrorType) {
                        if (m_out.types.kindOf(targetTy) != TypeKind::Struct
                            || !m_out.types.structInfo(targetTy).hasAbiHash) {
                            m_diags.error("E_SEMA_ABI_HASH_MISSING", m_ast.spans[callee],
                                          "type '" + m_out.types.format(targetTy, m_strings)
                                              + "' must be a struct annotated with '@abi_hash'",
                                          "add `@abi_hash` to the struct declaration");
                        } else {
                            hashVal = m_out.types.abiHashOf(targetTy, m_strings);
                        }
                    }
                    const auto idx = static_cast<uint32_t>(m_out.constBuiltinValues.size());
                    m_out.constBuiltinValues.push_back(hashVal);
                    setNode(id, kU64Type, TargetKind::BuiltinAbiHash, idx);
                    return kU64Type;
                }
                if (bname == "vec") {
                    const TypeId vecTy = resolveSimdVecType(callee, gs, gc, /*reportErrors=*/true);
                    if (vecTy == kErrorType) {
                        for (uint32_t i = 0; i < c; ++i) {
                            (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                        }
                        return kErrorType;
                    }
                    return checkSimdCtorCall(id, vecTy, m_out.types.format(vecTy, m_strings), "", s, c);
                }
                if (bname == "bitcast") {
                    if (gc != 1) {
                        m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[callee],
                                      "'bitcast' requires 1 type argument");
                        return kErrorType;
                    }
                    const TypeId dstTy = resolveType(listItem(gs, 0));
                    if (c != 1) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'bitcast' takes 1 value argument");
                        return dstTy;
                    }
                    const NodeId argExpr = m_ast.a[listItem(s, 0)];
                    const TypeId srcTy = checkExpr(argExpr, kErrorType);
                    if (srcTy == kNeverType) {
                        setNode(id, kNeverType, TargetKind::BuiltinBitcast, dstTy);
                        return kNeverType;
                    }
                    if (srcTy != kErrorType && dstTy != kErrorType) {
                        if (!m_out.types.isBitValid(srcTy)) {
                            m_diags.error("E_SEMA_NOT_BIT_VALID", m_ast.spans[argExpr],
                                          "source type '" + m_out.types.format(srcTy, m_strings)
                                              + "' does not satisfy 'BitValid' for `bitcast`");
                        }
                        if (!m_out.types.isBitValid(dstTy)) {
                            m_diags.error("E_SEMA_NOT_BIT_VALID", m_ast.spans[callee],
                                          "target type '" + m_out.types.format(dstTy, m_strings)
                                              + "' does not satisfy 'BitValid' for `bitcast`");
                        }
                        const TypeLayout srcLay = m_out.types.layoutOf(srcTy);
                        const TypeLayout dstLay = m_out.types.layoutOf(dstTy);
                        if (!srcLay.valid || !dstLay.valid) {
                            m_diags.error("E_SEMA_BITCAST_SIZE", m_ast.spans[id],
                                          "cannot compute byte layout for bitcast between '"
                                              + m_out.types.format(srcTy, m_strings) + "' and '"
                                              + m_out.types.format(dstTy, m_strings) + "'");
                        } else if (srcLay.size != dstLay.size) {
                            m_diags.error("E_SEMA_BITCAST_SIZE", m_ast.spans[id],
                                          "bitcast size mismatch: '" + m_out.types.format(srcTy, m_strings) + "' is "
                                              + std::to_string(srcLay.size) + " bytes, '"
                                              + m_out.types.format(dstTy, m_strings) + "' is "
                                              + std::to_string(dstLay.size) + " bytes");
                        }
                    }
                    setNode(id, dstTy, TargetKind::BuiltinBitcast, dstTy);
                    return dstTy;
                }
                if (const auto gfit = curMod().genericFns.find(bsym); gfit != curMod().genericFns.end()) {
                    return checkGenericFnCall(id, callee, gfit->second, s, c, expected, /*hasExplicitArgs=*/true, gs,
                                              gc, allowFallible);
                }
            } else if (gBase != kInvalidNode && m_ast.kinds[gBase] == NodeKind::FieldExpr) {
                const NodeId modNode = m_ast.a[gBase];
                if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                    if (m_strings.view(m_ast.names[modNode]) == "CPtr") {
                        const std::string_view methodName = m_strings.view(m_ast.names[gBase]);
                        if (methodName == "null" || methodName == "null_mut") {
                            (void)checkFfiAccess(m_curMod, m_ast.spans[id], "'CPtr.null'");
                            if (gc != 1) {
                                m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[callee],
                                              "'CPtr." + std::string(methodName) + "' requires 1 type argument");
                                return kErrorType;
                            }
                            if (c != 0) {
                                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                              "'CPtr." + std::string(methodName) + "' takes 0 arguments");
                            }
                            const NodeId tArg = listItem(gs, 0);
                            bool isMut = (methodName == "null_mut") || ((m_ast.flags[tArg] & kFlagTypeArgMut) != 0);
                            const TypeId pointee = resolveType(tArg, /*allowTypeArgMut=*/true);
                            if (!isMut && m_out.types.kindOf(expected) == TypeKind::CPtr
                                && m_out.types.cPtrInfo(expected).isMut
                                && m_out.types.cPtrInfo(expected).pointee == pointee) {
                                isMut = true;
                            }
                            const TypeId ptrTy =
                                (pointee == kErrorType) ? kErrorType : m_out.types.internCPtr(pointee, isMut);
                            setNode(id, ptrTy, TargetKind::CPtrNull, ptrTy);
                            return ptrTy;
                        }
                    }
                    if (m_strings.view(m_ast.names[modNode]) == "vec") {
                        const std::string_view methodName = m_strings.view(m_ast.names[gBase]);
                        if (methodName == "splat" || methodName == "load" || methodName == "store") {
                            const TypeId vecTy = resolveSimdVecType(callee, gs, gc, /*reportErrors=*/true);
                            if (vecTy == kErrorType) {
                                for (uint32_t i = 0; i < c; ++i) {
                                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                                }
                                return kErrorType;
                            }
                            if (methodName == "splat") {
                                return checkSimdCtorCall(id, vecTy, "vec", "splat", s, c);
                            }
                            if (methodName == "load") {
                                return checkSimdLoadCall(id, vecTy, "vec", s, c);
                            }
                            return checkSimdStoreCall(id, vecTy, "vec", s, c);
                        }
                    }
                    if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                        ait != curMod().importAliasToModId.end()) {
                        setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                        const auto& targetEnv = m_modules[ait->second];
                        if (const auto gfit = targetEnv.genericFns.find(m_ast.names[gBase]);
                            gfit != targetEnv.genericFns.end()) {
                            return checkGenericFnCall(id, callee, gfit->second, s, c, expected,
                                                      /*hasExplicitArgs=*/true, gs, gc, allowFallible);
                        }
                    }
                }
            }
        }

        // 1. Bare identifier calls: `assert(...)`, local closure `f(...)`, or user-defined `fn(...)`.
        if (callee != kInvalidNode && m_ast.kinds[callee] == NodeKind::IdentExpr
            && lookupLocal(m_ast.names[callee]) == 0) {
            const SymId name = m_ast.names[callee];
            const std::string_view sv = m_strings.view(name);
            if (sv == "div_or" || sv == "rem_or") {
                return checkDivOrRemOrCall(id, sv == "rem_or", s, c, expected);
            }
            if (sv == "assert") {
                if (c != 1) {
                    m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'assert' takes 1 argument");
                    return kUnitType;
                }
                const NodeId arg = listItem(s, 0);
                const TypeId at = checkExpr(m_ast.a[arg], kBoolType);
                checkAssignable(kBoolType, at, m_ast.spans[arg], "'assert' argument");
                const TypeId res = (at == kNeverType) ? kNeverType : kUnitType;
                setNode(id, res, TargetKind::BuiltinAssert, 0);
                return res;
            }
            if (sv == "static_assert") {
                if (c != 1) {
                    m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'static_assert' takes 1 argument");
                    return kUnitType;
                }
                const NodeId arg = listItem(s, 0);
                checkStaticAssertCond(m_ast.a[arg], m_ast.spans[id]);
                setNode(id, kUnitType, TargetKind::BuiltinStaticAssert, 0);
                return kUnitType;
            }
            if (const auto fit = curMod().fnByName.find(name); fit != curMod().fnByName.end()) {
                const uint32_t fnIdx = fit->second;
                if (m_out.fns[fnIdx].isKernel) {
                    if (m_inKernel && fnIdx == m_curFnIdx) {
                        m_diags.error("E_SEMA_KERNEL_RECURSION", m_ast.spans[callee],
                                      "'@kernel' function '" + std::string(sv) + "' forbids recursion");
                    } else {
                        m_diags.error("E_SEMA_KERNEL_DIRECT_CALL", m_ast.spans[callee],
                                      "cannot call '@kernel' function '" + std::string(sv) + "' directly",
                                      "invoke kernels through Kernel.dispatch_cpu or inspect SPIR-V via Kernel.spirv");
                    }
                    for (uint32_t i = 0; i < c; ++i) {
                        (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                    }
                    return kErrorType;
                }
                const bool hasBody = m_out.fns[fnIdx].hasBody;
                const bool isExternC = m_out.fns[fnIdx].isExternC;
                const TypeId retTy = m_out.fns[fnIdx].returnType;
                const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
                const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
                const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
                const TypeId errTy = m_out.fns[fnIdx].errorType;
                if (m_inKernel) {
                    if (isExternC || m_out.fns[fnIdx].isCppBridge) {
                        m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[callee],
                                      "cannot call extern function '" + std::string(sv) + "' inside '@kernel'");
                    }
                    if (!needsCaps.empty()) {
                        m_diags.error("E_SEMA_KERNEL_CAP", m_ast.spans[id],
                                      "cannot call capability-requiring function '" + std::string(sv)
                                          + "' inside '@kernel'");
                    }
                    if (!failTypes.empty()) {
                        m_diags.error("E_SEMA_KERNEL_FAILS", m_ast.spans[id],
                                      "cannot call fallible function '" + std::string(sv) + "' inside '@kernel'");
                    }
                }
                if (!hasBody && !isExternC) {
                    m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[callee],
                                  "function '" + std::string(sv) + "' has no body");
                }
                checkNeedsSatisfied(needsCaps, m_ast.spans[id], sv);
                if (!failTypes.empty()) {
                    if (!allowFallible) {
                        m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[id],
                                      "call to fallible function '" + std::string(sv)
                                          + "' must be handled with `?` or `catch`");
                    }
                    m_out.fallibleErrTypes[id] = errTy;
                }
                setNode(callee, retTy, TargetKind::Fn, fnIdx);
                const bool calleeNeedsScratch =
                    std::find(needsCaps.begin(), needsCaps.end(), kCapScratch) != needsCaps.end();
                const bool argDiverged = checkCallArguments(id, params, s, c, nullptr, nullptr, calleeNeedsScratch,
                                                            /*returnsView=*/containsAnyView(retTy));
                const TypeId res = argDiverged ? kNeverType : retTy;
                setNode(id, res, TargetKind::Fn, fnIdx);
                propagateCallResultBorrowsAndScratch(id, res, s, c, calleeNeedsScratch);
                return res;
            }
            if (const auto gfit = curMod().genericFns.find(name); gfit != curMod().genericFns.end()) {
                return checkGenericFnCall(id, callee, gfit->second, s, c, expected, /*hasExplicitArgs=*/false, 0, 0,
                                          allowFallible);
            }
            m_diags.error("E_SEMA_UNKNOWN_FN", m_ast.spans[callee], "unknown function '" + std::string(sv) + "'");
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return kErrorType;
        }

        // 2. Dot-variant constructor: `.Some(x)` or `.Variant(a, b)` using expected type.
        if (callee != kInvalidNode && m_ast.kinds[callee] == NodeKind::DotVariantExpr) {
            const SymId vname = m_ast.names[callee];
            const std::string_view vs = m_strings.view(vname);
            if (m_out.types.kindOf(expected) == TypeKind::Option && vs == "Some") {
                if (c != 1) {
                    m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id], "'.Some' expects 1 argument");
                    return kErrorType;
                }
                const TypeId inner = m_out.types.optionInfo(expected).inner;
                const NodeId val = m_ast.a[listItem(s, 0)];
                const TypeId vt = checkExpr(val, inner);
                checkAssignable(inner, vt, m_ast.spans[val], "Option.Some payload");
                consumeValueIfAffine(val);
                const TypeId res = (vt == kNeverType) ? kNeverType : expected;
                setNode(id, res, TargetKind::OptionSome, expected);
                setNodeClosureDepth(id, nodeClosureDepth(val));
                appendNodeBorrowOrigins(id, val);
                mergeNodeScratchRegion(id, nodeScratchRegion(val));
                return res;
            }
            if (m_out.types.kindOf(expected) == TypeKind::Enum) {
                return checkEnumVariantCall(id, expected, vname, s, c);
            }
            m_diags.error("E_SEMA_AMBIGUOUS_VARIANT", m_ast.spans[callee],
                          "cannot infer type for '." + std::string(vs) + "(...)' without type context");
            return kErrorType;
        }

        // 3. Qualified calls.
        if (callee != kInvalidNode && m_ast.kinds[callee] == NodeKind::FieldExpr) {
            const NodeId qual = m_ast.a[callee];
            const SymId member = m_ast.names[callee];
            const std::string_view mname = m_strings.view(member);

            if (qual != kInvalidNode && m_ast.kinds[qual] == NodeKind::IdentExpr) {
                const SymId qsym = m_ast.names[qual];
                const std::string_view qname = m_strings.view(qsym);

                if (qname == "io" && (mname == "println" || mname == "print")) {
                    if (c != 1) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                      "'io." + std::string(mname) + "' takes 1 argument");
                        return kUnitType;
                    }
                    const NodeId argNode = listItem(s, 0);
                    const TypeId at = checkExpr(m_ast.a[argNode], kErrorType);
                    if (at != kErrorType && at != kNeverType && at != kStrType && at != kBoolType
                        && !m_out.types.isNumeric(at) && !m_out.types.isBitUInt(at)) {
                        m_diags.error("E_SEMA_PRINT_TYPE", m_ast.spans[argNode],
                                      "'io." + std::string(mname) + "' does not support type '"
                                          + m_out.types.format(at, m_strings) + "'");
                    }
                    const TypeId res = (at == kNeverType) ? kNeverType : kUnitType;
                    setNode(id, res, (mname == "println") ? TargetKind::BuiltinPrintln : TargetKind::BuiltinPrint, 0);
                    return res;
                }

                if (qname == "Option" && mname == "Some") {
                    if (c != 1) {
                        m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id], "'Option.Some' takes 1 argument");
                        return kErrorType;
                    }
                    const TypeId innerHint = (m_out.types.kindOf(expected) == TypeKind::Option)
                        ? m_out.types.optionInfo(expected).inner
                        : kErrorType;
                    const NodeId val = m_ast.a[listItem(s, 0)];
                    const TypeId vt = checkExpr(val, innerHint);
                    consumeValueIfAffine(val);
                    if (vt == kNeverType) {
                        setNode(id, kNeverType, TargetKind::OptionSome, expected);
                        return kNeverType;
                    }
                    const TypeId opt = (vt == kErrorType) ? kErrorType : m_out.types.internOption(vt);
                    setNode(id, opt, TargetKind::OptionSome, opt);
                    setNodeClosureDepth(id, nodeClosureDepth(val));
                    appendNodeBorrowOrigins(id, val);
                    setNodeScratchRegion(id, nodeScratchRegion(val));
                    return opt;
                }

                if (qname == "Table") {
                    if (mname == "len") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Table.len' takes 1 argument");
                            return kUSizeType;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId tt = checkExpr(m_ast.a[arg], kErrorType);
                        if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                            m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[arg],
                                          "'Table.len' expects a table, got '" + m_out.types.format(tt, m_strings)
                                              + "'");
                        }
                        const TypeId res = (tt == kNeverType) ? kNeverType : kUSizeType;
                        setNode(id, res, TargetKind::TableLen, tt);
                        return res;
                    }
                    if (mname == "push") {
                        if (c != 2) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Table.push' takes 2 arguments: `Table.push(inout tbl, T.{ ... })`");
                            return kUSizeType;
                        }
                        const NodeId tblArg = listItem(s, 0);
                        const NodeId rowArg = listItem(s, 1);
                        if ((m_ast.flags[tblArg] & kFlagInout) == 0) {
                            m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[tblArg],
                                          "first argument to 'Table.push' must be passed as `inout`");
                        }
                        const NodeId tblExpr = m_ast.a[tblArg];
                        const TypeId tt = checkExpr(tblExpr, kErrorType);
                        if (isPackedFieldProjection(tblExpr)) {
                            m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[tblArg],
                                          "cannot take 'inout' borrow of field inside '@packed' struct");
                        }
                        const uint32_t tblLid = checkMutablePlace(tblExpr);
                        checkPinnedBorrowConflict(tblLid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                                  m_ast.spans[tblArg]);
                        recordMutatedLocal(tblLid, m_ast.spans[tblArg]);
                        recordLambdaCapture(tblLid, CaptureMode::Inout, m_ast.spans[tblArg]);
                        const NodeId rowExpr = m_ast.a[rowArg];
                        const TypeId expectedRow =
                            (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internTableRow(tt) : kErrorType;
                        m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
                        const TypeId rt = checkExpr(rowExpr, expectedRow);
                        const auto rowLocals = std::move(m_callArgTrackers.back().locals);
                        const auto rowMutLocals = std::move(m_callArgTrackers.back().mutLocals);
                        m_callArgTrackers.pop_back();
                        if (tblLid != 0 && (rowLocals.contains(tblLid) || rowMutLocals.contains(tblLid))) {
                            m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[rowArg],
                                          "cannot access '" + std::string(m_strings.view(m_out.locals[tblLid].name))
                                              + "' while it is borrowed 'inout' in 'Table.push'");
                        }
                        if (tt != kErrorType && tt != kNeverType && m_out.types.kindOf(tt) != TypeKind::Table) {
                            m_diags.error("E_SEMA_TABLE_ARG", m_ast.spans[tblArg],
                                          "'Table.push' expects a table as first argument");
                        } else if (expectedRow != kErrorType) {
                            checkAssignable(expectedRow, rt, m_ast.spans[rowArg], "'Table.push' row");
                        }
                        consumeValueIfAffine(rowExpr);
                        const TypeId res = (tt == kNeverType || rt == kNeverType) ? kNeverType : kUSizeType;
                        setNode(id, res, TargetKind::TablePush, tt);
                        return res;
                    }
                    if (mname == "each") {
                        return checkTableEachCall(id, /*isPar=*/false, s, c);
                    }
                    if (mname == "par_each") {
                        return checkTableEachCall(id, /*isPar=*/true, s, c);
                    }
                    if (mname == "insert" || mname == "remove" || mname == "is_alive" || mname == "get") {
                        return checkTableCrudCall(id, mname, s, c);
                    }
                }

                if (qname == "Vec") {
                    return checkVecCall(id, kErrorType, mname, s, c, expected);
                }
                if (qname == "String") {
                    return checkStringCall(id, mname, s, c);
                }
                if (qname == "BumpArena") {
                    return checkBumpArenaCall(id, mname, s, c);
                }
                if (qname == "TempVec") {
                    return checkTempVecCall(id, kErrorType, mname, s, c, expected);
                }
                if (qname == "TempStr") {
                    return checkTempStrCall(id, mname, s, c);
                }
                if (qname == "fmt" && mname == "to") {
                    return checkFmtCall(id, TargetKind::FmtTo, s, c);
                }

                if (qname == "Atomic") {
                    return checkAtomicOpCall(id, mname, s, c, expected);
                }
                if (qname == "WeakLock" && mname == "new") {
                    return checkWeakLockNewCall(id, kErrorType, s, c, expected);
                }
                if (qname == "Scope") {
                    if (mname == "spawn") {
                        return checkScopeSpawnCall(id, s, c);
                    }
                    if (mname == "cancel") {
                        return checkScopeCancelCall(id, s, c);
                    }
                    if (mname == "cancelled") {
                        return checkScopeCancelledCall(id, s, c);
                    }
                }
                if (qname == "Task" && mname == "join") {
                    return checkTaskJoinCall(id, s, c, allowFallible);
                }

                if (qname == "Kernel") {
                    if (mname == "dispatch_cpu") {
                        return checkKernelDispatchCpuCall(id, s, c);
                    }
                    if (mname == "spirv") {
                        return checkKernelSpirvCall(id, s, c);
                    }
                }
                if (qname == "Slice") {
                    if (mname == "len") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Slice.len' takes 1 argument");
                            return kUSizeType;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId st = checkExpr(m_ast.a[arg], kErrorType);
                        const TypeKind sk = m_out.types.kindOf(st);
                        if (st != kErrorType && st != kNeverType && st != kStrType && sk != TypeKind::ViewSlice
                            && sk != TypeKind::Array) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                          "'Slice.len' expects a slice, Str or array, got '"
                                              + m_out.types.format(st, m_strings) + "'");
                        }
                        const TypeId res = (st == kNeverType) ? kNeverType : kUSizeType;
                        setNode(id, res, TargetKind::SliceLen, st);
                        return res;
                    }
                    if (mname == "as_view") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Slice.as_view' takes 1 argument");
                            return kErrorType;
                        }
                        const NodeId arg = listItem(s, 0);
                        const NodeId argExpr = m_ast.a[arg];
                        const TypeId st = checkExpr(argExpr, kErrorType);
                        if (st == kNeverType) {
                            setNode(id, kNeverType, TargetKind::SliceAsView, st);
                            return kNeverType;
                        }
                        if (st == kStrType) {
                            setNode(id, kStrType, TargetKind::SliceAsView, kStrType);
                            setNodeBorrowOrigins(
                                id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
                            setNodeScratchRegion(id, nodeScratchRegion(argExpr));
                            return kStrType;
                        }
                        if (m_out.types.kindOf(st) == TypeKind::ViewSlice) {
                            const TypeId elem = m_out.types.viewSliceInfo(st).elem;
                            const TypeId dst = (elem == kU8Type) ? kStrType : m_out.types.internViewSlice(elem, false);
                            setNode(id, dst, TargetKind::SliceAsView, dst);
                            setNodeBorrowOrigins(
                                id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
                            setNodeScratchRegion(id, nodeScratchRegion(argExpr));
                            return dst;
                        }
                        if (m_out.types.kindOf(st) == TypeKind::Array) {
                            if (isPackedFieldProjection(argExpr)) {
                                m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[arg],
                                              "cannot take 'view' borrow of field inside '@packed' struct");
                            } else if (isStridedStd140ArrayField(argExpr)) {
                                m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[arg],
                                              "cannot take contiguous 'view' slice of strided '@layout(std140)' array");
                            } else if (!inspectPlaceMutability(argExpr).isPlace && !isConstPlace(argExpr)) {
                                m_diags.error("E_SEMA_TEMP_TABLE_SLICE", m_ast.spans[arg],
                                              "cannot form a view slice from a temporary array",
                                              "bind the array to a local variable first");
                            }
                            const TypeId elem = m_out.types.arrayInfo(st).elem;
                            const TypeId dst = (elem == kU8Type) ? kStrType : m_out.types.internViewSlice(elem, false);
                            setNode(id, dst, TargetKind::SliceAsView, dst);
                            setNodeBorrowOrigins(
                                id, collectExprBorrowOrigins(argExpr, /*forceMut=*/false, /*forceImmut=*/true));
                            return dst;
                        }
                        if (st != kErrorType) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                          "'Slice.as_view' expects an array or slice, got '"
                                              + m_out.types.format(st, m_strings) + "'");
                        }
                        return kErrorType;
                    }
                    if (mname == "as_mut") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Slice.as_mut' takes 1 argument");
                            return kErrorType;
                        }
                        const NodeId arg = listItem(s, 0);
                        if ((m_ast.flags[arg] & kFlagInout) == 0) {
                            m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[arg],
                                          "argument to 'Slice.as_mut' must be passed as `inout`");
                        }
                        const NodeId argExpr = m_ast.a[arg];
                        const TypeId st = checkExpr(argExpr, kErrorType);
                        if (isPackedFieldProjection(argExpr)) {
                            m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[arg],
                                          "cannot take 'inout' borrow of field inside '@packed' struct");
                        } else if (isStridedStd140ArrayField(argExpr)) {
                            m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[arg],
                                          "cannot take contiguous 'view mut' slice of strided '@layout(std140)' array");
                        }
                        const uint32_t lid = checkMutablePlace(argExpr);
                        checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                                  m_ast.spans[arg]);
                        recordMutatedLocal(lid, m_ast.spans[arg]);
                        recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[arg]);
                        if (st == kNeverType) {
                            setNode(id, kNeverType, TargetKind::SliceAsMut, st);
                            return kNeverType;
                        }
                        if (m_out.types.kindOf(st) == TypeKind::Array) {
                            const TypeId dst = m_out.types.internViewSlice(m_out.types.arrayInfo(st).elem, true);
                            setNode(id, dst, TargetKind::SliceAsMut, dst);
                            setNodeBorrowOrigins(
                                id, collectExprBorrowOrigins(argExpr, /*forceMut=*/true, /*forceImmut=*/false));
                            return dst;
                        }
                        if (st != kErrorType) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                          "'Slice.as_mut' expects a mutable array, got '"
                                              + m_out.types.format(st, m_strings) + "'");
                        }
                        return kErrorType;
                    }
                    if (mname == "sub") {
                        if (c != 3) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Slice.sub' takes 3 arguments: `Slice.sub(s, start, end)`");
                            return kErrorType;
                        }
                        const NodeId sExpr = m_ast.a[listItem(s, 0)];
                        const NodeId startExpr = m_ast.a[listItem(s, 1)];
                        const NodeId endExpr = m_ast.a[listItem(s, 2)];
                        const TypeId st = checkExpr(sExpr, kErrorType);
                        if (st != kErrorType && st != kNeverType && !m_out.types.isPlain(st)) {
                            consumeValueIfAffine(sExpr);
                        }
                        const TypeId loTy = checkExpr(startExpr, kUSizeType);
                        const TypeId hiTy = checkExpr(endExpr, kUSizeType);
                        checkAssignable(kUSizeType, loTy, m_ast.spans[startExpr], "'Slice.sub' start");
                        checkAssignable(kUSizeType, hiTy, m_ast.spans[endExpr], "'Slice.sub' end");
                        if (st == kNeverType || loTy == kNeverType || hiTy == kNeverType) {
                            setNode(id, kNeverType, TargetKind::SliceSub, st);
                            return kNeverType;
                        }
                        if (st != kErrorType && st != kStrType && m_out.types.kindOf(st) != TypeKind::ViewSlice) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[sExpr],
                                          "'Slice.sub' expects a slice or Str, got '"
                                              + m_out.types.format(st, m_strings) + "'");
                            return kErrorType;
                        }
                        setNode(id, st, TargetKind::SliceSub, st);
                        {
                            const bool isMutSlice =
                                (m_out.types.kindOf(st) == TypeKind::ViewSlice && m_out.types.viewSliceInfo(st).isMut);
                            if (isMutSlice) {
                                // Mutable Slice.sub consumes sExpr, transferring sExpr's owner origins to the result.
                                if (const auto bit = m_nodeBorrowOrigins.find(sExpr);
                                    bit != m_nodeBorrowOrigins.end()) {
                                    setNodeBorrowOrigins(id, bit->second);
                                }
                            } else {
                                setNodeBorrowOrigins(
                                    id, collectExprBorrowOrigins(sExpr, /*forceMut=*/false, /*forceImmut=*/true));
                            }
                            setNodeScratchRegion(id, nodeScratchRegion(sExpr));
                        }
                        return st;
                    }
                    if (mname == "copy") {
                        if (c != 2) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Slice.copy' takes 2 arguments: `Slice.copy(inout dst, src)`");
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                            }
                            return kUSizeType;
                        }
                        std::unordered_set<uint32_t> mutRoots;
                        std::unordered_set<uint32_t> readRoots;
                        const NodeId dstArg = listItem(s, 0);
                        const NodeId srcArg = listItem(s, 1);
                        const SliceDstCheckResult dst =
                            checkMutSliceOrArrayDstArg(dstArg, "Slice.copy", mutRoots, readRoots);
                        if (dst.elemType != kErrorType && !m_out.types.isPlain(dst.elemType)) {
                            m_diags.error("E_SEMA_NOT_PLAIN", m_ast.spans[dstArg],
                                          "'Slice.copy' requires a 'Plain' element type, got '"
                                              + m_out.types.format(dst.elemType, m_strings) + "'");
                        }
                        const NodeId srcExpr = m_ast.a[srcArg];
                        const TypeId srcHint =
                            (dst.elemType != kErrorType && m_ast.kinds[srcExpr] == NodeKind::ArrayExpr)
                            ? m_out.types.internArray(dst.elemType, m_ast.b[srcExpr])
                            : kErrorType;
                        const TypeId srcTy = checkTrackedValueArg(srcArg, srcHint, "Slice.copy", mutRoots, readRoots);
                        const TypeId srcElem = extractReadableSliceElem(srcArg, srcTy, "Slice.copy");
                        if (dst.elemType != kErrorType && srcElem != kErrorType && dst.elemType != srcElem) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[srcArg],
                                          "'Slice.copy' element type mismatch: destination has '"
                                              + m_out.types.format(dst.elemType, m_strings) + "', source has '"
                                              + m_out.types.format(srcElem, m_strings) + "'");
                        }
                        const TypeId res = (dst.diverged || srcTy == kNeverType) ? kNeverType : kUSizeType;
                        setNode(id, res, TargetKind::SliceCopy, dst.elemType);
                        return res;
                    }
                    if (mname == "copy_at") {
                        if (c != 5) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Slice.copy_at' takes 5 arguments: `Slice.copy_at(inout dst, dst_off, src, "
                                          "src_off, count)`");
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                            }
                            return kUnitType;
                        }
                        std::unordered_set<uint32_t> mutRoots;
                        std::unordered_set<uint32_t> readRoots;
                        const NodeId dstArg = listItem(s, 0);
                        const NodeId dstOffArg = listItem(s, 1);
                        const NodeId srcArg = listItem(s, 2);
                        const NodeId srcOffArg = listItem(s, 3);
                        const NodeId countArg = listItem(s, 4);

                        const SliceDstCheckResult dst =
                            checkMutSliceOrArrayDstArg(dstArg, "Slice.copy_at", mutRoots, readRoots);
                        if (dst.elemType != kErrorType && !m_out.types.isPlain(dst.elemType)) {
                            m_diags.error("E_SEMA_NOT_PLAIN", m_ast.spans[dstArg],
                                          "'Slice.copy_at' requires a 'Plain' element type, got '"
                                              + m_out.types.format(dst.elemType, m_strings) + "'");
                        }
                        const TypeId dstOffTy =
                            checkTrackedValueArg(dstOffArg, kUSizeType, "Slice.copy_at", mutRoots, readRoots);
                        checkAssignable(kUSizeType, dstOffTy, m_ast.spans[m_ast.a[dstOffArg]],
                                        "'Slice.copy_at' dst_off");
                        const NodeId srcExpr = m_ast.a[srcArg];
                        const TypeId srcHint =
                            (dst.elemType != kErrorType && m_ast.kinds[srcExpr] == NodeKind::ArrayExpr)
                            ? m_out.types.internArray(dst.elemType, m_ast.b[srcExpr])
                            : kErrorType;
                        const TypeId srcTy =
                            checkTrackedValueArg(srcArg, srcHint, "Slice.copy_at", mutRoots, readRoots);
                        const TypeId srcElem = extractReadableSliceElem(srcArg, srcTy, "Slice.copy_at");
                        if (dst.elemType != kErrorType && srcElem != kErrorType && dst.elemType != srcElem) {
                            m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[srcArg],
                                          "'Slice.copy_at' element type mismatch: destination has '"
                                              + m_out.types.format(dst.elemType, m_strings) + "', source has '"
                                              + m_out.types.format(srcElem, m_strings) + "'");
                        }
                        const TypeId srcOffTy =
                            checkTrackedValueArg(srcOffArg, kUSizeType, "Slice.copy_at", mutRoots, readRoots);
                        checkAssignable(kUSizeType, srcOffTy, m_ast.spans[m_ast.a[srcOffArg]],
                                        "'Slice.copy_at' src_off");
                        const TypeId countTy =
                            checkTrackedValueArg(countArg, kUSizeType, "Slice.copy_at", mutRoots, readRoots);
                        checkAssignable(kUSizeType, countTy, m_ast.spans[m_ast.a[countArg]], "'Slice.copy_at' count");
                        const bool diverged = dst.diverged || dstOffTy == kNeverType || srcTy == kNeverType
                            || srcOffTy == kNeverType || countTy == kNeverType;
                        const TypeId res = diverged ? kNeverType : kUnitType;
                        setNode(id, res, TargetKind::SliceCopyAt, dst.elemType);
                        return res;
                    }
                    if (mname == "fill") {
                        if (c != 2) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Slice.fill' takes 2 arguments: `Slice.fill(inout dst, val)`");
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                            }
                            return kUnitType;
                        }
                        std::unordered_set<uint32_t> mutRoots;
                        std::unordered_set<uint32_t> readRoots;
                        const NodeId dstArg = listItem(s, 0);
                        const NodeId valArg = listItem(s, 1);
                        const SliceDstCheckResult dst =
                            checkMutSliceOrArrayDstArg(dstArg, "Slice.fill", mutRoots, readRoots);
                        if (dst.elemType != kErrorType && !m_out.types.isPlain(dst.elemType)) {
                            m_diags.error("E_SEMA_NOT_PLAIN", m_ast.spans[dstArg],
                                          "'Slice.fill' requires a 'Plain' element type, got '"
                                              + m_out.types.format(dst.elemType, m_strings) + "'");
                        }
                        const TypeId valTy =
                            checkTrackedValueArg(valArg, dst.elemType, "Slice.fill", mutRoots, readRoots);
                        if (dst.elemType != kErrorType) {
                            checkAssignable(dst.elemType, valTy, m_ast.spans[m_ast.a[valArg]], "'Slice.fill' value");
                        }
                        const TypeId res = (dst.diverged || valTy == kNeverType) ? kNeverType : kUnitType;
                        setNode(id, res, TargetKind::SliceFill, dst.elemType);
                        return res;
                    }
                }

                if (qname == "vec") {
                    if (mname == "min" || mname == "max") {
                        if (c != 2) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'vec." + std::string(mname) + "' takes 2 vector arguments");
                            return kErrorType;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const NodeId bExpr = m_ast.a[listItem(s, 1)];
                        const TypeId at = checkExpr(aExpr, expected);
                        const TypeId bt = checkExpr(bExpr, (at == kNeverType) ? expected : at);
                        if (at == kNeverType || bt == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at != kErrorType && !m_out.types.isSimdVec(at)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                          "'vec." + std::string(mname) + "' expects a SIMD vector, got '"
                                              + m_out.types.format(at, m_strings) + "'");
                            return kErrorType;
                        }
                        checkAssignable(at, bt, m_ast.spans[bExpr], "'vec." + std::string(mname) + "' argument");
                        setNode(id, at, (mname == "min") ? TargetKind::SimdMin : TargetKind::SimdMax, at);
                        return at;
                    }
                    if (mname == "abs") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'vec.abs' takes 1 vector argument");
                            return kErrorType;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const TypeId at = checkExpr(aExpr, expected);
                        if (at == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at != kErrorType) {
                            if (!m_out.types.isSimdVec(at)
                                || (!m_out.types.isFloat(m_out.types.simdVecInfo(at).elem)
                                    && !m_out.types.isSignedInt(m_out.types.simdVecInfo(at).elem))) {
                                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                              "'vec.abs' requires a float or signed integer SIMD vector, got '"
                                                  + m_out.types.format(at, m_strings) + "'");
                                return kErrorType;
                            }
                        }
                        setNode(id, at, TargetKind::SimdAbs, at);
                        return at;
                    }
                    if (mname == "dot") {
                        if (c != 2) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'vec.dot' takes 2 vector arguments");
                            return kErrorType;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const NodeId bExpr = m_ast.a[listItem(s, 1)];
                        const TypeId at = checkExpr(aExpr, kErrorType);
                        const TypeId bt = checkExpr(bExpr, (at == kNeverType) ? kErrorType : at);
                        if (at == kNeverType || bt == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at == kErrorType) {
                            return kErrorType;
                        }
                        if (!m_out.types.isSimdVec(at) || !m_out.types.isFloat(m_out.types.simdVecInfo(at).elem)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                          "'vec.dot' requires float SIMD vectors, got '"
                                              + m_out.types.format(at, m_strings) + "'");
                            return kErrorType;
                        }
                        checkAssignable(at, bt, m_ast.spans[bExpr], "'vec.dot' argument");
                        const TypeId elem = m_out.types.simdVecInfo(at).elem;
                        setNode(id, elem, TargetKind::SimdDot, at);
                        return elem;
                    }
                    if (mname == "fma") {
                        if (c != 3) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'vec.fma' takes 3 vector arguments");
                            return kErrorType;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const NodeId bExpr = m_ast.a[listItem(s, 1)];
                        const NodeId cExpr = m_ast.a[listItem(s, 2)];
                        const TypeId at = checkExpr(aExpr, expected);
                        const TypeId bt = checkExpr(bExpr, (at == kNeverType) ? expected : at);
                        const TypeId ct = checkExpr(cExpr, (at == kNeverType) ? expected : at);
                        if (at == kNeverType || bt == kNeverType || ct == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at == kErrorType) {
                            return kErrorType;
                        }
                        if (!m_out.types.isSimdVec(at) || !m_out.types.isFloat(m_out.types.simdVecInfo(at).elem)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                          "'vec.fma' requires float SIMD vectors, got '"
                                              + m_out.types.format(at, m_strings) + "'");
                            return kErrorType;
                        }
                        checkAssignable(at, bt, m_ast.spans[bExpr], "'vec.fma' argument");
                        checkAssignable(at, ct, m_ast.spans[cExpr], "'vec.fma' argument");
                        setNode(id, at, TargetKind::SimdFma, at);
                        return at;
                    }
                    if (mname == "sum") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'vec.sum' takes 1 vector argument");
                            return kErrorType;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const TypeId at = checkExpr(aExpr, kErrorType);
                        if (at == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at == kErrorType) {
                            return kErrorType;
                        }
                        if (!m_out.types.isSimdVec(at)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                          "'vec.sum' requires a SIMD vector, got '" + m_out.types.format(at, m_strings)
                                              + "'");
                            return kErrorType;
                        }
                        const TypeId elem = m_out.types.simdVecInfo(at).elem;
                        setNode(id, elem, TargetKind::SimdSum, at);
                        return elem;
                    }
                    if (mname == "bitmask") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'vec.bitmask' takes 1 integer vector argument");
                            return kU32Type;
                        }
                        const NodeId aExpr = m_ast.a[listItem(s, 0)];
                        const TypeId at = checkExpr(aExpr, kErrorType);
                        if (at == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (at != kErrorType) {
                            if (!m_out.types.isSimdVec(at) || !m_out.types.isInt(m_out.types.simdVecInfo(at).elem)) {
                                m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                              "'vec.bitmask' requires an integer SIMD vector, got '"
                                                  + m_out.types.format(at, m_strings) + "'");
                                return kU32Type;
                            }
                        }
                        setNode(id, kU32Type, TargetKind::SimdBitmask, at);
                        return kU32Type;
                    }
                    if (mname == "select") {
                        if (c != 3) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'vec.select' takes 3 arguments: `vec.select(mask, a, b)`");
                            return kErrorType;
                        }
                        const NodeId mExpr = m_ast.a[listItem(s, 0)];
                        const NodeId aExpr = m_ast.a[listItem(s, 1)];
                        const NodeId bExpr = m_ast.a[listItem(s, 2)];
                        const TypeId mt = checkExpr(mExpr, kErrorType);
                        const TypeId at = checkExpr(aExpr, expected);
                        const TypeId bt = checkExpr(bExpr, (at == kNeverType) ? expected : at);
                        if (mt == kNeverType || at == kNeverType || bt == kNeverType) {
                            setNode(id, kNeverType);
                            return kNeverType;
                        }
                        if (mt == kErrorType || at == kErrorType) {
                            return kErrorType;
                        }
                        if (!m_out.types.isSimdVec(mt) || !m_out.types.isInt(m_out.types.simdVecInfo(mt).elem)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[mExpr],
                                          "'vec.select' mask must be an integer SIMD vector, got '"
                                              + m_out.types.format(mt, m_strings) + "'");
                            return kErrorType;
                        }
                        if (!m_out.types.isSimdVec(at)) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[aExpr],
                                          "'vec.select' values must be SIMD vectors, got '"
                                              + m_out.types.format(at, m_strings) + "'");
                            return kErrorType;
                        }
                        if (m_out.types.simdVecInfo(mt).lanes != m_out.types.simdVecInfo(at).lanes) {
                            m_diags.error("E_SEMA_SIMD_INVALID", m_ast.spans[id],
                                          "'vec.select' mask lane count ("
                                              + std::to_string(m_out.types.simdVecInfo(mt).lanes)
                                              + ") must match value lane count ("
                                              + std::to_string(m_out.types.simdVecInfo(at).lanes) + ")");
                            return kErrorType;
                        }
                        checkAssignable(at, bt, m_ast.spans[bExpr], "'vec.select' argument");
                        setNode(id, at, TargetKind::SimdSelect, at);
                        return at;
                    }
                    if (mname == "store") {
                        return checkSimdStoreCall(id, kErrorType, "vec", s, c);
                    }
                }

                const TypeId primTarget = resolveBuiltinTypeName(qname);
                if (primTarget != kErrorType && m_out.types.isSimdVec(primTarget)) {
                    if (mname == "new" || mname == "splat") {
                        return checkSimdCtorCall(id, primTarget, qname, mname, s, c);
                    }
                    if (mname == "load") {
                        return checkSimdLoadCall(id, primTarget, qname, s, c);
                    }
                    if (mname == "store") {
                        return checkSimdStoreCall(id, primTarget, qname, s, c);
                    }
                }
                if (primTarget != kErrorType && m_out.types.isEndianInt(primTarget)) {
                    const TypeId nativeTy = m_out.types.endianNativeType(primTarget);
                    if (mname == "from") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'" + std::string(qname) + ".from' takes 1 argument");
                            return primTarget;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId srcTy = checkExpr(m_ast.a[arg], nativeTy);
                        checkAssignable(nativeTy, srcTy, m_ast.spans[arg],
                                        "'" + std::string(qname) + ".from' argument");
                        const TypeId res = (srcTy == kNeverType) ? kNeverType : primTarget;
                        setNode(id, res, TargetKind::EndianFrom, primTarget);
                        return res;
                    }
                    if (mname == "to_native") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'" + std::string(qname) + ".to_native' takes 1 argument");
                            return nativeTy;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId srcTy = checkExpr(m_ast.a[arg], primTarget);
                        checkAssignable(primTarget, srcTy, m_ast.spans[arg],
                                        "'" + std::string(qname) + ".to_native' argument");
                        const TypeId res = (srcTy == kNeverType) ? kNeverType : nativeTy;
                        setNode(id, res, TargetKind::EndianToNative, primTarget);
                        return res;
                    }
                }
                if (primTarget != kErrorType
                    && (m_out.types.isNumeric(primTarget) || m_out.types.isBitUInt(primTarget))) {
                    if (mname == "from" || mname == "trunc") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "cast '" + std::string(qname) + "." + std::string(mname)
                                              + "' takes 1 argument");
                            return primTarget;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId argHint =
                            (mname == "from" && m_out.types.isBitUInt(primTarget)) ? primTarget : kErrorType;
                        const TypeId srcTy = checkExpr(m_ast.a[arg], argHint);
                        if (mname == "from" && m_out.types.isEndianInt(srcTy)) {
                            if (m_out.types.endianNativeType(srcTy) != primTarget) {
                                m_diags.error("E_SEMA_INVALID_CAST", m_ast.spans[arg],
                                              "cannot convert endian type '" + m_out.types.format(srcTy, m_strings)
                                                  + "' directly to '" + std::string(qname) + "'");
                            }
                            const TypeId res = (srcTy == kNeverType) ? kNeverType : primTarget;
                            setNode(id, res, TargetKind::EndianToNative, srcTy);
                            return res;
                        }
                        if (srcTy != kErrorType && srcTy != kNeverType && !m_out.types.isNumeric(srcTy)
                            && !m_out.types.isBitUInt(srcTy) && srcTy != kBoolType) {
                            m_diags.error("E_SEMA_INVALID_CAST", m_ast.spans[arg],
                                          "cannot cast '" + m_out.types.format(srcTy, m_strings) + "' to '"
                                              + std::string(qname) + "'");
                        }
                        const TypeId res = (srcTy == kNeverType) ? kNeverType : primTarget;
                        setNode(id, res, (mname == "from") ? TargetKind::BuiltinCastFrom : TargetKind::BuiltinCastTrunc,
                                primTarget);
                        return res;
                    }
                    if ((primTarget == kF32Type && mname == "to_i32_sat")
                        || (primTarget == kF64Type && mname == "to_i64_sat")) {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "saturating cast takes 1 argument");
                            return kErrorType;
                        }
                        const TypeId dst = (primTarget == kF32Type) ? kI32Type : kI64Type;
                        const NodeId arg = listItem(s, 0);
                        const TypeId srcTy = checkExpr(m_ast.a[arg], primTarget);
                        checkAssignable(primTarget, srcTy, m_ast.spans[arg], "saturating float-to-int cast");
                        const TypeId res = (srcTy == kNeverType) ? kNeverType : dst;
                        setNode(id, res, TargetKind::BuiltinCastSat, dst);
                        return res;
                    }
                    if ((primTarget == kF32Type || primTarget == kF64Type)
                        && (mname == "fma" || mname == "min" || mname == "max" || mname == "sqrt")) {
                        const uint32_t wantArity = (mname == "fma") ? 3U : ((mname == "sqrt") ? 1U : 2U);
                        if (c != wantArity) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'" + std::string(qname) + "." + std::string(mname) + "' takes "
                                              + std::to_string(wantArity)
                                              + (wantArity == 1U ? " argument" : " arguments"));
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], primTarget);
                            }
                            return primTarget;
                        }
                        bool diverged = false;
                        for (uint32_t i = 0; i < wantArity; ++i) {
                            const NodeId arg = listItem(s, i);
                            const TypeId at = checkExpr(m_ast.a[arg], primTarget);
                            if (at == kNeverType) {
                                diverged = true;
                            }
                            checkAssignable(primTarget, at, m_ast.spans[arg],
                                            "'" + std::string(qname) + "." + std::string(mname) + "' argument");
                        }
                        const TargetKind ftk = (mname == "fma") ? TargetKind::FloatFma
                            : (mname == "min")                  ? TargetKind::FloatMin
                            : (mname == "max")                  ? TargetKind::FloatMax
                                                                : TargetKind::FloatSqrt;
                        const TypeId res = diverged ? kNeverType : primTarget;
                        setNode(id, res, ftk, primTarget);
                        return res;
                    }
                }

                if (qname == "Sys") {
                    if (m_inKernel) {
                        m_diags.error("E_SEMA_KERNEL_UNSUPPORTED_CALL", m_ast.spans[id],
                                      "'Sys." + std::string(mname) + "' is not allowed inside @kernel");
                    }
                    (void)checkSysIntrinsicAccess(m_curMod, m_ast.spans[id], "'Sys." + std::string(mname) + "'");
                    m_out.usesSyscall = true;
                    for (uint32_t i = 0; i < c; ++i) {
                        const NodeId arg = listItem(s, i);
                        if ((m_ast.flags[arg] & kFlagInout) != 0) {
                            m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[arg],
                                          "'Sys." + std::string(mname) + "' argument cannot be 'inout'");
                        }
                    }
                    if (mname.size() == 8 && mname.starts_with("syscall") && mname[7] >= '0' && mname[7] <= '6') {
                        const uint32_t arity = static_cast<uint32_t>(mname[7] - '0');
                        const uint32_t expectedArgs = arity + 1U;
                        if (c != expectedArgs) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Sys." + std::string(mname) + "' takes " + std::to_string(expectedArgs)
                                              + " arguments");
                            return kI64Type;
                        }
                        bool diverged = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId arg = listItem(s, i);
                            const TypeId at = checkExpr(m_ast.a[arg], kI64Type);
                            if (at == kNeverType) {
                                diverged = true;
                            } else {
                                checkAssignable(kI64Type, at, m_ast.spans[arg], "'Sys." + std::string(mname) + "'");
                            }
                        }
                        const TypeId res = diverged ? kNeverType : kI64Type;
                        setNode(id, res, TargetKind::SysSyscall, arity);
                        return res;
                    }
                    if (mname == "slice_ptr" || mname == "mut_slice_ptr") {
                        const bool needMut = (mname == "mut_slice_ptr");
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'Sys." + std::string(mname) + "' takes 1 argument");
                            return kI64Type;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId expTy = needMut ? m_out.types.internViewSlice(kU8Type, true) : kStrType;
                        const TypeId at = checkExpr(m_ast.a[arg], expTy);
                        if (at != kErrorType && at != kNeverType) {
                            const bool isStr = (at == kStrType);
                            const bool isU8Slice = (m_out.types.kindOf(at) == TypeKind::ViewSlice
                                                    && m_out.types.viewSliceInfo(at).elem == kU8Type);
                            const bool isMutU8Slice = isU8Slice && m_out.types.viewSliceInfo(at).isMut;
                            if (needMut ? !isMutU8Slice : (!isStr && !isU8Slice)) {
                                m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                              "'Sys." + std::string(mname) + "' expects "
                                                  + std::string(needMut ? "`view mut [u8]`" : "`view [u8]`") + ", got '"
                                                  + m_out.types.format(at, m_strings) + "'");
                            }
                        }
                        const TypeId res = (at == kNeverType) ? kNeverType : kI64Type;
                        setNode(id, res, needMut ? TargetKind::SysMutSlicePtr : TargetKind::SysSlicePtr, 0);
                        return res;
                    }
                    if (mname == "cstr_ptr") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'Sys.cstr_ptr' takes 1 argument");
                            return kI64Type;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId at = checkExpr(m_ast.a[arg], kCStrType);
                        if (at != kErrorType && at != kNeverType) {
                            checkAssignable(kCStrType, at, m_ast.spans[arg], "'Sys.cstr_ptr'");
                        }
                        const TypeId res = (at == kNeverType) ? kNeverType : kI64Type;
                        setNode(id, res, TargetKind::SysCStrPtr, 0);
                        return res;
                    }
                    m_diags.error("E_SEMA_UNKNOWN_METHOD", m_ast.spans[id],
                                  "unknown Sys intrinsic 'Sys." + std::string(mname) + "'");
                    return kErrorType;
                }

                if (qname == "CPtr" && mname == "is_null") {
                    (void)checkFfiAccess(m_curMod, m_ast.spans[id], "'CPtr.is_null'");
                    if (c != 1) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id], "'CPtr.is_null' takes 1 argument");
                        return kBoolType;
                    }
                    const NodeId arg = listItem(s, 0);
                    const TypeId at = checkExpr(m_ast.a[arg], kErrorType);
                    if (at != kErrorType && at != kNeverType && m_out.types.kindOf(at) != TypeKind::CPtr) {
                        m_diags.error("E_SEMA_TYPE_MISMATCH", m_ast.spans[arg],
                                      "'CPtr.is_null' expects a `CPtr[T]` argument, got '"
                                          + m_out.types.format(at, m_strings) + "'");
                    }
                    const TypeId res = (at == kNeverType) ? kNeverType : kBoolType;
                    setNode(id, res, TargetKind::CPtrIsNull, 0);
                    return res;
                }

                if (qname == "ErrorTrace" && (mname == "len" || mname == "print")) {
                    if (c != 1) {
                        m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                      "'ErrorTrace." + std::string(mname) + "' takes 1 argument");
                        return (mname == "len") ? kUSizeType : kUnitType;
                    }
                    const NodeId arg = listItem(s, 0);
                    const TypeId at = checkExpr(m_ast.a[arg], kErrorTraceType);
                    checkAssignable(kErrorTraceType, at, m_ast.spans[arg], "'ErrorTrace." + std::string(mname) + "'");
                    const TypeId res = (at == kNeverType) ? kNeverType : ((mname == "len") ? kUSizeType : kUnitType);
                    setNode(id, res,
                            (mname == "len") ? TargetKind::BuiltinErrorTraceLen : TargetKind::BuiltinErrorTracePrint,
                            0);
                    return res;
                }

                if (const CapId bc = lookupBuiltinCap(qname); bc != kInvalidCap) {
                    return checkCapMethodCall(id, bc, mname, s, c, allowFallible);
                }

                if (const auto cit = curMod().capByName.find(qsym); cit != curMod().capByName.end()) {
                    return checkCapMethodCall(id, cit->second, mname, s, c, allowFallible);
                }

                // Imported module function call: `alias.fn(...)`
                if (const auto ait = curMod().importAliasToModId.find(qsym); ait != curMod().importAliasToModId.end()) {
                    const uint32_t targetModId = ait->second;
                    const auto& targetEnv = m_modules[targetModId];
                    setNode(qual, kUnitType, TargetKind::ModuleAlias, targetModId);
                    if (const auto fit = targetEnv.fnByName.find(member); fit != targetEnv.fnByName.end()) {
                        const uint32_t fnIdx = fit->second;
                        if (m_out.fns[fnIdx].isKernel) {
                            m_diags.error("E_SEMA_KERNEL_DIRECT_CALL", m_ast.spans[callee],
                                          "cannot call '@kernel' function '" + std::string(mname) + "' directly",
                                          "invoke kernels through Kernel.dispatch_cpu or inspect SPIR-V via "
                                          "Kernel.spirv");
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                            }
                            return kErrorType;
                        }
                        const bool isPub = m_out.fns[fnIdx].isPub;
                        const bool hasBody = m_out.fns[fnIdx].hasBody;
                        const bool isExternC = m_out.fns[fnIdx].isExternC;
                        const TypeId retTy = m_out.fns[fnIdx].returnType;
                        const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
                        const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
                        const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
                        const TypeId errTy = m_out.fns[fnIdx].errorType;
                        if (m_inKernel) {
                            if (isExternC || m_out.fns[fnIdx].isCppBridge) {
                                m_diags.error("E_SEMA_KERNEL_UNSUPPORTED", m_ast.spans[callee],
                                              "cannot call extern function '" + std::string(mname)
                                                  + "' inside '@kernel'");
                            }
                            if (!needsCaps.empty()) {
                                m_diags.error("E_SEMA_KERNEL_CAP", m_ast.spans[id],
                                              "cannot call capability-requiring function '" + std::string(mname)
                                                  + "' inside '@kernel'");
                            }
                            if (!failTypes.empty()) {
                                m_diags.error("E_SEMA_KERNEL_FAILS", m_ast.spans[id],
                                              "cannot call fallible function '" + std::string(mname)
                                                  + "' inside '@kernel'");
                            }
                        }
                        if (targetModId != m_curMod && !isPub) {
                            m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[callee],
                                          "function '" + std::string(mname) + "' in module '" + targetEnv.pathStr
                                              + "' is private",
                                          "mark the declaration `pub` to export it");
                        }
                        if (!hasBody && !isExternC) {
                            m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[callee],
                                          "function '" + std::string(mname) + "' has no body");
                        }
                        checkNeedsSatisfied(needsCaps, m_ast.spans[id], mname);
                        if (!failTypes.empty()) {
                            if (!allowFallible) {
                                m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[id],
                                              "call to fallible function '" + std::string(mname)
                                                  + "' must be handled with `?` or `catch`");
                            }
                            m_out.fallibleErrTypes[id] = errTy;
                        }
                        setNode(callee, retTy, TargetKind::Fn, fnIdx);
                        const bool calleeNeedsScratch =
                            std::find(needsCaps.begin(), needsCaps.end(), kCapScratch) != needsCaps.end();
                        const bool argDiverged =
                            checkCallArguments(id, params, s, c, nullptr, nullptr, calleeNeedsScratch,
                                               /*returnsView=*/containsAnyView(retTy));
                        const TypeId res = argDiverged ? kNeverType : retTy;
                        setNode(id, res, TargetKind::Fn, fnIdx);
                        propagateCallResultBorrowsAndScratch(id, res, s, c, calleeNeedsScratch);
                        return res;
                    }
                    if (const auto gfit = targetEnv.genericFns.find(member); gfit != targetEnv.genericFns.end()) {
                        return checkGenericFnCall(id, callee, gfit->second, s, c, expected, /*hasExplicitArgs=*/false,
                                                  0, 0, allowFallible);
                    }
                    if (targetEnv.variadicCFns.contains(member)) {
                        m_diags.error("E_SEMA_FFI_VARIADIC", m_ast.spans[callee],
                                      "cannot call variadic C function '" + std::string(mname) + "' directly",
                                      "wrap '" + std::string(mname) + "' in a fixed-arity `overlay c` function");
                        for (uint32_t i = 0; i < c; ++i) {
                            (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                        }
                        return kErrorType;
                    }
                    m_diags.error("E_SEMA_UNKNOWN_FN", m_ast.spans[callee],
                                  "module '" + targetEnv.pathStr + "' has no function '" + std::string(mname) + "'");
                    for (uint32_t i = 0; i < c; ++i) {
                        (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                    }
                    return kErrorType;
                }

                if (const auto tit = curMod().typeByName.find(qsym); tit != curMod().typeByName.end()) {
                    const TypeId nt = tit->second;
                    setNode(qual, nt, TargetKind::TypeName, nt);
                    if (m_out.types.kindOf(nt) == TypeKind::Table && mname == "new") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "'" + std::string(qname) + ".new' takes 1 capacity argument");
                            return nt;
                        }
                        const NodeId capArg = listItem(s, 0);
                        const TypeId ct = checkExpr(m_ast.a[capArg], kUSizeType);
                        checkAssignable(kUSizeType, ct, m_ast.spans[capArg], "table initial capacity");
                        const TypeId res = (ct == kNeverType) ? kNeverType : nt;
                        setNode(id, res, TargetKind::TableNew, nt);
                        return res;
                    }
                    if (m_out.types.kindOf(nt) == TypeKind::Struct && m_out.types.structInfo(nt).isLinear
                        && mname == "unpack") {
                        return checkLinearUnpackCall(id, nt, s, c);
                    }
                    if (m_out.types.kindOf(nt) == TypeKind::Enum) {
                        return checkEnumVariantCall(id, nt, member, s, c);
                    }
                    if (m_out.types.kindOf(nt) == TypeKind::Distinct) {
                        return checkDistinctCall(id, nt, mname, s, c);
                    }
                    if (m_out.types.kindOf(nt) == TypeKind::SimdVec) {
                        if (mname == "new" || mname == "splat") {
                            return checkSimdCtorCall(id, nt, qname, mname, s, c);
                        }
                        if (mname == "load") {
                            return checkSimdLoadCall(id, nt, qname, s, c);
                        }
                        if (mname == "store") {
                            return checkSimdStoreCall(id, nt, qname, s, c);
                        }
                    }
                }
            } else if (qual != kInvalidNode && m_ast.kinds[qual] == NodeKind::FieldExpr) {
                // Imported type/capability constructor or method call:
                // `alias.Cap.method(...)`, `alias.Table.new(cap)`, `alias.Enum.Variant(...)`,
                // `alias.Distinct.new/raw(...)`, `alias.LinStruct.unpack(...)`
                const NodeId modNode = m_ast.a[qual];
                if (modNode != kInvalidNode && m_ast.kinds[modNode] == NodeKind::IdentExpr) {
                    if (const auto ait = curMod().importAliasToModId.find(m_ast.names[modNode]);
                        ait != curMod().importAliasToModId.end()) {
                        setNode(modNode, kUnitType, TargetKind::ModuleAlias, ait->second);
                        const std::string_view tname = m_strings.view(m_ast.names[qual]);
                        const auto& targetEnv = m_modules[ait->second];
                        if (const auto csit = targetEnv.capSymByStr.find(tname); csit != targetEnv.capSymByStr.end()) {
                            if (ait->second != m_curMod && !targetEnv.capIsPub.at(csit->second)) {
                                m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[qual],
                                              "capability '" + std::string(tname) + "' in module '" + targetEnv.pathStr
                                                  + "' is private",
                                              "mark the declaration `pub` to export it");
                            }
                            return checkCapMethodCall(id, targetEnv.capByName.at(csit->second), mname, s, c,
                                                      allowFallible);
                        }
                        const TypeId nt = lookupImportedType(ait->second, tname, m_ast.spans[qual]);
                        setNode(qual, nt, TargetKind::TypeName, nt);
                        if (nt == kErrorType) {
                            for (uint32_t i = 0; i < c; ++i) {
                                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                            }
                            return kErrorType;
                        }
                        if (m_out.types.kindOf(nt) == TypeKind::Table && mname == "new") {
                            if (c != 1) {
                                m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                              "'" + std::string(tname) + ".new' takes 1 capacity argument");
                                return nt;
                            }
                            const NodeId capArg = listItem(s, 0);
                            const TypeId ct = checkExpr(m_ast.a[capArg], kUSizeType);
                            checkAssignable(kUSizeType, ct, m_ast.spans[capArg], "table initial capacity");
                            const TypeId res = (ct == kNeverType) ? kNeverType : nt;
                            setNode(id, res, TargetKind::TableNew, nt);
                            return res;
                        }
                        if (m_out.types.kindOf(nt) == TypeKind::Struct && m_out.types.structInfo(nt).isLinear
                            && mname == "unpack") {
                            return checkLinearUnpackCall(id, nt, s, c);
                        }
                        if (m_out.types.kindOf(nt) == TypeKind::Enum) {
                            return checkEnumVariantCall(id, nt, member, s, c);
                        }
                        if (m_out.types.kindOf(nt) == TypeKind::Distinct) {
                            return checkDistinctCall(id, nt, mname, s, c);
                        }
                        if (m_out.types.kindOf(nt) == TypeKind::SimdVec) {
                            if (mname == "new" || mname == "splat") {
                                return checkSimdCtorCall(id, nt, tname, mname, s, c);
                            }
                            if (mname == "load") {
                                return checkSimdLoadCall(id, nt, tname, s, c);
                            }
                            if (mname == "store") {
                                return checkSimdStoreCall(id, nt, tname, s, c);
                            }
                        }
                    }
                }
            } else if (qual != kInvalidNode && m_ast.kinds[qual] == NodeKind::GenericApplyExpr) {
                // Generic type constructor call: `Option.[T].Some(x)`, `Maybe.[T].Just(x)`, `mod.Maybe.[T].Just(x)`,
                // `Wrap.[T].new(x)`, `LinBox.[T].unpack(x)`.
                const TypeId nt = resolveGenericTypeApply(qual, /*reportErrors=*/true);
                setNode(qual, nt, TargetKind::TypeName, nt);
                if (nt == kErrorType) {
                    for (uint32_t i = 0; i < c; ++i) {
                        (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                    }
                    return kErrorType;
                }
                if (m_out.types.kindOf(nt) == TypeKind::Option && mname == "Some") {
                    if (c != 1) {
                        m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[id], "'Option.Some' takes 1 argument");
                        return kErrorType;
                    }
                    const TypeId inner = m_out.types.optionInfo(nt).inner;
                    const NodeId val = m_ast.a[listItem(s, 0)];
                    const TypeId vt = checkExpr(val, inner);
                    checkAssignable(inner, vt, m_ast.spans[val], "Option.Some payload");
                    consumeValueIfAffine(val);
                    const TypeId res = (vt == kNeverType) ? kNeverType : nt;
                    setNode(id, res, TargetKind::OptionSome, nt);
                    setNodeClosureDepth(id, nodeClosureDepth(val));
                    appendNodeBorrowOrigins(id, val);
                    mergeNodeScratchRegion(id, nodeScratchRegion(val));
                    return res;
                }
                if (m_out.types.kindOf(nt) == TypeKind::Struct && m_out.types.structInfo(nt).isLinear
                    && mname == "unpack") {
                    return checkLinearUnpackCall(id, nt, s, c);
                }
                if (m_out.types.kindOf(nt) == TypeKind::Enum) {
                    return checkEnumVariantCall(id, nt, member, s, c);
                }
                if (m_out.types.kindOf(nt) == TypeKind::Distinct) {
                    return checkDistinctCall(id, nt, mname, s, c);
                }
                if (m_out.types.kindOf(nt) == TypeKind::SimdVec) {
                    const std::string label = m_out.types.format(nt, m_strings);
                    if (mname == "new" || mname == "splat") {
                        return checkSimdCtorCall(id, nt, label, mname, s, c);
                    }
                    if (mname == "load") {
                        return checkSimdLoadCall(id, nt, label, s, c);
                    }
                    if (mname == "store") {
                        return checkSimdStoreCall(id, nt, label, s, c);
                    }
                }
                if (m_out.types.kindOf(nt) == TypeKind::Atomic && mname == "new") {
                    return checkAtomicNewCall(id, nt, s, c, expected);
                }
                if (m_out.types.kindOf(nt) == TypeKind::WeakLock && mname == "new") {
                    return checkWeakLockNewCall(id, nt, s, c, expected);
                }
                if (m_out.types.kindOf(nt) == TypeKind::Vec) {
                    return checkVecCall(id, nt, mname, s, c, expected);
                }
                if (m_out.types.kindOf(nt) == TypeKind::TempVec) {
                    return checkTempVecCall(id, nt, mname, s, c, expected);
                }
            }
        }

        // 4. Calling a closure value (`f(args)`, `(|| 42)()`, `s.cb(args)`, etc.).
        if (callee != kInvalidNode) {
            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            const TypeId calleeTy = checkExpr(callee, kErrorType);
            auto calleeTracker = std::move(m_callArgTrackers.back());
            m_callArgTrackers.pop_back();
            if (calleeTy == kNeverType) {
                for (uint32_t i = 0; i < c; ++i) {
                    (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
                }
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (m_out.types.kindOf(calleeTy) == TypeKind::FnType) {
                const FnTypeInfo fti = m_out.types.fnTypeInfo(calleeTy);
                std::unordered_set<uint32_t> initMutRoots = std::move(calleeTracker.mutLocals);
                std::unordered_set<uint32_t> initReadRoots = std::move(calleeTracker.locals);
                if (fti.kind == ClosureKind::FnMut) {
                    const PlaceMutInfo pm = inspectPlaceMutability(callee);
                    if (pm.isPlace) {
                        if (!pm.isMut) {
                            if (pm.crossedViewSlice) {
                                m_diags.error("E_SEMA_IMMUTABLE", m_ast.spans[callee],
                                              "cannot call 'fn mut' closure through immutable 'view' slice");
                            } else {
                                m_diags.error("E_SEMA_IMMUTABLE", m_ast.spans[callee],
                                              "cannot call 'fn mut' closure through immutable binding '"
                                                  + std::string(m_strings.view(m_out.locals[pm.rootLocal].name)) + "'",
                                              "declare the closure with `var` or pass it as `inout`");
                            }
                        }
                        if (pm.rootLocal != 0) {
                            checkPinnedBorrowConflict(pm.rootLocal, std::numeric_limits<uint32_t>::max(),
                                                      /*isMut=*/true, m_ast.spans[callee]);
                            initMutRoots.insert(pm.rootLocal);
                            initReadRoots.erase(pm.rootLocal);
                            recordMutatedLocal(pm.rootLocal, m_ast.spans[callee]);
                            recordLambdaCapture(pm.rootLocal, CaptureMode::Inout, m_ast.spans[callee]);
                        }
                    }
                } else if (fti.kind == ClosureKind::ParFnOnce) {
                    const uint32_t onceRoot = rootLocalOf(callee);
                    if (onceRoot != 0) {
                        initMutRoots.insert(onceRoot);
                        initReadRoots.erase(onceRoot);
                    }
                    consumeValueIfAffine(callee);
                }
                checkNeedsSatisfied(fti.needsCaps, m_ast.spans[id], "closure");
                if (fti.errorType != kErrorType) {
                    if (!allowFallible) {
                        m_diags.error("E_SEMA_UNHANDLED_FAIL", m_ast.spans[id],
                                      "call to fallible closure must be handled with `?` or `catch`");
                    }
                    m_out.fallibleErrTypes[id] = fti.errorType;
                }
                std::vector<FnParamInfo> callParams;
                callParams.reserve(fti.paramTypes.size());
                for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                    FnParamInfo pi;
                    pi.type = fti.paramTypes[i];
                    pi.mode = (i < fti.paramModes.size()) ? fti.paramModes[i] : ParamMode::In;
                    callParams.push_back(pi);
                }
                bool closureNeedsScratch =
                    std::find(fti.needsCaps.begin(), fti.needsCaps.end(), kCapScratch) != fti.needsCaps.end();
                if (!closureNeedsScratch && m_out.nodeTargetKinds[callee] == TargetKind::Lambda) {
                    const auto& linfo = m_out.lambdas[m_out.nodeTargets[callee]];
                    closureNeedsScratch = std::find(linfo.capturedCaps.begin(), linfo.capturedCaps.end(), kCapScratch)
                        != linfo.capturedCaps.end();
                }
                if (!closureNeedsScratch && nodeScratchRegion(callee) != 0) {
                    closureNeedsScratch = true;
                }
                const bool argDiverged =
                    checkCallArguments(id, callParams, s, c, &initMutRoots, &initReadRoots, closureNeedsScratch,
                                       /*returnsView=*/containsAnyView(fti.retType));
                const TypeId res = argDiverged ? kNeverType : fti.retType;
                setNode(id, res, TargetKind::ClosureCall, calleeTy);
                propagateCallResultBorrowsAndScratch(id, res, s, c, closureNeedsScratch, callee);
                return res;
            }
            if (calleeTy != kErrorType) {
                m_diags.error("E_SEMA_UNSUPPORTED_CALL", m_ast.spans[id],
                              "cannot call value of non-function type '" + m_out.types.format(calleeTy, m_strings)
                                  + "'");
            }
            for (uint32_t i = 0; i < c; ++i) {
                (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
            }
            return kErrorType;
        }

        m_diags.error("E_SEMA_UNSUPPORTED_CALL", m_ast.spans[id], "unknown or unsupported call target");
        for (uint32_t i = 0; i < c; ++i) {
            (void)checkExpr(m_ast.a[listItem(s, i)], kErrorType);
        }
        return kErrorType;
    }

    TypeId checkEnumVariantCall(NodeId callId, TypeId enumTy, SymId vname, uint32_t argStart, uint32_t argCount)
    {
        const std::string enumName(m_strings.view(m_out.types.enumInfo(enumTy).name));
        uint32_t matchedVariant = std::numeric_limits<uint32_t>::max();
        std::vector<TypeId> payloads;
        {
            const auto& ei = m_out.types.enumInfo(enumTy);
            for (uint32_t i = 0; i < ei.variants.size(); ++i) {
                if (ei.variants[i].name == vname) {
                    matchedVariant = i;
                    payloads = ei.variants[i].payloads;
                    break;
                }
            }
        }
        if (matchedVariant != std::numeric_limits<uint32_t>::max()) {
            if (argCount != payloads.size()) {
                m_diags.error("E_SEMA_VARIANT_ARITY", m_ast.spans[callId],
                              "variant '" + std::string(m_strings.view(vname)) + "' expects "
                                  + std::to_string(payloads.size()) + " arguments, got " + std::to_string(argCount));
            }
            const uint32_t n = std::min(argCount, static_cast<uint32_t>(payloads.size()));
            bool diverged = false;
            const size_t linTempMark = m_liveLinearTempScopes.size();
            for (uint32_t j = 0; j < n; ++j) {
                const NodeId val = m_ast.a[listItem(argStart, j)];
                const TypeId vt = checkExpr(val, payloads[j]);
                if (vt == kNeverType) {
                    diverged = true;
                }
                checkAssignable(payloads[j], vt, m_ast.spans[val], "variant payload");
                appendNodeBorrowOrigins(callId, val);
                mergeNodeScratchRegion(callId, nodeScratchRegion(val));
                consumeValueIfAffine(val);
                if (vt != kNeverType && vt != kErrorType && m_out.types.isLinear(payloads[j])) {
                    m_liveLinearTempScopes.push_back(m_scopes.size());
                }
            }
            m_liveLinearTempScopes.resize(linTempMark);
            const TypeId res = diverged ? kNeverType : enumTy;
            setNode(callId, res, TargetKind::EnumVariant, matchedVariant);
            return res;
        }
        m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[callId],
                      "enum '" + enumName + "' has no variant '" + std::string(m_strings.view(vname)) + "'");
        return kErrorType;
    }

    void checkTempBorrowedInViewReturn(const FnParamInfo& param, NodeId argExpr, TypeId argTy)
    {
        if (argTy == kNeverType || argTy == kErrorType) {
            return;
        }
        if (param.mode == ParamMode::Inout || !isParamPassedByPtr(m_out.types, param.type, param.mode)) {
            return;
        }
        if (!inspectPlaceMutability(argExpr).isPlace && !isConstPlace(argExpr)) {
            m_diags.error("E_SEMA_TEMP_TABLE_SLICE", m_ast.spans[argExpr],
                          "cannot return a view borrowing temporary argument for 'in' parameter '"
                              + std::string(m_strings.view(param.name)) + "'",
                          "bind the value to a local variable before passing it");
        }
    }

    bool checkCallArguments(NodeId callId, const std::vector<FnParamInfo>& params, uint32_t argStart, uint32_t argCount,
                            const std::unordered_set<uint32_t>* initialMutRoots = nullptr,
                            const std::unordered_set<uint32_t>* initialReadRoots = nullptr,
                            bool calleeNeedsScratch = false, bool returnsView = false)
    {
        if (argCount != params.size()) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          "expected " + std::to_string(params.size()) + " arguments, got " + std::to_string(argCount));
        }

        std::unordered_set<uint32_t> readRoots;
        std::unordered_set<uint32_t> mutRoots;
        if (initialMutRoots != nullptr) {
            mutRoots = *initialMutRoots;
        }
        if (initialReadRoots != nullptr) {
            readRoots = *initialReadRoots;
        }
        bool anyDiverged = false;

        const uint32_t n = std::min(argCount, static_cast<uint32_t>(params.size()));
        const size_t linTempMark = m_liveLinearTempScopes.size();
        for (uint32_t i = 0; i < n; ++i) {
            const NodeId argNode = listItem(argStart, i);
            const NodeId argExpr = m_ast.a[argNode];
            const bool argInout = (m_ast.flags[argNode] & kFlagInout) != 0;
            const auto& param = params[i];

            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}, {}, {}, false});
            auto mergeExprOrigins = [&](NodeId exprNode, CallArgTracker& tr) {
                if (const auto boIt = m_nodeBorrowOrigins.find(exprNode); boIt != m_nodeBorrowOrigins.end()) {
                    for (const auto& bo : boIt->second) {
                        if (bo.ownerLocalId != 0 && bo.ownerLocalId < tr.outerLocalLimit) {
                            if (bo.isMut) {
                                tr.mutLocals.insert(bo.ownerLocalId);
                            } else {
                                tr.locals.insert(bo.ownerLocalId);
                            }
                        }
                        expandTrackedOrigins(bo.ownerLocalId, bo.isMut, tr);
                    }
                }
            };
            if (param.mode == ParamMode::Inout) {
                if (!argInout) {
                    m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[argNode],
                                  "argument for 'inout' parameter '" + std::string(m_strings.view(param.name))
                                      + "' must be prefixed with `inout`");
                }
                const TypeId at = checkExpr(argExpr, param.type);
                mergeExprOrigins(argExpr, m_callArgTrackers.back());
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                const auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
                m_callArgTrackers.pop_back();
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                if (isPackedFieldProjection(argExpr)) {
                    m_diags.error("E_SEMA_PACKED_BORROW", m_ast.spans[argNode],
                                  "cannot take 'inout' borrow of field inside '@packed' struct");
                } else if (isStridedStd140ArrayField(argExpr)) {
                    m_diags.error("E_SEMA_LAYOUT_INVALID", m_ast.spans[argNode],
                                  "cannot take contiguous 'inout' borrow of strided '@layout(std140)' array");
                }
                const uint32_t lid = checkMutablePlace(argExpr);
                std::unordered_set<uint32_t> lidOriginMutLocals;
                if (lid != 0) {
                    if (mutRoots.contains(lid) || readRoots.contains(lid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting 'inout' borrow of '"
                                          + std::string(m_strings.view(m_out.locals[lid].name)) + "' in the same call");
                    }
                    mutRoots.insert(lid);
                    // If `lid` itself is a borrowed view/slice, mutating it also mutably borrows its owner(s).
                    CallArgTracker lidOrigins{m_out.locals.size(), {}, {}, {}, false};
                    expandTrackedOrigins(lid, /*asMut=*/true, lidOrigins);
                    lidOriginMutLocals = std::move(lidOrigins.mutLocals);
                    for (uint32_t ml : lidOriginMutLocals) {
                        if (ml != lid && !argMutLocals.contains(ml)) {
                            if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                                m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                              "conflicting mutable borrow of '"
                                                  + std::string(m_strings.view(m_out.locals[ml].name))
                                                  + "' in the same call");
                            }
                            mutRoots.insert(ml);
                        }
                    }
                    checkPinnedBorrowConflict(lid, std::numeric_limits<uint32_t>::max(), /*isMut=*/true,
                                              m_ast.spans[argNode]);
                    recordMutatedLocal(lid, m_ast.spans[argNode]);
                    recordLambdaCapture(lid, CaptureMode::Inout, m_ast.spans[argNode]);
                    if (calleeNeedsScratch && lid < m_localScratchRegion.size() && m_localScratchRegion[lid] != 0
                        && m_activeScratchRegion != 0 && m_localScratchRegion[lid] != m_activeScratchRegion
                        && (containsTempArena(param.type) || containsTempArena(at))) {
                        m_diags.error("E_SEMA_SCRATCH_REGION", m_ast.spans[argNode],
                                      "cannot pass outer-region scratch value '"
                                          + std::string(m_strings.view(m_out.locals[lid].name))
                                          + "' as 'inout' to callee requiring 'Scratch' inside an inner 'with Scratch' "
                                            "block");
                    }
                }
                for (uint32_t ml : argMutLocals) {
                    if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable capture or borrow of '"
                                          + std::string(m_strings.view(m_out.locals[ml].name)) + "' in the same call");
                    }
                    mutRoots.insert(ml);
                }
                for (uint32_t other : argLocals) {
                    if (other == lid || argMutLocals.contains(other) || lidOriginMutLocals.contains(other)) {
                        continue;
                    }
                    if (mutRoots.contains(other)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot borrow '" + std::string(m_strings.view(m_out.locals[other].name))
                                          + "' while it is also borrowed 'inout' in the same call");
                    }
                    readRoots.insert(other);
                }
                checkInoutAssignable(param.type, at, m_ast.spans[argExpr], "call argument");
            } else {
                if (argInout) {
                    m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                                  "parameter '" + std::string(m_strings.view(param.name)) + "' is not 'inout'");
                }
                const TypeId at = checkExpr(argExpr, param.type);
                mergeExprOrigins(argExpr, m_callArgTrackers.back());
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                const auto argMutLocals = std::move(m_callArgTrackers.back().mutLocals);
                m_callArgTrackers.pop_back();
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                for (uint32_t ml : argMutLocals) {
                    if (mutRoots.contains(ml) || readRoots.contains(ml)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting mutable capture or borrow of '"
                                          + std::string(m_strings.view(m_out.locals[ml].name)) + "' in the same call");
                    }
                    mutRoots.insert(ml);
                }
                for (uint32_t usedLid : argLocals) {
                    if (argMutLocals.contains(usedLid)) {
                        continue;
                    }
                    if (mutRoots.contains(usedLid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot borrow '" + std::string(m_strings.view(m_out.locals[usedLid].name))
                                          + "' while it is also borrowed 'inout' in the same call");
                    }
                    readRoots.insert(usedLid);
                }
                checkAssignable(param.type, at, m_ast.spans[argExpr], "call argument");
                const bool isInMode = (param.mode == ParamMode::In || param.mode == ParamMode::InBorrow);
                if (isInMode && at != kNeverType && at != kErrorType && m_out.types.isLinear(param.type)) {
                    if (m_ast.kinds[argExpr] == NodeKind::MoveExpr || !inspectPlaceMutability(argExpr).isPlace) {
                        m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[argExpr],
                                      "cannot pass a temporary or moved linear value to borrowed 'in' parameter '"
                                          + std::string(m_strings.view(param.name)) + "'",
                                      "bind the linear value to a variable before borrowing it");
                    }
                }
                const bool borrowByPtr = isInMode && isParamPassedByPtr(m_out.types, param.type, param.mode);
                if ((param.mode == ParamMode::InBorrow || borrowByPtr) && at != kNeverType && at != kErrorType
                    && m_ast.kinds[argExpr] == NodeKind::MoveExpr) {
                    m_diags.error("E_SEMA_MOVE_INTO_IN", m_ast.spans[argExpr],
                                  "cannot 'move' into borrowed 'in' parameter '"
                                      + std::string(m_strings.view(param.name)) + "'",
                                  "pass the value directly without `move`");
                }
                if (returnsView) {
                    checkTempBorrowedInViewReturn(param, argExpr, at);
                }
                if (param.mode == ParamMode::Move
                    || (param.mode != ParamMode::InBorrow && !borrowByPtr && !m_out.types.isPlain(param.type)
                        && !isCopyableView(param.type) && !m_out.types.isLinear(param.type))) {
                    consumeValueIfAffine(argExpr);
                }
                if (param.mode == ParamMode::Move && at != kNeverType && at != kErrorType
                    && m_out.types.isLinear(param.type)) {
                    m_liveLinearTempScopes.push_back(m_scopes.size());
                }
            }
        }
        m_liveLinearTempScopes.resize(linTempMark);
        return anyDiverged;
    }

    TypeId checkMatchExpr(NodeId id, TypeId expected)
    {
        const NodeId scrut = m_ast.c[id];
        const TypeId st = checkExpr(scrut, kErrorType);
        consumeValueIfAffine(scrut);
        if (st == kNeverType) {
            setNode(id, kNeverType);
            return kNeverType;
        }
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];

        bool hasWildcard = false;
        bool sawTrue = false;
        bool sawFalse = false;
        bool sawSome = false;
        bool sawNone = false;
        std::unordered_set<uint32_t> coveredVariants;

        TypeId inferredTy = kNeverType;
        size_t maxArmDepth = 0;
        const std::vector<bool> savedMoved = m_moved;
        const std::vector<BorrowInvalidation> savedInv = m_borrowInvalidated;
        const auto savedOrig = m_localBorrowOrigins;
        const std::vector<uint32_t> savedSreg = m_localScratchRegion;
        const size_t outerLimit = m_out.locals.size();
        bool sawNonDivergingArm = false;
        std::vector<bool> firstNonDivergingMoved;
        std::vector<bool> mergedMoved = savedMoved;
        std::vector<BorrowInvalidation> mergedInv = savedInv;
        auto mergedOrig = savedOrig;
        std::vector<uint32_t> mergedSreg = savedSreg;

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arm = listItem(s, i);
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];

            restoreMovedPrefix(savedMoved);
            restoreBorrowInvalidatedPrefix(savedInv);
            restoreLocalBorrowOriginsPrefix(savedOrig, outerLimit);
            restoreLocalScratchRegionPrefix(savedSreg);
            pushScope();
            const bool unguarded = (guard == kInvalidNode);
            checkMatchPattern(pat, st, unguarded, hasWildcard, sawTrue, sawFalse, sawSome, sawNone, coveredVariants);
            propagatePatternClosureDepth(pat, nodeClosureDepth(scrut));
            if (const auto bit = m_nodeBorrowOrigins.find(scrut); bit != m_nodeBorrowOrigins.end()) {
                propagatePatternBorrowOrigins(pat, bit->second);
            }
            if (const uint32_t sreg = nodeScratchRegion(scrut); sreg != 0) {
                propagatePatternScratchRegion(pat, sreg);
            }
            bool guardDiverged = false;
            if (guard != kInvalidNode) {
                const std::vector<bool> guardBefore = m_moved;
                const TypeId gt = checkExpr(guard, kBoolType);
                checkAssignable(kBoolType, gt, m_ast.spans[guard], "match guard");
                if (gt == kNeverType) {
                    guardDiverged = true;
                }
                for (size_t li = 1; li < guardBefore.size() && li < m_moved.size(); ++li) {
                    if (!guardBefore[li] && m_moved[li]) {
                        m_diags.error("E_SEMA_MOVE_IN_GUARD", m_ast.spans[guard],
                                      "cannot move affine value '" + std::string(m_strings.view(m_out.locals[li].name))
                                          + "' inside a match guard");
                    }
                }
            }
            const TypeId armHint = (inferredTy != kNeverType && inferredTy != kErrorType) ? inferredTy : expected;
            const TypeId bt = checkExpr(body, armHint);
            if (bt != kUnitType && bt != kNeverType) {
                consumeValueIfAffine(body);
            }
            const TypeId effectiveBt = guardDiverged ? kNeverType : bt;
            if (effectiveBt != kNeverType) {
                if (inferredTy == kNeverType || inferredTy == kErrorType) {
                    inferredTy = effectiveBt;
                } else {
                    checkAssignable(inferredTy, effectiveBt, m_ast.spans[body], "match arm");
                }
                if (effectiveBt != kErrorType && containsNonEscapingFn(effectiveBt)) {
                    const size_t armDepth = nodeClosureDepth(body);
                    if (armDepth >= m_scopes.size()) {
                        m_diags.error("E_SEMA_VIEW_ESCAPE", m_ast.spans[body],
                                      "non-escaping closure captures a pattern binding that does not outlive this "
                                      "'match' arm");
                    } else {
                        maxArmDepth = std::max(maxArmDepth, armDepth);
                    }
                }
            }
            popScope(m_ast.spans[body], /*checkNormalExit=*/effectiveBt != kNeverType);
            if (effectiveBt != kNeverType) {
                appendNodeBorrowOrigins(id, body);
                mergeNodeScratchRegion(id, nodeScratchRegion(body));
                if (!sawNonDivergingArm) {
                    firstNonDivergingMoved = m_moved;
                    mergedMoved = m_moved;
                    mergedInv = m_borrowInvalidated;
                    mergedOrig = m_localBorrowOrigins;
                    mergedSreg = m_localScratchRegion;
                    sawNonDivergingArm = true;
                } else {
                    checkLinearBranchAgreement(firstNonDivergingMoved, m_moved, outerLimit, m_ast.spans[arm],
                                               "'match' arms");
                    mergeMovedIntoPrefix(mergedMoved, m_moved);
                    mergeBorrowInvalidatedIntoPrefix(mergedInv, m_borrowInvalidated);
                    mergeLocalBorrowOriginsMap(mergedOrig, m_localBorrowOrigins, outerLimit);
                    mergeLocalScratchRegionIntoPrefix(mergedSreg, m_localScratchRegion);
                }
            }
        }
        restoreMovedPrefix(mergedMoved);
        restoreBorrowInvalidatedPrefix(mergedInv);
        restoreLocalBorrowOriginsPrefix(mergedOrig, outerLimit);
        restoreLocalScratchRegionPrefix(mergedSreg);

        if (!hasWildcard && st != kErrorType) {
            if (st == kBoolType) {
                if (!(sawTrue && sawFalse)) {
                    m_diags.error("E_SEMA_NON_EXHAUSTIVE_MATCH", m_ast.spans[id],
                                  "non-exhaustive 'match' on 'bool' (must cover both true and false)");
                }
            } else if (m_out.types.kindOf(st) == TypeKind::Option) {
                if (!(sawSome && sawNone)) {
                    m_diags.error("E_SEMA_NON_EXHAUSTIVE_MATCH", m_ast.spans[id],
                                  "non-exhaustive 'match' on '" + m_out.types.format(st, m_strings)
                                      + "' (must cover both .Some and .None)");
                }
            } else if (m_out.types.kindOf(st) == TypeKind::Enum) {
                const auto& ei = m_out.types.enumInfo(st);
                if (ei.isOpenExternC) {
                    m_diags.error("E_SEMA_OPEN_ENUM_WILDCARD", m_ast.spans[id],
                                  "non-exhaustive 'match' on open extern(c) enum '"
                                      + std::string(m_strings.view(ei.name)) + "' (add a `_ => ...` wildcard arm)");
                } else if (coveredVariants.size() < ei.variants.size()) {
                    m_diags.error("E_SEMA_NON_EXHAUSTIVE_MATCH", m_ast.spans[id],
                                  "non-exhaustive 'match' on enum '" + std::string(m_strings.view(ei.name)) + "'");
                }
            } else if (m_out.types.kindOf(st) == TypeKind::ErrorUnion) {
                const auto& eu = m_out.types.errorUnionInfo(st);
                if (coveredVariants.size() < eu.variants.size()) {
                    m_diags.error("E_SEMA_NON_EXHAUSTIVE_MATCH", m_ast.spans[id],
                                  "non-exhaustive 'match' on error union '" + m_out.types.format(st, m_strings) + "'");
                }
            } else if (st != kNeverType) {
                m_diags.error("E_SEMA_NON_EXHAUSTIVE_MATCH", m_ast.spans[id],
                              "non-exhaustive 'match' on '" + m_out.types.format(st, m_strings)
                                  + "' (add a `_ => ...` wildcard arm)");
            }
        }

        const TypeId resultTy = (c == 0 || inferredTy == kErrorType) ? kUnitType : inferredTy;
        setNode(id, resultTy);
        setNodeClosureDepth(id, maxArmDepth);
        return resultTy;
    }

    void checkMatchPattern(NodeId pat, TypeId scrutTy, bool unguarded, bool& hasWildcard, bool& sawTrue, bool& sawFalse,
                           bool& sawSome, bool& sawNone, std::unordered_set<uint32_t>& coveredVariants)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (scrutTy != kErrorType && scrutTy != kNeverType && m_out.types.isLinear(scrutTy)) {
                m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[pat],
                              "cannot discard linear value of type '" + m_out.types.format(scrutTy, m_strings)
                                  + "' with wildcard '_'");
            }
            if (unguarded) {
                hasWildcard = true;
            }
            setNode(pat, scrutTy);
            break;
        case NodeKind::PatternLit: {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const std::string_view text = m_strings.view(m_ast.names[pat]);
            const bool isNeg = (m_ast.flags[pat] & kFlagNeg) != 0;
            if (tk == TokenKind::KwTrue) {
                checkAssignable(scrutTy, kBoolType, m_ast.spans[pat], "match pattern");
                if (unguarded)
                    sawTrue = true;
                setNode(pat, kBoolType);
            } else if (tk == TokenKind::KwFalse) {
                checkAssignable(scrutTy, kBoolType, m_ast.spans[pat], "match pattern");
                if (unguarded)
                    sawFalse = true;
                setNode(pat, kBoolType);
            } else if (tk == TokenKind::IntLit) {
                const TypeId suf = parseNumericSuffixType(text, &m_out.types);
                const TypeId litTy = (suf != kErrorType)
                    ? suf
                    : ((m_out.types.isInt(scrutTy) || m_out.types.isBitUInt(scrutTy)) ? scrutTy : kI32Type);
                if (isNeg && (m_out.types.isUnsignedInt(litTy) || m_out.types.isBitUInt(litTy))) {
                    m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                                  "negative literal pattern cannot match unsigned type '"
                                      + m_out.types.format(litTy, m_strings) + "'");
                } else if (!isNeg && m_out.types.isBitUInt(litTy)) {
                    const uint8_t bits = m_out.types.bitUIntBits(litTy);
                    const uint64_t maxVal = (1ULL << bits) - 1ULL;
                    uint64_t mag = 0;
                    if (!parseConstIntMagnitude(text, mag) || mag > maxVal) {
                        m_diags.error("E_SEMA_INT_RANGE", m_ast.spans[pat],
                                      "integer literal '" + std::string(text) + "' is out of range for 'u"
                                          + std::to_string(bits) + "' (0.." + std::to_string(maxVal) + ")");
                    }
                }
                checkAssignable(scrutTy, litTy, m_ast.spans[pat], "match pattern");
                setNode(pat, litTy);
            } else if (tk == TokenKind::FloatLit) {
                const TypeId suf = parseNumericSuffixType(text);
                const TypeId litTy = (suf != kErrorType) ? suf : (m_out.types.isFloat(scrutTy) ? scrutTy : kF64Type);
                checkAssignable(scrutTy, litTy, m_ast.spans[pat], "match pattern");
                setNode(pat, litTy);
            } else if (tk == TokenKind::ByteLit) {
                checkAssignable(scrutTy, kU8Type, m_ast.spans[pat], "match pattern");
                setNode(pat, kU8Type);
            } else if (tk == TokenKind::StringLit) {
                checkAssignable(scrutTy, kStrType, m_ast.spans[pat], "match pattern");
                setNode(pat, kStrType);
            }
            break;
        }
        case NodeKind::PatternDotVariant: {
            const SymId vname = m_ast.names[pat];
            checkVariantPattern(pat, scrutTy, vname, m_ast.a[pat], m_ast.b[pat], unguarded, sawSome, sawNone,
                                coveredVariants);
            break;
        }
        case NodeKind::PatternPath: {
            const SymId sym = m_ast.names[pat];
            const std::string_view text = m_strings.view(sym);
            if (m_out.types.kindOf(scrutTy) == TypeKind::ErrorUnion) {
                TypeId matchErrTy = lookupPrimitiveType(text);
                if (matchErrTy == kErrorType) {
                    if (const size_t qdot = text.find('.'); qdot != std::string_view::npos) {
                        const std::string_view alias = text.substr(0, qdot);
                        const std::string_view tname = text.substr(qdot + 1);
                        if (const auto ait = curMod().importAliasByStr.find(alias);
                            ait != curMod().importAliasByStr.end()) {
                            matchErrTy = lookupImportedType(ait->second, tname, m_ast.spans[pat]);
                        }
                    } else if (const auto sit = curMod().typeSymByStr.find(text); sit != curMod().typeSymByStr.end()) {
                        matchErrTy = curMod().typeByName[sit->second];
                    }
                }
                if (matchErrTy != kErrorType) {
                    const std::vector<TypeId> variants = m_out.types.errorUnionInfo(scrutTy).variants;
                    uint32_t vIdx = std::numeric_limits<uint32_t>::max();
                    for (uint32_t vi = 0; vi < variants.size(); ++vi) {
                        if (variants[vi] == matchErrTy) {
                            vIdx = vi;
                            break;
                        }
                    }
                    if (vIdx == std::numeric_limits<uint32_t>::max()) {
                        m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                                      "error type '" + std::string(text) + "' is not a member of '"
                                          + m_out.types.format(scrutTy, m_strings) + "'");
                        break;
                    }
                    const uint32_t subCount = m_ast.b[pat];
                    if (subCount > 1) {
                        m_diags.error("E_SEMA_PATTERN_ARITY", m_ast.spans[pat],
                                      "error union pattern '" + std::string(text) + "' takes at most 1 binding");
                    } else if (subCount == 1) {
                        bindPattern(listItem(m_ast.a[pat], 0), matchErrTy, false);
                    }
                    if (unguarded) {
                        coveredVariants.insert(vIdx);
                    }
                    setNode(pat, scrutTy, TargetKind::ErrorUnionVariant, vIdx);
                    break;
                }
                if (m_ast.b[pat] > 0 || text.find('.') != std::string_view::npos) {
                    m_diags.error("E_SEMA_UNKNOWN_TYPE", m_ast.spans[pat],
                                  "unknown error type pattern '" + std::string(text) + "'");
                    break;
                }
            }
            const size_t dot = text.rfind('.');
            if (dot != std::string_view::npos) {
                const std::string_view qpart = text.substr(0, dot);
                const std::string_view vpart = text.substr(dot + 1);
                if (m_out.types.kindOf(scrutTy) == TypeKind::Option) {
                    if (qpart != "Option") {
                        m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                                      "pattern '" + std::string(text) + "' does not match '"
                                          + m_out.types.format(scrutTy, m_strings) + "'");
                        break;
                    }
                    checkOptionPattern(pat, scrutTy, vpart, m_ast.a[pat], m_ast.b[pat], unguarded, sawSome, sawNone);
                    break;
                }
                if (m_out.types.kindOf(scrutTy) == TypeKind::Enum) {
                    const auto& ei = m_out.types.enumInfo(scrutTy);
                    TypeId patEnumTy = kErrorType;
                    if (const size_t qdot = qpart.find('.'); qdot != std::string_view::npos) {
                        const std::string_view alias = qpart.substr(0, qdot);
                        const std::string_view ename = qpart.substr(qdot + 1);
                        if (const auto ait = curMod().importAliasByStr.find(alias);
                            ait != curMod().importAliasByStr.end()) {
                            if (const GenericTemplate* tmpl = lookupGenericTypeTemplate(
                                    ait->second, ename, m_ast.spans[pat], /*reportMissing=*/false)) {
                                if (tmpl->declNode == ei.declNode) {
                                    patEnumTy = scrutTy;
                                }
                            } else {
                                patEnumTy = lookupImportedType(ait->second, ename, m_ast.spans[pat]);
                                if (patEnumTy == kErrorType) {
                                    break;
                                }
                            }
                        }
                    } else if (const auto gsit = curMod().genericTypeSymByStr.find(qpart);
                               gsit != curMod().genericTypeSymByStr.end()) {
                        if (curMod().genericTypes.at(gsit->second).declNode == ei.declNode) {
                            patEnumTy = scrutTy;
                        }
                    } else if (const auto sit = curMod().typeSymByStr.find(qpart); sit != curMod().typeSymByStr.end()) {
                        patEnumTy = curMod().typeByName[sit->second];
                    }
                    if (patEnumTy != scrutTy) {
                        m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                                      "pattern '" + std::string(text) + "' does not match enum '"
                                          + std::string(m_strings.view(ei.name)) + "'");
                        break;
                    }
                    SymId vname = kInvalidSym;
                    for (const auto& v : ei.variants) {
                        if (m_strings.view(v.name) == vpart) {
                            vname = v.name;
                            break;
                        }
                    }
                    if (vname != kInvalidSym) {
                        checkVariantPattern(pat, scrutTy, vname, m_ast.a[pat], m_ast.b[pat], unguarded, sawSome,
                                            sawNone, coveredVariants);
                        break;
                    }
                }
                if (scrutTy != kErrorType) {
                    m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[pat],
                                  "unknown variant pattern '" + std::string(text) + "'");
                }
                break;
            }
            if (m_ast.b[pat] > 0) {
                m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[pat],
                              "variant pattern '" + std::string(text) + "(...)' requires a leading '.' or type prefix");
                break;
            }
            if (unguarded) {
                hasWildcard = true;
            }
            const uint32_t lid = addLocal(sym, scrutTy, m_ast.spans[pat], false, false, false);
            setNode(pat, scrutTy, TargetKind::Local, lid);
            break;
        }
        default:
            m_diags.error("E_SEMA_UNSUPPORTED_PATTERN", m_ast.spans[pat], "unsupported match pattern");
            setNode(pat, scrutTy);
            break;
        }
    }

    void checkOptionPattern(NodeId pat, TypeId optTy, std::string_view vname, uint32_t subStart, uint32_t subCount,
                            bool unguarded, bool& sawSome, bool& sawNone)
    {
        if (vname == "None") {
            if (subCount != 0) {
                m_diags.error("E_SEMA_PATTERN_ARITY", m_ast.spans[pat], "'.None' takes no bindings");
            }
            if (unguarded) {
                sawNone = true;
            }
            setNode(pat, optTy, TargetKind::OptionNone, optTy);
            return;
        }
        if (vname == "Some") {
            if (subCount != 1) {
                m_diags.error("E_SEMA_PATTERN_ARITY", m_ast.spans[pat], "'.Some' takes 1 binding");
            } else {
                bindPattern(listItem(subStart, 0), m_out.types.optionInfo(optTy).inner, false);
            }
            if (unguarded) {
                sawSome = true;
            }
            setNode(pat, optTy, TargetKind::OptionSome, optTy);
            return;
        }
        m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[pat], "Option has no variant '" + std::string(vname) + "'");
    }

    void checkVariantPattern(NodeId pat, TypeId scrutTy, SymId vname, uint32_t subStart, uint32_t subCount,
                             bool unguarded, bool& sawSome, bool& sawNone,
                             std::unordered_set<uint32_t>& coveredVariants)
    {
        if (m_out.types.kindOf(scrutTy) == TypeKind::Option) {
            checkOptionPattern(pat, scrutTy, m_strings.view(vname), subStart, subCount, unguarded, sawSome, sawNone);
            return;
        }
        if (m_out.types.kindOf(scrutTy) != TypeKind::Enum) {
            if (scrutTy != kErrorType) {
                m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                              "variant pattern cannot match type '" + m_out.types.format(scrutTy, m_strings) + "'");
            }
            return;
        }
        const auto& ei = m_out.types.enumInfo(scrutTy);
        for (uint32_t i = 0; i < ei.variants.size(); ++i) {
            if (ei.variants[i].name != vname) {
                continue;
            }
            const auto& payloads = ei.variants[i].payloads;
            if (subCount != payloads.size()) {
                m_diags.error("E_SEMA_PATTERN_ARITY", m_ast.spans[pat],
                              "variant '" + std::string(m_strings.view(vname)) + "' has "
                                  + std::to_string(payloads.size()) + " payload fields");
            }
            const uint32_t n = std::min(subCount, static_cast<uint32_t>(payloads.size()));
            for (uint32_t j = 0; j < n; ++j) {
                bindPattern(listItem(subStart, j), payloads[j], false);
            }
            if (unguarded) {
                coveredVariants.insert(i);
            }
            setNode(pat, scrutTy, TargetKind::EnumVariant, i);
            return;
        }
        m_diags.error("E_SEMA_UNKNOWN_VARIANT", m_ast.spans[pat],
                      "enum '" + std::string(m_strings.view(ei.name)) + "' has no variant '"
                          + std::string(m_strings.view(vname)) + "'");
    }

    static void pushUniqueStr(std::vector<std::string>& vec, const std::string& val)
    {
        if (!val.empty() && std::find(vec.begin(), vec.end(), val) == vec.end()) {
            vec.push_back(val);
        }
    }

    static std::string sanitizeCSym(std::string_view s)
    {
        std::string out;
        out.reserve(s.size());
        for (char c : s) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
                out.push_back(c);
            } else {
                out.push_back('_');
            }
        }
        return out;
    }

    void initBuiltinFfiTypes()
    {
        // Built-in `CError` struct (`@flat @repr(C) struct CError { code: i32 }`).
        {
            StructInfo ce;
            ce.name = m_strings.intern("CError");
            ce.isPub = true;
            ce.isFlat = true;
            ce.layoutKind = StructLayoutKind::ReprC;
            ce.fields.push_back(FieldInfo{m_strings.intern("code"), kI32Type, false});
            m_out.cErrorType = m_out.types.addStruct(std::move(ce));
        }
        // Built-in `CppError` struct (`code: i32, msg: [u8; 256], len: u16`, Plain, Send, Share, ZeroValid).
        {
            StructInfo cppe;
            cppe.name = m_strings.intern("CppError");
            cppe.isPub = true;
            cppe.isFlat = true;
            cppe.layoutKind = StructLayoutKind::ReprC;
            const TypeId msgArr = m_out.types.internArray(kU8Type, 256);
            cppe.fields.push_back(FieldInfo{m_strings.intern("code"), kI32Type, false});
            cppe.fields.push_back(FieldInfo{m_strings.intern("msg"), msgArr, false});
            cppe.fields.push_back(FieldInfo{m_strings.intern("len"), kU16Type, false});
            m_out.cppErrorType = m_out.types.addStruct(std::move(cppe));
        }
    }

    TypeId resolveCTypeRef(const CTypeRef& tr, const ImportedHeaderRef& hdr, bool isParam)
    {
        if (tr.isStdStringView) {
            return m_out.types.internViewSlice(kU8Type, false);
        }
        if (tr.isStdSpan) {
            CTypeRef elemRef = tr;
            elemRef.isStdSpan = false;
            elemRef.pointerDepth = 0;
            elemRef.isConst = false;
            const TypeId elemTy = resolveCTypeRef(elemRef, hdr, false);
            return (elemTy == kErrorType) ? kErrorType : m_out.types.internViewSlice(elemTy, !tr.isSpanConst);
        }

        // `const char*` parameter maps cleanly to `CStr`.
        if (isParam && tr.kind == CTypeRef::Kind::I8 && tr.pointerDepth == 1 && tr.isConst && !tr.isArray
            && tr.isPlainChar) {
            return kCStrType;
        }

        TypeId base = kErrorType;
        switch (tr.kind) {
        case CTypeRef::Kind::Void:
            base = kUnitType;
            break;
        case CTypeRef::Kind::Bool:
            base = kBoolType;
            break;
        case CTypeRef::Kind::I8:
            base = kI8Type;
            break;
        case CTypeRef::Kind::I16:
            base = kI16Type;
            break;
        case CTypeRef::Kind::I32:
            base = kI32Type;
            break;
        case CTypeRef::Kind::I64:
            base = kI64Type;
            break;
        case CTypeRef::Kind::ISize:
            base = kISizeType;
            break;
        case CTypeRef::Kind::U8:
            base = kU8Type;
            break;
        case CTypeRef::Kind::U16:
            base = kU16Type;
            break;
        case CTypeRef::Kind::U32:
            base = kU32Type;
            break;
        case CTypeRef::Kind::U64:
            base = kU64Type;
            break;
        case CTypeRef::Kind::USize:
            base = kUSizeType;
            break;
        case CTypeRef::Kind::F32:
            base = kF32Type;
            break;
        case CTypeRef::Kind::F64:
            base = kF64Type;
            break;
        case CTypeRef::Kind::Named: {
            if (const auto it = hdr.typeByCName.find(tr.name); it != hdr.typeByCName.end()) {
                base = it->second;
            } else {
                const size_t col = tr.name.rfind("::");
                if (col != std::string::npos) {
                    const std::string unqual = tr.name.substr(col + 2);
                    if (const auto uit = hdr.typeByCName.find(unqual); uit != hdr.typeByCName.end()) {
                        base = uit->second;
                    }
                }
            }
            if (base == kErrorType) {
                if (tr.pointerDepth > 0) {
                    base = kUnitType; // Unknown opaque C/C++ type decays to opaque void only behind a pointer.
                } else {
                    return kErrorType;
                }
            }
            break;
        }
        }

        if (tr.isArray && tr.arrayLen > 0) {
            base = m_out.types.internArray(base, tr.arrayLen);
        }
        if (tr.pointerDepth > 0) {
            TypeId cur = base;
            for (uint8_t d = 0; d < tr.pointerDepth; ++d) {
                const bool isMut = (d == 0) ? !tr.isConst : true;
                cur = m_out.types.internCPtr(cur, isMut);
            }
            return cur;
        }
        return base;
    }

    ImportedHeaderRef* importHeaderIntoModule(uint32_t modId, const LoadedModule& lm, bool isCpp,
                                              const std::string& headerName, SymId aliasSym, Span span)
    {
        if (!isSafeHeaderIncludePath(headerName)) {
            m_diags.error("E_SEMA_CIMPORT_INVALID", span, "unsafe header path '" + headerName + "'");
            return nullptr;
        }
        const auto key = std::make_tuple(modId, isCpp, headerName);
        if (const auto existing = m_importedHeaders.find(key); existing != m_importedHeaders.end()) {
            if (aliasSym != kInvalidSym) {
                m_modules[modId].importAliasToModId[aliasSym] = existing->second.synModId;
                m_modules[modId].importAliasByStr[m_strings.view(aliasSym)] = existing->second.synModId;
            }
            return &existing->second;
        }

        CIndexRequest req;
        req.lang = isCpp ? CIndexLang::Cpp : CIndexLang::C;
        req.headerName = headerName;
        if (!lm.packageRoot.empty()) {
            req.cacheDir = resolveProjectCacheDir(lm.packageRoot) / "cidx";
        } else if (!lm.filePath.empty()) {
            req.cacheDir = resolveProjectCacheDir(lm.filePath.parent_path()) / "cidx";
        }

        auto addIncDir = [&](const std::filesystem::path& p, bool checkUnderRoot) {
            if (p.empty()) {
                return;
            }
            std::error_code ec;
            const auto canon = std::filesystem::weakly_canonical(p, ec);
            const std::filesystem::path resolved = ec ? p : canon;
            if (checkUnderRoot && !lm.packageRoot.empty() && !isPathUnderDir(resolved, lm.packageRoot)) {
                m_diags.error("E_SEMA_FFI_INVALID", span,
                              "FFI include_dir '" + p.string() + "' escapes package root '" + lm.packageRoot.string()
                                  + "'");
                return;
            }
            if (std::find(req.includeDirs.begin(), req.includeDirs.end(), resolved) == req.includeDirs.end()) {
                req.includeDirs.push_back(resolved);
            }
        };

        auto addManifestIncDir = [&](const std::string& d) {
            if (!isSafeRelativePath(d)) {
                m_diags.error("E_SEMA_FFI_INVALID", span,
                              "FFI include_dir '" + d + "' must be a safe relative path within the package");
                return;
            }
            const std::filesystem::path dp(d);
            addIncDir(lm.packageRoot.empty() ? dp : (lm.packageRoot / dp), /*checkUnderRoot=*/true);
        };

        std::vector<std::string> linkLibs;
        if (!isCpp) {
            const CHeaderEntry* matched = nullptr;
            for (const auto& e : lm.cHeaders) {
                if (e.header == headerName && !e.module.empty()
                    && (matchModuleGlob(e.module, lm.pathStr) || matchModuleGlob(e.module, lm.packageLocalPath))) {
                    matched = &e;
                    break;
                }
            }
            if (!matched) {
                for (const auto& e : lm.cHeaders) {
                    if (e.module.empty() && e.header == headerName) {
                        matched = &e;
                        break;
                    }
                }
            }
            if (matched) {
                for (const auto& d : matched->includeDirs) {
                    addManifestIncDir(d);
                }
                req.defines = matched->defines;
                req.pkgConfig = matched->pkgConfig;
                linkLibs = matched->linkLibs;
            }
            // Also include any `[[c_sources]]` include dirs for this module.
            for (const auto& cs : lm.cSources) {
                if (cs.module.empty() || matchModuleGlob(cs.module, lm.pathStr)
                    || matchModuleGlob(cs.module, lm.packageLocalPath)) {
                    for (const auto& d : cs.includeDirs) {
                        addManifestIncDir(d);
                    }
                }
            }
        } else {
            const CppHeaderEntry* matched = nullptr;
            for (const auto& e : lm.cppHeaders) {
                if (e.header == headerName && !e.module.empty()
                    && (matchModuleGlob(e.module, lm.pathStr) || matchModuleGlob(e.module, lm.packageLocalPath))) {
                    matched = &e;
                    break;
                }
            }
            if (!matched) {
                for (const auto& e : lm.cppHeaders) {
                    if (e.module.empty() && e.header == headerName) {
                        matched = &e;
                        break;
                    }
                }
            }
            if (matched) {
                if (!matched->std.empty()) {
                    req.cppStd = matched->std;
                    m_out.cppStd = matched->std;
                }
                for (const auto& d : matched->includeDirs) {
                    addManifestIncDir(d);
                }
                req.defines = matched->defines;
                linkLibs = matched->linkLibs;
            }
        }

        if (!lm.filePath.empty()) {
            addIncDir(lm.filePath.parent_path(), /*checkUnderRoot=*/false);
        }
        if (!lm.packageRoot.empty()) {
            addIncDir(lm.packageRoot, /*checkUnderRoot=*/false);
        }

        if (!req.pkgConfig.empty()) {
            PkgConfigFlags pkgFlags;
            std::string pkgErr;
            if (!resolvePkgConfigFlags(req.pkgConfig, pkgFlags, pkgErr)) {
                m_diags.error("E_SEMA_PKG_CONFIG", span, pkgErr);
            } else {
                for (const auto& d : pkgFlags.includeDirs) {
                    pushUniqueStr(m_out.cIncludeDirs, d);
                }
                for (const auto& def : pkgFlags.defines) {
                    pushUniqueStr(m_out.cDefines, def);
                }
                for (const auto& lib : pkgFlags.linkLibs) {
                    pushUniqueStr(m_out.externLinkLibs, lib);
                }
                for (const auto& ldir : pkgFlags.libDirs) {
                    pushUniqueStr(m_out.pkgConfigLibDirs, ldir);
                }
                for (const auto& fl : pkgFlags.extraCflags) {
                    pushUniqueStr(m_out.extraCflags, fl);
                }
            }
        }

        CIndex cidx;
        std::string idxErr;
        if (!indexHeader(req, cidx, idxErr)) {
            m_diags.error("E_SEMA_CIMPORT_INDEX", span, idxErr);
            return nullptr;
        }
        if (!cidx.cacheFilePath.empty()) {
            m_out.cidxCachePaths.push_back(cidx.cacheFilePath);
            if (cidx.loadedFromCache) {
                ++m_out.cidxCacheHits;
            }
        }

        // Propagate header include paths, defines and link libraries to build driver metadata.
        const std::string resolvedHdrPath = cidx.resolvedHeaderPath.empty() ? headerName : cidx.resolvedHeaderPath;
        if (!isSafeHeaderIncludePath(resolvedHdrPath)) {
            m_diags.error("E_SEMA_CIMPORT_INVALID", span, "unsafe resolved header path '" + resolvedHdrPath + "'");
            return nullptr;
        }
        if (!isCpp) {
            pushUniqueStr(m_out.cIncludeHeaders, resolvedHdrPath);
            for (const auto& d : req.includeDirs) {
                pushUniqueStr(m_out.cIncludeDirs, d.string());
            }
            for (const auto& def : req.defines) {
                pushUniqueStr(m_out.cDefines, def);
            }
            for (const auto& lib : linkLibs) {
                pushUniqueStr(m_out.externLinkLibs, lib);
            }
        } else {
            pushUniqueStr(m_cppImportHeaders, resolvedHdrPath);
            for (const auto& d : req.includeDirs) {
                pushUniqueStr(m_out.cppIncludeDirs, d.string());
            }
            for (const auto& def : req.defines) {
                pushUniqueStr(m_out.cppDefines, def);
            }
            for (const auto& lib : linkLibs) {
                pushUniqueStr(m_out.cppLinkLibs, lib);
            }
        }

        const uint32_t synModId = static_cast<uint32_t>(m_modules.size());
        m_modules.emplace_back();
        m_modules[synModId].id = synModId;
        m_modules[synModId].pathStr = (isCpp ? "cppimport:" : "cimport:") + headerName;
        m_modules[synModId].isSyntheticFfi = true;
        if (aliasSym != kInvalidSym) {
            m_modules[modId].importAliasToModId[aliasSym] = synModId;
            m_modules[modId].importAliasByStr[m_strings.view(aliasSym)] = synModId;
        }

        auto [it, _] = m_importedHeaders.emplace(key, ImportedHeaderRef{});
        ImportedHeaderRef& hdr = it->second;
        hdr.synModId = synModId;
        hdr.isCpp = isCpp;
        hdr.index = std::move(cidx);

        // 1. Register enums (`isOpenExternC = true`).
        for (const auto& ce : hdr.index.enums) {
            if (ce.name.empty()) {
                continue;
            }
            EnumInfo ei;
            ei.name = m_strings.intern(ce.name);
            ei.moduleId = synModId;
            ei.isPub = true;
            ei.isFlat = true;
            ei.isOpenExternC = true;
            if (!isCpp) {
                ei.externCName = ce.isTypedef ? ce.name : ("enum " + ce.name);
            }
            for (const auto& ev : ce.values) {
                VariantInfo vi;
                vi.name = m_strings.intern(ev.name);
                vi.value = ev.value;
                vi.hasExplicitValue = true;
                ei.variants.push_back(std::move(vi));
            }
            const TypeId tid = m_out.types.addEnum(std::move(ei));
            const SymId eSym = m_strings.intern(ce.name);
            registerModuleType(synModId, eSym, tid, true);
            hdr.typeByCName[ce.name] = tid;
            if (isCpp) {
                hdr.cppEnumFullName[tid] = ce.cppNamespace.empty() ? ce.name : (ce.cppNamespace + "::" + ce.name);
            }

            // Also expose C enum constants at module level (`c.MY_OK`).
            if (!isCpp || !ce.isScopedCpp) {
                for (const auto& ev : ce.values) {
                    const SymId vSym = m_strings.intern(ev.name);
                    if (m_modules[synModId].constByName.contains(vSym)) {
                        continue;
                    }
                    ConstDeclInfo cdi;
                    cdi.name = vSym;
                    cdi.moduleId = synModId;
                    cdi.type = tid;
                    cdi.isPub = true;
                    cdi.isSynthetic = true;
                    cdi.foldedValue.kind = ConstValue::Kind::Signed;
                    cdi.foldedValue.signedVal = ev.value;
                    const uint32_t cid = static_cast<uint32_t>(m_out.consts.size());
                    m_out.consts.push_back(std::move(cdi));
                    m_modules[synModId].constByName[vSym] = cid;
                    hdr.constByCName[ev.name] = cid;
                }
            }
        }

        // 2a. Pre-register records so pointer/value cross-references resolve.
        std::vector<std::pair<size_t, TypeId>> recTypes;
        for (size_t ri = 0; ri < hdr.index.records.size(); ++ri) {
            const auto& cr = hdr.index.records[ri];
            if (cr.name.empty()) {
                continue;
            }
            StructInfo si;
            si.name = m_strings.intern(cr.name);
            si.moduleId = synModId;
            si.isPub = true;
            si.layoutKind = StructLayoutKind::ReprC;
            if (!isCpp) {
                si.isExternC = true;
                si.isOpaque = cr.isOpaque;
                si.isUnion = cr.isUnion;
                si.externCName = cr.isTypedef ? cr.name : ((cr.isUnion ? "union " : "struct ") + cr.name);
            } else {
                const std::string qualCpp = cr.cppNamespace.empty() ? cr.name : (cr.cppNamespace + "::" + cr.name);
                si.cppFullName = qualCpp;
                if (cr.isTrivialByValue) {
                    si.isCppByValue = true;
                    si.isFlat = true;
                } else {
                    si.isCppOpaque = true;
                    si.isOpaque = true;
                    si.isThreadConfined = true;
                }
            }
            const TypeId tid = m_out.types.addStruct(std::move(si));
            if (isCpp) {
                if (cr.isTrivialByValue) {
                    m_cppByValueTypes.push_back(tid);
                } else {
                    m_out.types.structInfo(tid).cppDestroySymbol =
                        "stria_cpp_dtor_" + sanitizeCSym(cr.name) + "_" + std::to_string(tid);
                    m_cppOpaqueTypes.push_back(tid);
                }
            }
            const SymId rSym = m_strings.intern(cr.name);
            registerModuleType(synModId, rSym, tid, true);
            hdr.typeByCName[cr.name] = tid;
            recTypes.emplace_back(ri, tid);
        }

        // 2b. Populate record fields for non-opaque C structs and trivially-copyable C++ structs.
        for (const auto& [ri, tid] : recTypes) {
            const auto& cr = hdr.index.records[ri];
            if (cr.isOpaque || (isCpp && !cr.isTrivialByValue)) {
                continue;
            }
            bool allFlat = !cr.isUnion;
            bool fieldErr = false;
            for (const auto& cf : cr.fields) {
                const TypeId fty = resolveCTypeRef(cf.type, hdr, false);
                if (fty == kErrorType) {
                    fieldErr = true;
                    break;
                }
                const SymId fSym = m_strings.intern(cf.name);
                m_out.types.structInfo(tid).fields.push_back(FieldInfo{fSym, fty, false});
                if (!m_out.types.isFlat(fty)) {
                    allFlat = false;
                }
            }
            if (fieldErr) {
                auto& si = m_out.types.structInfo(tid);
                si.fields.clear();
                si.isOpaque = true;
                si.isFlat = false;
            } else {
                m_out.types.structInfo(tid).isFlat = allFlat;
            }
        }

        // 3. Register typedefs.
        for (const auto& td : hdr.index.typedefs) {
            if (td.name.empty() || hdr.typeByCName.contains(td.name)) {
                continue;
            }
            const TypeId targetTy = resolveCTypeRef(td.target, hdr, false);
            if (targetTy == kErrorType) {
                continue;
            }
            const SymId tSym = m_strings.intern(td.name);
            registerModuleType(synModId, tSym, targetTy, true);
            hdr.typeByCName[td.name] = targetTy;
        }

        // 4. Register `#define` macro constants.
        for (const auto& mc : hdr.index.macros) {
            if (mc.name.empty()) {
                continue;
            }
            const SymId mSym = m_strings.intern(mc.name);
            if (m_modules[synModId].constByName.contains(mSym)) {
                continue;
            }
            ConstDeclInfo cdi;
            cdi.name = mSym;
            cdi.moduleId = synModId;
            cdi.isPub = true;
            cdi.isSynthetic = true;
            if (mc.kind == CMacroConst::Kind::String) {
                cdi.type = kStrType;
                cdi.stringVal = mc.strVal;
            } else if (mc.kind == CMacroConst::Kind::UInt) {
                cdi.type = (mc.uintVal <= UINT32_MAX) ? kU32Type : kU64Type;
                cdi.foldedValue.kind = ConstValue::Kind::Unsigned;
                cdi.foldedValue.unsignedVal = mc.uintVal;
            } else {
                cdi.type = (mc.intVal >= INT32_MIN && mc.intVal <= INT32_MAX) ? kI32Type : kI64Type;
                cdi.foldedValue.kind = ConstValue::Kind::Signed;
                cdi.foldedValue.signedVal = mc.intVal;
            }
            const uint32_t cid = static_cast<uint32_t>(m_out.consts.size());
            m_out.consts.push_back(std::move(cdi));
            m_modules[synModId].constByName[mSym] = cid;
            hdr.constByCName[mc.name] = cid;
        }

        // Helper to register one C++ bridge function (free function, constructor, or method).
        auto registerCppBridgeFn = [&](const std::string& exposedName, const CFuncDecl& cf, TypeId selfTy,
                                       const std::string& cppTarget, const std::string& cppOwnerType) {
            if (!cf.isCppCtor && (cf.returnType.isRef || cf.returnType.isStdStringView || cf.returnType.isStdSpan)) {
                return; // Reference and view returns are not directly bridgeable by value.
            }
            auto isUnbridgeableCppPtr = [&](TypeId tid) {
                while (m_out.types.kindOf(tid) == TypeKind::CPtr) {
                    tid = m_out.types.cPtrInfo(tid).pointee;
                    if (m_out.types.kindOf(tid) == TypeKind::Struct) {
                        const auto& si = m_out.types.structInfo(tid);
                        if (si.isCppOpaque || si.isCppByValue) {
                            return true;
                        }
                    }
                }
                return false;
            };
            const TypeId retTy = cf.isCppCtor ? selfTy : resolveCTypeRef(cf.returnType, hdr, false);
            if (retTy == kErrorType || m_out.types.kindOf(retTy) == TypeKind::ViewSlice
                || isUnbridgeableCppPtr(retTy)) {
                return;
            }
            std::vector<TypeId> resolvedParamTypes;
            resolvedParamTypes.reserve(cf.params.size());
            for (const auto& cp : cf.params) {
                const TypeId pty = resolveCTypeRef(cp.type, hdr, true);
                if (pty == kErrorType || isUnbridgeableCppPtr(pty)) {
                    return;
                }
                resolvedParamTypes.push_back(pty);
            }

            // Disambiguate C++ overloads so `overlay cpp` can bind each overload by a unique alias.
            std::string finalName = exposedName;
            uint32_t overloadSuffix = 1;
            while (m_modules[synModId].fnByName.contains(m_strings.intern(finalName))) {
                finalName = exposedName + "_" + std::to_string(overloadSuffix++);
            }
            const SymId fnSym = m_strings.intern(finalName);

            const uint32_t fnIdx = static_cast<uint32_t>(m_out.fns.size());
            const uint32_t bridgeIdx = static_cast<uint32_t>(m_out.cppBridgeFns.size());

            FnDeclInfo fn;
            fn.name = fnSym;
            fn.moduleId = synModId;
            fn.isPub = true;
            fn.hasBody = true;
            fn.isCppBridge = true;
            fn.cppBridgeIdx = bridgeIdx;
            fn.needsCaps.push_back(kCapFfi);
            fn.failTypes.push_back(m_out.cppErrorType);
            fn.errorType = m_out.cppErrorType;

            CppBridgeFnInfo bi;
            bi.fnIdx = fnIdx;
            bi.bridgeSymbol = "stria_cpp_fn_" + std::to_string(bridgeIdx) + "_" + sanitizeCSym(finalName);
            bi.cppCallTarget = cppTarget;
            bi.cppOwnerType = cppOwnerType;
            bi.isCtor = cf.isCppCtor;
            bi.isMethod = cf.isCppMethod;
            bi.isStaticMethod = cf.isStaticMethod;
            bi.selfType = selfTy;
            bi.cppErrorType = m_out.cppErrorType;

            if (cf.isCppMethod && !cf.isStaticMethod && selfTy != kErrorType) {
                FnParamInfo selfP;
                selfP.name = m_strings.intern("self");
                selfP.type = selfTy;
                selfP.mode = ParamMode::Inout; // C++ methods default to `inout` per SPEC Section 7.
                selfP.localId = addLocal(selfP.name, selfP.type, span, true, true, true);
                fn.params.push_back(selfP);
            }

            for (size_t idx = 0; idx < cf.params.size(); ++idx) {
                const auto& cp = cf.params[idx];
                const TypeId pty = resolvedParamTypes[idx];
                const bool pIsOpaque =
                    (m_out.types.kindOf(pty) == TypeKind::Struct
                     && (m_out.types.structInfo(pty).isCppOpaque || m_out.types.structInfo(pty).isOpaque));
                const bool pIsRef = cp.type.isRef && !cp.type.isStdStringView && !cp.type.isStdSpan;
                const bool pIsMutRef = pIsRef && !cp.type.isConst;
                // Non-const references and opaque-class references borrow via `inout` so the caller retains ownership.
                const bool useInout = pIsMutRef || (pIsRef && pIsOpaque);
                FnParamInfo pi;
                pi.name = m_strings.intern(cp.name.empty() ? "arg" : cp.name);
                pi.type = pty;
                pi.mode = useInout ? ParamMode::Inout : ParamMode::In;
                pi.localId = addLocal(pi.name, pi.type, span, useInout, useInout, true);
                fn.params.push_back(pi);
                bi.paramTypes.push_back(pty);
                bi.paramIsStringView.push_back(cp.type.isStdStringView);
                bi.paramIsSpan.push_back(cp.type.isStdSpan);
                bi.paramIsSpanConst.push_back(cp.type.isSpanConst);
                bi.paramIsRef.push_back(pIsRef);
                bi.paramIsConstRef.push_back(pIsRef && cp.type.isConst);
                std::string enumFull;
                if (const auto eit = hdr.cppEnumFullName.find(pty); eit != hdr.cppEnumFullName.end()) {
                    enumFull = eit->second;
                }
                bi.paramCppEnumTypes.push_back(std::move(enumFull));
            }

            fn.returnType = retTy;
            bi.returnType = retTy;
            if (const auto reit = hdr.cppEnumFullName.find(retTy); reit != hdr.cppEnumFullName.end()) {
                bi.retCppEnumType = reit->second;
            }

            m_out.fns.push_back(std::move(fn));
            m_out.cppBridgeFns.push_back(std::move(bi));
            m_modules[synModId].fnByName[fnSym] = fnIdx;
            hdr.fnByCName[finalName] = fnIdx;
            hdr.cFuncDecls[finalName] = cf;
        };

        // 5. Register functions (and for C++, class constructors and methods).
        if (!isCpp) {
            for (const auto& cf : hdr.index.functions) {
                if (cf.name.empty()) {
                    continue;
                }
                const SymId fnSym = m_strings.intern(cf.name);
                if (hdr.fnByCName.contains(cf.name)) {
                    continue;
                }
                FnDeclInfo fn;
                fn.name = fnSym;
                fn.moduleId = synModId;
                fn.isPub = !cf.isVariadic;
                fn.hasBody = false;
                fn.isExternC = true;
                fn.isFromHeader = true;
                fn.isVariadic = cf.isVariadic;
                fn.externSymbol = cf.name;
                fn.needsCaps.push_back(kCapFfi);
                bool badType = false;
                for (const auto& cp : cf.params) {
                    const TypeId pty = resolveCTypeRef(cp.type, hdr, true);
                    if (pty == kErrorType) {
                        badType = true;
                        break;
                    }
                    FnParamInfo pi;
                    pi.name = m_strings.intern(cp.name.empty() ? "arg" : cp.name);
                    pi.type = pty;
                    pi.mode = ParamMode::In;
                    fn.params.push_back(pi);
                }
                fn.returnType = resolveCTypeRef(cf.returnType, hdr, false);
                if (badType || fn.returnType == kErrorType) {
                    continue;
                }
                const uint32_t fnIdx = static_cast<uint32_t>(m_out.fns.size());
                m_out.fns.push_back(std::move(fn));
                if (!cf.isVariadic) {
                    m_modules[synModId].fnByName[fnSym] = fnIdx;
                } else {
                    m_modules[synModId].variadicCFns.insert(fnSym);
                }
                hdr.fnByCName[cf.name] = fnIdx;
                hdr.cFuncDecls[cf.name] = cf;
            }
        } else {
            for (const auto& cf : hdr.index.functions) {
                if (cf.name.empty() || cf.isVariadic) {
                    continue;
                }
                const std::string target = cf.cppNamespace.empty() ? cf.name : (cf.cppNamespace + "::" + cf.name);
                registerCppBridgeFn(cf.name, cf, kErrorType, target, {});
            }
            for (const auto& [ri, tid] : recTypes) {
                const auto& cr = hdr.index.records[ri];
                if (cr.isTrivialByValue) {
                    continue;
                }
                const std::string qualOwner = cr.cppNamespace.empty() ? cr.name : (cr.cppNamespace + "::" + cr.name);
                if (cr.ctors.empty() && !cr.hasDeletedDefaultCtor && !cr.hasNonPublicCtor) {
                    CFuncDecl defCtor;
                    defCtor.name = cr.name;
                    defCtor.cppOwner = cr.name;
                    defCtor.isCppCtor = true;
                    registerCppBridgeFn(cr.name + "_new", defCtor, tid, qualOwner, qualOwner);
                } else {
                    size_t usableIdx = 0;
                    for (const auto& ctor : cr.ctors) {
                        if (ctor.isDeleted) {
                            continue;
                        }
                        const std::string expName =
                            (usableIdx == 0) ? (cr.name + "_new") : (cr.name + "_new_" + std::to_string(usableIdx));
                        registerCppBridgeFn(expName, ctor, tid, qualOwner, qualOwner);
                        ++usableIdx;
                    }
                }
                for (const auto& m : cr.methods) {
                    if (m.isVariadic || m.isDeleted || m.isCppDtor) {
                        continue;
                    }
                    const std::string expName = cr.name + "_" + m.name;
                    const std::string callTgt = m.isStaticMethod ? (qualOwner + "::" + m.name) : m.name;
                    registerCppBridgeFn(expName, m, tid, callTgt, qualOwner);
                }
            }
        }

        return &hdr;
    }

    void processCImportsAndCppImports(const Program& program, uint32_t realModCount)
    {
        std::unordered_set<std::string> reportedDeniedDeps;
        std::unordered_set<std::string> seenCSources;

        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            const auto& lm = program.modules[modId];
            if (lm.fromPathDep && lm.depHasFfiManifest && !lm.depFfiAllowed) {
                if (reportedDeniedDeps.insert(lm.depAlias).second) {
                    const Span sp =
                        (lm.depImportSpan.file != kInvalidFile) ? lm.depImportSpan : m_ast.spans[lm.fileRoot];
                    m_diags.error("E_SEMA_FFI_DEP_DENIED", sp,
                                  "dependency '" + lm.depAlias + "' declares FFI modules but is not listed in "
                                  "`allow_ffi_deps`",
                                  "add '" + lm.depAlias + "' to `[package] allow_ffi_deps` in stria.toml");
                }
            }

            // Collect `[[c_sources]]` for allowed FFI modules.
            if (isFfiAllowedInModule(modId)) {
                const Span modSpan = (lm.fileRoot != kInvalidNode && lm.fileRoot < m_ast.spans.size())
                    ? m_ast.spans[lm.fileRoot]
                    : Span{};
                for (const auto& cs : lm.cSources) {
                    if (!cs.module.empty() && !matchModuleGlob(cs.module, lm.pathStr)
                        && !matchModuleGlob(cs.module, lm.packageLocalPath)) {
                        continue;
                    }
                    std::vector<std::string> incDirs;
                    for (const auto& d : cs.includeDirs) {
                        if (!isSafeRelativePath(d)) {
                            m_diags.error("E_SEMA_FFI_INVALID", modSpan,
                                          "[[c_sources]] include_dir '" + d + "' must be a safe relative path");
                            continue;
                        }
                        const std::filesystem::path dp(d);
                        const auto full = lm.packageRoot.empty() ? dp : (lm.packageRoot / dp);
                        std::error_code ec;
                        const auto canon = std::filesystem::weakly_canonical(full, ec);
                        const auto resolvedPath = ec ? full : canon;
                        if (!lm.packageRoot.empty() && !isPathUnderDir(resolvedPath, lm.packageRoot)) {
                            m_diags.error("E_SEMA_FFI_INVALID", modSpan,
                                          "[[c_sources]] include_dir '" + d + "' escapes package root");
                            continue;
                        }
                        incDirs.push_back(resolvedPath.string());
                    }
                    for (const auto& f : cs.files) {
                        if (!isSafeRelativePath(f)) {
                            m_diags.error("E_SEMA_FFI_INVALID", modSpan,
                                          "[[c_sources]] file '" + f + "' must be a safe relative path");
                            continue;
                        }
                        const std::filesystem::path fp(f);
                        const auto full = lm.packageRoot.empty() ? fp : (lm.packageRoot / fp);
                        std::error_code ec;
                        const auto canon = std::filesystem::weakly_canonical(full, ec);
                        const auto resolvedPath = ec ? full : canon;
                        if (!lm.packageRoot.empty() && !isPathUnderDir(resolvedPath, lm.packageRoot)) {
                            m_diags.error("E_SEMA_FFI_INVALID", modSpan,
                                          "[[c_sources]] file '" + f + "' escapes package root");
                            continue;
                        }
                        const std::string resolved = resolvedPath.string();
                        if (seenCSources.insert(resolved).second) {
                            m_out.cSources.push_back(ResolvedCSource{resolved, incDirs, cs.defines});
                        }
                    }
                }
            }

            const NodeId root = lm.fileRoot;
            if (root == kInvalidNode || m_ast.kinds[root] != NodeKind::File) {
                continue;
            }
            const uint32_t start = m_ast.a[root];
            const uint32_t count = m_ast.b[root];
            for (uint32_t i = 0; i < count; ++i) {
                const NodeId decl = listItem(start, i);
                const NodeKind nk = m_ast.kinds[decl];
                if (nk != NodeKind::CImportDecl && nk != NodeKind::CppImportDecl) {
                    continue;
                }
                const bool isCpp = (nk == NodeKind::CppImportDecl);
                if (!checkFfiAccess(modId, m_ast.spans[decl],
                                    isCpp ? "'cppimport' declaration" : "'cimport' declaration")) {
                    continue;
                }
                std::string hdrName;
                if (m_ast.names[decl] == kInvalidSym || !unquoteStringLit(m_strings.view(m_ast.names[decl]), hdrName)
                    || hdrName.empty()) {
                    m_diags.error("E_SEMA_CIMPORT_INVALID", m_ast.spans[decl], "expected non-empty header path string");
                    continue;
                }
                const SymId aliasSym = m_ast.a[decl];
                if (aliasSym == kInvalidSym) {
                    continue;
                }
                if (m_modules[modId].importAliasToModId.contains(aliasSym)) {
                    m_diags.error("E_MOD_DUPLICATE_ALIAS", m_ast.spans[decl],
                                  "duplicate import alias '" + std::string(m_strings.view(aliasSym)) + "'");
                    continue;
                }
                (void)importHeaderIntoModule(modId, lm, isCpp, hdrName, aliasSym, m_ast.spans[decl]);
            }
        }
    }

    struct OverlayTok
    {
        std::string text;
        bool isPunct = false;
    };

    static std::vector<OverlayTok> tokenizeOverlayItem(std::string_view raw)
    {
        std::vector<OverlayTok> toks;
        size_t i = 0;
        while (i < raw.size()) {
            const char c = raw[i];
            if (std::isspace(static_cast<unsigned char>(c)) != 0) {
                ++i;
                continue;
            }
            if (c == '/' && i + 1 < raw.size() && raw[i + 1] == '/') {
                while (i < raw.size() && raw[i] != '\n') {
                    ++i;
                }
                continue;
            }
            if (c == ':' && i + 1 < raw.size() && raw[i + 1] == ':') {
                toks.push_back(OverlayTok{"::", true});
                i += 2;
                continue;
            }
            if (c == '-' && i + 1 < raw.size() && raw[i + 1] == '>') {
                toks.push_back(OverlayTok{"->", true});
                i += 2;
                continue;
            }
            if (std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_') {
                const size_t st = i++;
                while (i < raw.size() && (std::isalnum(static_cast<unsigned char>(raw[i])) != 0 || raw[i] == '_')) {
                    ++i;
                }
                toks.push_back(OverlayTok{std::string(raw.substr(st, i - st)), false});
                continue;
            }
            if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
                const size_t st = i++;
                while (i < raw.size() && (std::isalnum(static_cast<unsigned char>(raw[i])) != 0 || raw[i] == '_')) {
                    ++i;
                }
                toks.push_back(OverlayTok{std::string(raw.substr(st, i - st)), false});
                continue;
            }
            toks.push_back(OverlayTok{std::string(1, c), true});
            ++i;
        }
        return toks;
    }

    TypeId resolveSimpleOverlayTypeName(uint32_t modId, const ImportedHeaderRef& hdr, std::string_view name)
    {
        const TypeId prim = resolveBuiltinTypeName(name);
        if (prim != kErrorType) {
            return prim;
        }
        if (name == "CError") {
            return m_out.cErrorType;
        }
        if (name == "CppError") {
            return m_out.cppErrorType;
        }
        if (const auto tit = m_modules[modId].typeSymByStr.find(name); tit != m_modules[modId].typeSymByStr.end()) {
            return m_modules[modId].typeByName.at(tit->second);
        }
        if (const auto hit = hdr.typeByCName.find(std::string(name)); hit != hdr.typeByCName.end()) {
            return hit->second;
        }
        return kErrorType;
    }

    TypeId resolveOverlayTypeSpec(uint32_t modId, const ImportedHeaderRef& hdr, const std::vector<OverlayTok>& toks,
                                  size_t& pos)
    {
        if (pos >= toks.size() || toks[pos].isPunct) {
            return kErrorType;
        }
        const std::string& tname = toks[pos++].text;
        if (tname == "cstr") {
            return kCStrType;
        }
        if (tname == "void") {
            return kUnitType;
        }
        if ((tname == "CPtr" || tname == "CPtrMut") && pos < toks.size() && toks[pos].text == "[") {
            ++pos;
            bool isMut = (tname == "CPtrMut");
            if (pos < toks.size() && toks[pos].text == "mut") {
                isMut = true;
                ++pos;
            }
            const TypeId inner = resolveOverlayTypeSpec(modId, hdr, toks, pos);
            if (inner == kErrorType || pos >= toks.size() || toks[pos].text != "]") {
                return kErrorType;
            }
            ++pos;
            return m_out.types.internCPtr(inner, isMut);
        }
        return resolveSimpleOverlayTypeName(modId, hdr, tname);
    }

    std::string cTypeNameForCast(TypeId tid) const
    {
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::Unit:
            return "void";
        case TypeKind::Bool:
            return "bool";
        case TypeKind::I8:
            return "int8_t";
        case TypeKind::I16:
            return "int16_t";
        case TypeKind::I32:
            return "int32_t";
        case TypeKind::I64:
            return "int64_t";
        case TypeKind::ISize:
            return "ptrdiff_t";
        case TypeKind::U8:
            return "uint8_t";
        case TypeKind::U16:
            return "uint16_t";
        case TypeKind::U32:
            return "uint32_t";
        case TypeKind::U64:
            return "uint64_t";
        case TypeKind::USize:
            return "size_t";
        case TypeKind::F32:
            return "float";
        case TypeKind::F64:
            return "double";
        case TypeKind::CStr:
            return "const char*";
        case TypeKind::Struct: {
            const auto& si = m_out.types.structInfo(tid);
            if (!si.externCName.empty()) {
                return si.externCName;
            }
            return "void";
        }
        case TypeKind::Enum: {
            const auto& ei = m_out.types.enumInfo(tid);
            if (!ei.externCName.empty()) {
                return ei.externCName;
            }
            return "int32_t";
        }
        case TypeKind::CPtr: {
            const auto& cp = m_out.types.cPtrInfo(tid);
            const std::string inner = (cp.pointee == kUnitType) ? "void" : cTypeNameForCast(cp.pointee);
            return inner + (cp.isMut ? "*" : " const*");
        }
        default:
            return "void*";
        }
    }

    void processOverlayTypeItem(uint32_t modId, bool isPub, ImportedHeaderRef& hdr, NodeId item)
    {
        const std::string_view raw = m_strings.view(m_ast.b[item]);
        const auto toks = tokenizeOverlayItem(raw);
        if (toks.size() < 2) {
            return;
        }
        const std::string& kind = toks[0].text;
        const std::string& name = toks[1].text;

        if (kind == "struct") {
            const bool makeLinear = (toks.size() >= 3 && toks[2].text == "linear");
            const bool makeOpaque = makeLinear || (toks.size() >= 3 && toks[2].text == "opaque");
            TypeId tid = kErrorType;
            if (const auto hit = hdr.typeByCName.find(name); hit != hdr.typeByCName.end()) {
                tid = hit->second;
                if (m_out.types.kindOf(tid) == TypeKind::CPtr) {
                    // Typedef to pointer (`typedef struct Foo* FooHandle;`) -> promote target or create opaque struct.
                    const TypeId pt = m_out.types.cPtrInfo(tid).pointee;
                    if (m_out.types.kindOf(pt) == TypeKind::Struct) {
                        tid = pt;
                    }
                }
            }
            if (tid == kErrorType || m_out.types.kindOf(tid) != TypeKind::Struct) {
                StructInfo si;
                si.name = m_strings.intern(name);
                si.moduleId = modId;
                si.isPub = isPub;
                si.isExternC = !hdr.isCpp;
                si.isOpaque = true;
                si.isLinear = makeLinear;
                si.externCName = name;
                tid = m_out.types.addStruct(std::move(si));
                hdr.typeByCName[name] = tid;
            } else {
                auto& si = m_out.types.structInfo(tid);
                if (makeOpaque) {
                    si.isOpaque = true;
                    si.isFlat = false;
                    si.fields.clear();
                }
                if (makeLinear) {
                    si.isLinear = true;
                    si.isFlat = false;
                }
            }
            const SymId sym = m_strings.intern(name);
            if (!m_modules[modId].typeByName.contains(sym)) {
                registerModuleType(modId, sym, tid, isPub);
            }
            return;
        }

        if (kind == "enum") {
            const bool makeBitflags = (toks.size() >= 3 && toks[2].text == "bitflags");
            auto hit = hdr.typeByCName.find(name);
            if (hit == hdr.typeByCName.end() || m_out.types.kindOf(hit->second) != TypeKind::Enum) {
                m_diags.error("E_SEMA_OVERLAY_UNKNOWN", m_ast.spans[item],
                              "overlay enum '" + name + "' not found in header '" + hdr.index.headerName + "'");
                return;
            }
            if (makeBitflags) {
                m_out.types.enumInfo(hit->second).isBitflags = true;
            }
            const SymId sym = m_strings.intern(name);
            if (!m_modules[modId].typeByName.contains(sym)) {
                registerModuleType(modId, sym, hit->second, isPub);
            }
            return;
        }

        if (kind == "const") {
            auto hit = hdr.constByCName.find(name);
            if (hit == hdr.constByCName.end()) {
                m_diags.error("E_SEMA_OVERLAY_UNKNOWN", m_ast.spans[item],
                              "overlay const '" + name + "' not found in header '" + hdr.index.headerName + "'");
                return;
            }
            TypeId targetTy = m_out.consts[hit->second].type;
            if (toks.size() >= 4 && toks[2].text == ":") {
                const TypeId explicitTy = resolveSimpleOverlayTypeName(modId, hdr, toks[3].text);
                if (explicitTy == kErrorType) {
                    m_diags.error("E_SEMA_UNKNOWN_TYPE", m_ast.spans[item],
                                  "unknown type '" + toks[3].text + "' in overlay const '" + name + "'");
                    return;
                }
                targetTy = explicitTy;
            }
            ConstDeclInfo cdi = m_out.consts[hit->second];
            cdi.moduleId = modId;
            cdi.isPub = isPub;
            cdi.type = targetTy;
            if (cdi.foldedValue.kind == ConstValue::Kind::Signed && m_out.types.isUnsignedInt(targetTy)
                && cdi.foldedValue.signedVal >= 0) {
                cdi.foldedValue.kind = ConstValue::Kind::Unsigned;
                cdi.foldedValue.unsignedVal = static_cast<uint64_t>(cdi.foldedValue.signedVal);
            } else if (cdi.foldedValue.kind == ConstValue::Kind::Unsigned && m_out.types.isSignedInt(targetTy)) {
                cdi.foldedValue.kind = ConstValue::Kind::Signed;
                cdi.foldedValue.signedVal = static_cast<int64_t>(cdi.foldedValue.unsignedVal);
            }
            const uint32_t cid = static_cast<uint32_t>(m_out.consts.size());
            const SymId cSym = m_strings.intern(name);
            m_out.consts.push_back(std::move(cdi));
            m_modules[modId].constByName[cSym] = cid;
            return;
        }

        if (kind == "dispatch") {
            size_t pos = 2;
            if (pos < toks.size() && toks[pos].text == "{") {
                ++pos;
                while (pos < toks.size() && toks[pos].text != "}") {
                    const std::string& symName = toks[pos].text;
                    if (!toks[pos].isPunct) {
                        const auto fit = hdr.fnByCName.find(symName);
                        if (fit == hdr.fnByCName.end() || m_out.fns[fit->second].isVariadic) {
                            m_diags.error("E_SEMA_OVERLAY_UNKNOWN", m_ast.spans[item],
                                          "dispatch symbol '" + symName + "' not found in header '"
                                              + hdr.index.headerName + "'");
                        }
                    }
                    ++pos;
                }
            }
            StructInfo si;
            si.name = m_strings.intern(name);
            si.moduleId = modId;
            si.isPub = isPub;
            si.isOpaque = true;
            const TypeId tid = m_out.types.addStruct(std::move(si));
            registerModuleType(modId, m_strings.intern(name), tid, isPub);
        }
    }

    void processOverlayFnItem(uint32_t modId, bool isPub, ImportedHeaderRef& hdr, NodeId item)
    {
        const std::string_view raw = m_strings.view(m_ast.b[item]);
        const auto toks = tokenizeOverlayItem(raw);
        if (toks.size() < 4 || toks[0].text != "fn") {
            return;
        }

        size_t pos = 1;
        auto readMaybeQualifiedName = [&]() -> std::string {
            if (pos >= toks.size()) {
                return {};
            }
            std::string res = toks[pos++].text;
            while (pos + 1 < toks.size() && toks[pos].text == "::") {
                ++pos;
                res += "_";
                res += toks[pos++].text;
            }
            return res;
        };

        std::string firstName = readMaybeQualifiedName();
        std::string cName = firstName;
        std::string striaName = firstName;
        if (pos < toks.size() && toks[pos].text == "=") {
            // Form: `fn <stria_name> = <c_name>(...)`
            ++pos;
            striaName = firstName;
            cName = readMaybeQualifiedName();
        } else if (pos < toks.size() && toks[pos].text == "as") {
            // Form: `fn <c_name> as <stria_name>(...)`
            ++pos;
            striaName = readMaybeQualifiedName();
        }

        if (!isValidOverlayIdent(striaName)) {
            m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                          "invalid overlay function name '" + striaName + "'");
            return;
        }
        const SymId wrapSymCheck = m_strings.intern(striaName);
        if (m_modules[modId].fnByName.contains(wrapSymCheck)) {
            m_diags.error("E_SEMA_DUPLICATE_FN", m_ast.spans[item], "duplicate overlay function '" + striaName + "'");
            return;
        }

        auto fnIt = hdr.fnByCName.find(cName);
        if (fnIt == hdr.fnByCName.end()) {
            m_diags.error("E_SEMA_OVERLAY_UNKNOWN", m_ast.spans[item],
                          "overlay function '" + cName + "' not found in header '" + hdr.index.headerName + "'");
            return;
        }
        const uint32_t targetFnIdx = fnIt->second;
        const FnDeclInfo targetFn = m_out.fns[targetFnIdx];
        const bool isCppBridgeTarget = targetFn.isCppBridge;

        struct ParamSpec
        {
            std::string mode; // "in", "inout", "out", "cstr", "slice", "mut_slice", "nullable", "move", "releases"
            std::string name;
            std::string lenParam;
            bool hasTypeAnnot = false;
            TypeId explicitType = kErrorType;
        };
        std::vector<ParamSpec> specs;

        if (pos < toks.size() && toks[pos].text == "(") {
            ++pos;
            while (pos < toks.size() && toks[pos].text != ")") {
                const size_t before = pos;
                ParamSpec ps;
                const std::string& w = toks[pos].text;
                if (w == "in" || w == "inout" || w == "out" || w == "cstr" || w == "nullable" || w == "move"
                    || w == "releases") {
                    ps.mode = w;
                    ++pos;
                } else if (w == "slice" || w == "mut_slice") {
                    ps.mode = w;
                    ++pos;
                    if (pos >= toks.size() || toks[pos].text != "(") {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `" + ps.mode + "` requires `(len_param)`");
                        return;
                    }
                    ++pos;
                    if (pos < toks.size() && !toks[pos].isPunct && toks[pos].text != ")") {
                        ps.lenParam = toks[pos++].text;
                    }
                    if (pos >= toks.size() || toks[pos].text != ")" || ps.lenParam.empty()) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `" + ps.mode + "` requires a length parameter name inside `(...)`");
                        return;
                    }
                    ++pos;
                } else if (!toks[pos].isPunct) {
                    ps.mode = "in";
                } else {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "unexpected token '" + toks[pos].text + "' in overlay parameter list");
                    return;
                }
                if (pos < toks.size() && !toks[pos].isPunct && toks[pos].text != "," && toks[pos].text != ")") {
                    ps.name = toks[pos++].text;
                }
                if (pos < toks.size() && toks[pos].text == ":") {
                    ++pos;
                    ps.hasTypeAnnot = true;
                    const size_t typeStart = pos;
                    ps.explicitType = resolveOverlayTypeSpec(modId, hdr, toks, pos);
                    if (ps.explicitType == kErrorType) {
                        const std::string badTok = (typeStart < toks.size()) ? toks[typeStart].text : "";
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "invalid type '" + badTok + "' in overlay parameter '" + ps.name + "'");
                        return;
                    }
                }
                if (pos == before) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "unexpected token '" + toks[pos].text + "' in overlay parameter list");
                    return;
                }
                specs.push_back(std::move(ps));
                if (pos < toks.size() && toks[pos].text == ",") {
                    ++pos;
                } else if (pos < toks.size() && toks[pos].text != ")") {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "expected ',' or ')' in overlay parameter list, found '" + toks[pos].text + "'");
                    return;
                }
            }
            if (pos >= toks.size() || toks[pos].text != ")") {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "unterminated parameter list in overlay function '" + striaName + "'");
                return;
            }
            ++pos;
        }

        // Parse trailing annotations: `owns`, `releases`, `nullable cstr`, `cstr`, `error(...)`.
        bool annotOwns = false;
        std::string ownsTypeName;
        bool annotReleases = false;
        bool annotNullableCStr = false;
        bool annotCStr = false;
        OverlayErrorKind errKind = isCppBridgeTarget ? OverlayErrorKind::CppException : OverlayErrorKind::None;
        TypeId errType = isCppBridgeTarget ? m_out.cppErrorType : kErrorType;

        while (pos < toks.size() && toks[pos].text != ";") {
            const std::string& w = toks[pos].text;
            if (w == "->" || w == ",") {
                ++pos;
                continue;
            }
            if (w == "owns") {
                annotOwns = true;
                ++pos;
                if (pos < toks.size() && toks[pos].text == "(") {
                    ++pos;
                    if (pos < toks.size() && !toks[pos].isPunct && toks[pos].text != ")") {
                        ownsTypeName = toks[pos++].text;
                    }
                    if (pos >= toks.size() || toks[pos].text != ")" || ownsTypeName.empty()) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "invalid `owns(...)` annotation in overlay function '" + striaName + "'");
                        return;
                    }
                    ++pos;
                }
            } else if (w == "releases") {
                annotReleases = true;
                ++pos;
            } else if (w == "nullable") {
                if (pos + 1 < toks.size() && toks[pos + 1].text == "cstr") {
                    annotNullableCStr = true;
                    pos += 2;
                } else {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay return `nullable` requires `nullable cstr`");
                    return;
                }
            } else if (w == "cstr") {
                annotCStr = true;
                ++pos;
            } else if (w == "error") {
                if (isCppBridgeTarget) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `error(...)` cannot override C++ bridge exception handling in '" + striaName
                                      + "'");
                    return;
                }
                ++pos;
                if (pos >= toks.size() || toks[pos].text != "(") {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `error` requires `(nonzero | negative | null [, ErrType])`");
                    return;
                }
                ++pos;
                if (pos < toks.size()) {
                    const std::string& kindWord = toks[pos++].text;
                    if (kindWord == "nonzero") {
                        errKind = OverlayErrorKind::NonZero;
                    } else if (kindWord == "negative") {
                        errKind = OverlayErrorKind::Negative;
                    } else if (kindWord == "null") {
                        errKind = OverlayErrorKind::Null;
                    } else {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "unknown overlay error mode '" + kindWord
                                          + "' (expected nonzero, negative, or null)");
                        return;
                    }
                }
                errType = m_out.cErrorType;
                if (pos < toks.size() && toks[pos].text == ",") {
                    ++pos;
                    if (pos < toks.size() && !toks[pos].isPunct && toks[pos].text != ")") {
                        const std::string& etName = toks[pos++].text;
                        const TypeId customErr = resolveSimpleOverlayTypeName(modId, hdr, etName);
                        if (customErr == kErrorType) {
                            m_diags.error("E_SEMA_UNKNOWN_TYPE", m_ast.spans[item],
                                          "unknown error type '" + etName + "' in overlay");
                            return;
                        }
                        const bool validErr = (customErr == m_out.cErrorType)
                            || (m_out.types.kindOf(customErr) == TypeKind::Enum
                                && m_out.types.enumInfo(customErr).isOpenExternC);
                        if (!validErr) {
                            m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                          "overlay error type '" + etName
                                              + "' must be `CError` or an open `extern(c) enum`");
                            return;
                        }
                        errType = customErr;
                    }
                }
                if (pos >= toks.size() || toks[pos].text != ")") {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "unterminated `error(...)` annotation in overlay function '" + striaName + "'");
                    return;
                }
                ++pos;
            } else {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "unexpected trailing token '" + w + "' in overlay function '" + striaName + "'");
                return;
            }
        }

        // Validate `error(...)` and C string return annotations against target return type.
        if (!isCppBridgeTarget && errKind != OverlayErrorKind::None) {
            if (errKind == OverlayErrorKind::Null) {
                if (m_out.types.kindOf(targetFn.returnType) != TypeKind::CPtr && targetFn.returnType != kCStrType) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `error(null)` requires a C pointer return type");
                    return;
                }
            } else if (errKind == OverlayErrorKind::NonZero || errKind == OverlayErrorKind::Negative) {
                const bool retIsIntOrEnum =
                    m_out.types.isInt(targetFn.returnType) || m_out.types.kindOf(targetFn.returnType) == TypeKind::Enum;
                if (!retIsIntOrEnum) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `error(nonzero|negative)` requires an integer or enum return type");
                    return;
                }
            }
        }
        const auto cDeclIt = hdr.cFuncDecls.find(cName);
        if (annotNullableCStr || annotCStr) {
            if (isCppBridgeTarget) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "overlay `cstr` return annotation applies only to C functions");
                return;
            }
            if (annotOwns || (annotNullableCStr && annotCStr)) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "overlay return annotations `owns`, `cstr`, and `nullable cstr` are mutually exclusive");
                return;
            }
            if (annotNullableCStr && errKind == OverlayErrorKind::Null) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "overlay `nullable cstr` return conflicts with `error(null)`");
                return;
            }
            bool retIsCharPtr = (targetFn.returnType == kCStrType)
                || (m_out.types.kindOf(targetFn.returnType) == TypeKind::CPtr
                    && m_out.types.cPtrInfo(targetFn.returnType).pointee == kI8Type);
            if (retIsCharPtr && cDeclIt != hdr.cFuncDecls.end()) {
                const auto& rtr = cDeclIt->second.returnType;
                if (rtr.kind == CTypeRef::Kind::I8 && rtr.pointerDepth == 1 && !rtr.isPlainChar) {
                    retIsCharPtr = false;
                }
            }
            if (!retIsCharPtr) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              std::string("overlay `") + (annotNullableCStr ? "nullable cstr" : "cstr")
                                  + "` return requires a `char*` or `const char*` C return type");
                return;
            }
        }

        // Map C/C++ parameters to Stria wrapper parameters using `specs`.
        // Identify which C parameter indices are consumed as `slice(len)` / `mut_slice(len)` length parameters.
        std::unordered_map<size_t, size_t> lenParamToSliceSpecIdx;
        for (size_t si = 0; si < specs.size(); ++si) {
            if (specs[si].mode == "slice" || specs[si].mode == "mut_slice") {
                const std::string& lenName = specs[si].lenParam;
                bool foundLen = false;
                for (size_t ci = 0; ci < targetFn.params.size(); ++ci) {
                    if (m_strings.view(targetFn.params[ci].name) == lenName) {
                        if (!m_out.types.isInt(targetFn.params[ci].type)) {
                            m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                          "overlay slice length parameter '" + lenName + "' must have an integer type");
                            return;
                        }
                        if (lenParamToSliceSpecIdx.contains(ci)) {
                            m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                          "overlay slice length parameter '" + lenName + "' is bound more than once");
                            return;
                        }
                        lenParamToSliceSpecIdx[ci] = si;
                        foundLen = true;
                        break;
                    }
                }
                if (!foundLen) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay slice length parameter '" + lenName + "' not found in '" + cName + "'");
                    return;
                }
            }
        }

        const uint32_t wrapFnIdx = static_cast<uint32_t>(m_out.fns.size());
        const uint32_t wrapInfoIdx = static_cast<uint32_t>(m_out.overlayWrappers.size());

        FnDeclInfo wrapFn;
        wrapFn.name = wrapSymCheck;
        wrapFn.declNode = item;
        wrapFn.moduleId = modId;
        wrapFn.isPub = isPub;
        wrapFn.hasBody = true;
        wrapFn.isOverlayWrapper = true;
        wrapFn.overlayWrapperIdx = wrapInfoIdx;

        OverlayWrapperInfo winfo;
        winfo.fnIdx = wrapFnIdx;
        winfo.targetFnIdx = targetFnIdx;
        winfo.isCppBridge = isCppBridgeTarget;
        winfo.errorKind = errKind;
        winfo.errorType = errType;

        // Track Stria parameter index assigned to each `specs[si]` so slice length parameters bind to it.
        std::vector<uint32_t> specToStriaParam(specs.size(), std::numeric_limits<uint32_t>::max());
        size_t specCursor = 0;

        for (size_t ci = 0; ci < targetFn.params.size(); ++ci) {
            const auto& cp = targetFn.params[ci];
            const TypeId cParamTy = cp.type;
            if (const auto lit = lenParamToSliceSpecIdx.find(ci); lit != lenParamToSliceSpecIdx.end()) {
                OverlayParamMap pm;
                pm.kind = OverlayParamMap::Kind::PassSliceLen;
                pm.striaParamIdx = specToStriaParam[lit->second];
                pm.cParamType = cParamTy;
                winfo.cArgMaps.push_back(std::move(pm));
                continue;
            }

            ParamSpec ps;
            const size_t curSpecIdx = specCursor;
            if (specCursor < specs.size()) {
                ps = specs[specCursor++];
            } else {
                ps.mode = (cp.mode == ParamMode::Inout) ? "inout" : "in";
                ps.name = std::string(m_strings.view(cp.name));
            }
            const std::string pNameStr = !ps.name.empty() ? ps.name : std::string(m_strings.view(cp.name));
            const SymId pNameSym = m_strings.intern(pNameStr);
            if (ps.hasTypeAnnot) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "fixed C parameter '" + pNameStr + "' cannot carry a type annotation");
                return;
            }

            if (ps.mode == "out") {
                if (m_out.types.kindOf(cParamTy) != TypeKind::CPtr || !m_out.types.cPtrInfo(cParamTy).isMut) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `out` parameter '" + pNameStr + "' requires a mutable C pointer parameter");
                    return;
                }
                const TypeId outTy = m_out.types.cPtrInfo(cParamTy).pointee;
                if (outTy == kUnitType
                    || (m_out.types.kindOf(outTy) == TypeKind::Struct
                        && (m_out.types.structInfo(outTy).isOpaque || m_out.types.structInfo(outTy).isCppOpaque))) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `out` parameter '" + pNameStr
                                      + "' cannot point to `void` or an opaque struct");
                    return;
                }
                const uint32_t outIdx = static_cast<uint32_t>(winfo.outTypes.size());
                winfo.outTypes.push_back(outTy);
                OverlayParamMap pm;
                pm.kind = OverlayParamMap::Kind::PassOutAddr;
                pm.outIdx = outIdx;
                pm.cParamType = cParamTy;
                winfo.cArgMaps.push_back(std::move(pm));
                continue;
            }

            if (ps.mode == "slice" || ps.mode == "mut_slice") {
                const bool isMut = (ps.mode == "mut_slice");
                const CTypeRef* rawCParam = (cDeclIt != hdr.cFuncDecls.end() && ci < cDeclIt->second.params.size())
                    ? &cDeclIt->second.params[ci].type
                    : nullptr;
                TypeId elemTy = kErrorType;
                std::string sliceCastStr;
                if (cParamTy == kCStrType) {
                    if (isMut) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `mut_slice` parameter '" + pNameStr + "' requires a mutable C pointer");
                        return;
                    }
                    elemTy = kU8Type;
                    sliceCastStr = "const char*";
                } else if (m_out.types.kindOf(cParamTy) == TypeKind::CPtr) {
                    const auto& cpi = m_out.types.cPtrInfo(cParamTy);
                    if (isMut && !cpi.isMut) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `mut_slice` parameter '" + pNameStr + "' requires a mutable C pointer");
                        return;
                    }
                    if (!isMut && cpi.isMut) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `slice` parameter '" + pNameStr + "' requires a `const` C pointer",
                                      "use `mut_slice` for mutable C pointers");
                        return;
                    }
                    if (cpi.pointee == kUnitType) {
                        elemTy = kU8Type;
                        sliceCastStr = isMut ? "void*" : "const void*";
                    } else if (isMut && cpi.pointee == kI8Type && rawCParam != nullptr && rawCParam->isPlainChar) {
                        elemTy = kU8Type;
                        sliceCastStr = "char*";
                    } else {
                        elemTy = cpi.pointee;
                        if (!isMut && elemTy == kU8Type) {
                            sliceCastStr = "const uint8_t*";
                        }
                    }
                } else {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `" + ps.mode + "` parameter '" + pNameStr + "' requires a C pointer");
                    return;
                }
                const TypeId sliceTy =
                    (!isMut && elemTy == kU8Type) ? kStrType : m_out.types.internViewSlice(elemTy, isMut);
                const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                if (curSpecIdx < specToStriaParam.size()) {
                    specToStriaParam[curSpecIdx] = spIdx;
                }
                FnParamInfo spi;
                spi.name = pNameSym;
                spi.type = sliceTy;
                spi.mode = ParamMode::In;
                spi.localId = addLocal(pNameSym, sliceTy, m_ast.spans[item], false, false, true);
                wrapFn.params.push_back(spi);
                OverlayParamMap pm;
                pm.kind = OverlayParamMap::Kind::PassSliceData;
                pm.striaParamIdx = spIdx;
                pm.cParamType = cParamTy;
                pm.cParamTypeStr = std::move(sliceCastStr);
                winfo.cArgMaps.push_back(std::move(pm));
                continue;
            }

            if (ps.mode == "cstr") {
                const bool validCStr = (cParamTy == kCStrType)
                    || (m_out.types.kindOf(cParamTy) == TypeKind::CPtr
                        && (m_out.types.cPtrInfo(cParamTy).pointee == kI8Type
                            || m_out.types.cPtrInfo(cParamTy).pointee == kU8Type));
                if (!validCStr) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `cstr` parameter '" + pNameStr + "' requires a `const char*` C parameter");
                    return;
                }
                const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                FnParamInfo spi;
                spi.name = pNameSym;
                spi.type = kCStrType;
                spi.mode = ParamMode::In;
                spi.localId = addLocal(pNameSym, kCStrType, m_ast.spans[item], false, false, true);
                wrapFn.params.push_back(spi);
                OverlayParamMap pm;
                pm.kind = OverlayParamMap::Kind::PassVal;
                pm.striaParamIdx = spIdx;
                pm.cParamType = kCStrType;
                winfo.cArgMaps.push_back(std::move(pm));
                continue;
            }

            if (ps.mode == "nullable") {
                TypeId optInner = kErrorType;
                std::string castStr;
                if (cParamTy == kCStrType) {
                    optInner = kCStrType;
                } else if (m_out.types.kindOf(cParamTy) == TypeKind::CPtr) {
                    optInner = m_out.types.cPtrInfo(cParamTy).pointee;
                    if (optInner == kUnitType) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `nullable` parameter '" + pNameStr
                                          + "' cannot wrap an untyped `void*` pointer");
                        return;
                    }
                    if (m_out.types.kindOf(optInner) == TypeKind::Struct
                        && (m_out.types.structInfo(optInner).isOpaque
                            || m_out.types.structInfo(optInner).isCppOpaque)) {
                        castStr = cTypeNameForCast(cParamTy);
                    }
                } else {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `nullable` parameter '" + pNameStr + "' requires a C pointer");
                    return;
                }
                const TypeId optTy = m_out.types.internOption(optInner);
                const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                FnParamInfo spi;
                spi.name = pNameSym;
                spi.type = optTy;
                spi.mode = ParamMode::In;
                spi.localId = addLocal(pNameSym, optTy, m_ast.spans[item], false, false, true);
                wrapFn.params.push_back(spi);
                OverlayParamMap pm;
                pm.kind = OverlayParamMap::Kind::PassNullableAddr;
                pm.striaParamIdx = spIdx;
                pm.cParamType = cParamTy;
                pm.cParamTypeStr = std::move(castStr);
                winfo.cArgMaps.push_back(std::move(pm));
                continue;
            }

            // `in`, `inout`, `move`, or `releases`.
            const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
            ParamMode mode = ParamMode::In;
            if (ps.mode == "inout") {
                mode = ParamMode::Inout;
            } else if (ps.mode == "move" || ps.mode == "releases") {
                mode = ParamMode::Move;
            }

            TypeId striaParamTy = cParamTy;
            OverlayParamMap pm;
            pm.striaParamIdx = spIdx;
            pm.cParamType = cParamTy;

            if (m_out.types.kindOf(cParamTy) == TypeKind::CPtr) {
                const auto& cpi = m_out.types.cPtrInfo(cParamTy);
                const TypeId pt = cpi.pointee;
                if (m_out.types.kindOf(pt) == TypeKind::Struct
                    && (m_out.types.structInfo(pt).isOpaque || m_out.types.structInfo(pt).isCppOpaque)) {
                    striaParamTy = pt;
                    if (annotReleases && mode == ParamMode::In) {
                        mode = ParamMode::Move;
                    }
                    pm.kind = OverlayParamMap::Kind::PassOpaquePtr;
                    pm.cParamTypeStr = cTypeNameForCast(cParamTy);
                } else if (mode == ParamMode::Inout) {
                    striaParamTy = pt;
                    pm.kind = OverlayParamMap::Kind::PassAddrInout;
                } else {
                    striaParamTy = pt;
                    pm.kind = OverlayParamMap::Kind::PassAddrIn;
                }
            } else {
                if (annotReleases && m_out.types.isLinear(cParamTy)) {
                    mode = ParamMode::Move;
                }
                pm.kind = OverlayParamMap::Kind::PassVal;
            }

            FnParamInfo spi;
            spi.name = pNameSym;
            spi.type = striaParamTy;
            spi.mode = mode;
            const bool isInout = (mode == ParamMode::Inout);
            spi.localId = addLocal(pNameSym, striaParamTy, m_ast.spans[item], isInout, isInout, true);
            wrapFn.params.push_back(spi);
            winfo.cArgMaps.push_back(std::move(pm));
        }

        if (specCursor < specs.size()) {
            if (!targetFn.isVariadic) {
                m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                              "too many parameter annotations in overlay function '" + striaName + "'");
                return;
            }
            uint32_t varArgNum = 0;
            while (specCursor < specs.size()) {
                const ParamSpec& ps = specs[specCursor++];
                const std::string pNameStr = !ps.name.empty() ? ps.name : ("va" + std::to_string(varArgNum));
                ++varArgNum;
                const SymId pNameSym = m_strings.intern(pNameStr);

                if (ps.mode == "slice" || ps.mode == "mut_slice") {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "variadic overlay parameter '" + pNameStr + "' does not support `" + ps.mode + "`");
                    return;
                }
                if (ps.mode == "cstr") {
                    if (ps.hasTypeAnnot && ps.explicitType != kCStrType) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `cstr` variadic parameter '" + pNameStr + "' must have type `CStr`");
                        return;
                    }
                    const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                    FnParamInfo spi;
                    spi.name = pNameSym;
                    spi.type = kCStrType;
                    spi.mode = ParamMode::In;
                    spi.localId = addLocal(pNameSym, kCStrType, m_ast.spans[item], false, false, true);
                    wrapFn.params.push_back(spi);
                    OverlayParamMap pm;
                    pm.kind = OverlayParamMap::Kind::PassVal;
                    pm.striaParamIdx = spIdx;
                    pm.cParamType = kCStrType;
                    pm.isVariadicArg = true;
                    winfo.cArgMaps.push_back(std::move(pm));
                    continue;
                }
                if (!ps.hasTypeAnnot || ps.explicitType == kErrorType) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "variadic overlay parameter '" + pNameStr
                                      + "' requires an explicit `: Type` annotation");
                    return;
                }
                const TypeId vaTy = ps.explicitType;
                if (ps.mode == "out") {
                    if (vaTy == kUnitType || vaTy == kCStrType
                        || (m_out.types.kindOf(vaTy) == TypeKind::Struct
                            && (m_out.types.structInfo(vaTy).isOpaque || m_out.types.structInfo(vaTy).isCppOpaque))
                        || !isCAbiType(vaTy, /*allowUnit=*/false)) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "variadic overlay `out` parameter '" + pNameStr
                                          + "' requires a concrete C-ABI value type");
                        return;
                    }
                    const uint32_t outIdx = static_cast<uint32_t>(winfo.outTypes.size());
                    winfo.outTypes.push_back(vaTy);
                    OverlayParamMap pm;
                    pm.kind = OverlayParamMap::Kind::PassOutAddr;
                    pm.outIdx = outIdx;
                    pm.cParamType = m_out.types.internCPtr(vaTy, /*isMut=*/true);
                    pm.isVariadicArg = true;
                    winfo.cArgMaps.push_back(std::move(pm));
                    continue;
                }
                if (ps.mode == "nullable") {
                    const bool isOpaque =
                        (m_out.types.kindOf(vaTy) == TypeKind::Struct
                         && (m_out.types.structInfo(vaTy).isOpaque || m_out.types.structInfo(vaTy).isCppOpaque));
                    if (vaTy == kUnitType
                        || (!isOpaque && vaTy != kCStrType && !isCAbiType(vaTy, /*allowUnit=*/false))) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "variadic overlay `nullable` parameter '" + pNameStr
                                          + "' requires `cstr`, an opaque handle, or a C-ABI value type");
                        return;
                    }
                    const TypeId optTy = m_out.types.internOption(vaTy);
                    const TypeId cPtrTy =
                        (vaTy == kCStrType) ? kCStrType : m_out.types.internCPtr(vaTy, /*isMut=*/false);
                    const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                    FnParamInfo spi;
                    spi.name = pNameSym;
                    spi.type = optTy;
                    spi.mode = ParamMode::In;
                    spi.localId = addLocal(pNameSym, optTy, m_ast.spans[item], false, false, true);
                    wrapFn.params.push_back(spi);
                    OverlayParamMap pm;
                    pm.kind = OverlayParamMap::Kind::PassNullableAddr;
                    pm.striaParamIdx = spIdx;
                    pm.cParamType = cPtrTy;
                    if (isOpaque) {
                        pm.cParamTypeStr = cTypeNameForCast(cPtrTy);
                    }
                    pm.isVariadicArg = true;
                    winfo.cArgMaps.push_back(std::move(pm));
                    continue;
                }
                const bool isOpaque =
                    (m_out.types.kindOf(vaTy) == TypeKind::Struct
                     && (m_out.types.structInfo(vaTy).isOpaque || m_out.types.structInfo(vaTy).isCppOpaque));
                if (vaTy == kUnitType || (!isOpaque && !isCAbiType(vaTy, /*allowUnit=*/false))) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "variadic overlay parameter '" + pNameStr + "' type '"
                                      + m_out.types.format(vaTy, m_strings) + "' is not C-ABI compatible");
                    return;
                }
                const uint32_t spIdx = static_cast<uint32_t>(wrapFn.params.size());
                ParamMode mode = ParamMode::In;
                if (ps.mode == "inout") {
                    mode = ParamMode::Inout;
                } else if (ps.mode == "move" || ps.mode == "releases") {
                    mode = ParamMode::Move;
                }
                OverlayParamMap pm;
                pm.striaParamIdx = spIdx;
                pm.isVariadicArg = true;
                if (isOpaque) {
                    if (annotReleases && mode == ParamMode::In) {
                        mode = ParamMode::Move;
                    }
                    const TypeId cPtrTy = m_out.types.internCPtr(vaTy, /*isMut=*/mode != ParamMode::In);
                    pm.kind = OverlayParamMap::Kind::PassOpaquePtr;
                    pm.cParamType = cPtrTy;
                    pm.cParamTypeStr = cTypeNameForCast(cPtrTy);
                } else if (mode == ParamMode::Inout) {
                    pm.kind = OverlayParamMap::Kind::PassAddrInout;
                    pm.cParamType = m_out.types.internCPtr(vaTy, /*isMut=*/true);
                } else {
                    if (annotReleases && m_out.types.isLinear(vaTy)) {
                        mode = ParamMode::Move;
                    }
                    pm.kind = OverlayParamMap::Kind::PassVal;
                    pm.cParamType = vaTy;
                }
                FnParamInfo spi;
                spi.name = pNameSym;
                spi.type = vaTy;
                spi.mode = mode;
                const bool isInout = (mode == ParamMode::Inout);
                spi.localId = addLocal(pNameSym, vaTy, m_ast.spans[item], isInout, isInout, true);
                wrapFn.params.push_back(spi);
                winfo.cArgMaps.push_back(std::move(pm));
            }
        }

        // Fix up any slice length mappings that appeared BEFORE their slice pointer parameter.
        for (size_t ci = 0; ci < targetFn.params.size(); ++ci) {
            if (const auto lit = lenParamToSliceSpecIdx.find(ci); lit != lenParamToSliceSpecIdx.end()) {
                const uint32_t boundIdx = specToStriaParam[lit->second];
                if (boundIdx == std::numeric_limits<uint32_t>::max()) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay slice length parameter '" + specs[lit->second].lenParam
                                      + "' has no bound slice pointer parameter");
                    return;
                }
                winfo.cArgMaps[ci].striaParamIdx = boundIdx;
            }
        }

        // Compute wrapper return type and error type.
        TypeId effectiveCRet = targetFn.returnType;
        if (annotOwns) {
            if (isCppBridgeTarget) {
                if (m_out.types.kindOf(targetFn.returnType) != TypeKind::Struct
                    || !m_out.types.structInfo(targetFn.returnType).isCppOpaque) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `owns` on a C++ bridge target requires a boxed opaque C++ class return");
                    return;
                }
                if (!ownsTypeName.empty()) {
                    const TypeId explicitTy = resolveSimpleOverlayTypeName(modId, hdr, ownsTypeName);
                    if (explicitTy != targetFn.returnType) {
                        m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                      "overlay `owns(" + ownsTypeName + ")` does not match C++ return type");
                        return;
                    }
                }
                winfo.wrapsOwnedReturn = false;
                effectiveCRet = targetFn.returnType;
            } else {
                if (m_out.types.kindOf(targetFn.returnType) != TypeKind::CPtr) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `owns` requires a C pointer return type");
                    return;
                }
                TypeId handleTy = kErrorType;
                if (!ownsTypeName.empty()) {
                    handleTy = resolveSimpleOverlayTypeName(modId, hdr, ownsTypeName);
                } else {
                    const TypeId pt = m_out.types.cPtrInfo(targetFn.returnType).pointee;
                    if (m_out.types.kindOf(pt) == TypeKind::Struct) {
                        handleTy = pt;
                    }
                }
                if (handleTy == kErrorType || m_out.types.kindOf(handleTy) != TypeKind::Struct
                    || !m_out.types.structInfo(handleTy).isOpaque) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[item],
                                  "overlay `owns` requires an opaque handle struct type");
                    return;
                }
                winfo.wrapsOwnedReturn = true;
                winfo.ownedReturnType = handleTy;
                effectiveCRet = handleTy;
            }
        } else if (annotNullableCStr) {
            const TypeId optStrTy = m_out.types.internOption(kStrType);
            winfo.wrapsNullableCStrReturn = true;
            winfo.cstrReturnOptionType = optStrTy;
            effectiveCRet = optStrTy;
        } else if (annotCStr) {
            winfo.wrapsCStrReturn = true;
            effectiveCRet = kStrType;
        }

        const bool cRetConsumedByError = (errKind == OverlayErrorKind::NonZero)
            || (errKind == OverlayErrorKind::Negative && !winfo.outTypes.empty());

        std::vector<TypeId> retParts;
        if (!cRetConsumedByError && effectiveCRet != kUnitType) {
            winfo.includeCRetInResult = true;
            retParts.push_back(effectiveCRet);
        }
        for (TypeId ot : winfo.outTypes) {
            retParts.push_back(ot);
        }
        if (retParts.empty()) {
            wrapFn.returnType = kUnitType;
        } else if (retParts.size() == 1) {
            wrapFn.returnType = retParts[0];
        } else {
            wrapFn.returnType = m_out.types.internTuple(retParts);
        }

        if (errKind != OverlayErrorKind::None && errType != kErrorType) {
            wrapFn.failTypes.push_back(errType);
            wrapFn.errorType = errType;
        }

        const SymId wrapSym = wrapFn.name;
        m_out.fns.push_back(std::move(wrapFn));
        m_out.overlayWrappers.push_back(std::move(winfo));
        m_modules[modId].fnByName[wrapSym] = wrapFnIdx;
    }

    void processOverlays(const Program& program, uint32_t realModCount)
    {
        for (uint32_t modId = 0; modId < realModCount; ++modId) {
            m_curMod = modId;
            const auto& lm = program.modules[modId];
            // Snapshot `topDecls` because `importHeaderIntoModule` may append synthetic modules and reallocate
            // `m_modules`.
            const std::vector<NodeId> topDecls = m_modules[modId].topDecls;
            for (NodeId decl : topDecls) {
                if (m_ast.kinds[decl] != NodeKind::OverlayDecl) {
                    continue;
                }
                const bool isCpp = (m_ast.flags[decl] & kFlagCpp) != 0;
                const bool isPub = (m_ast.flags[decl] & kFlagPub) != 0;
                if (!checkFfiAccess(modId, m_ast.spans[decl],
                                    isCpp ? "'overlay cpp' declaration" : "'overlay c' declaration")) {
                    continue;
                }
                std::string hdrName;
                if (m_ast.names[decl] == kInvalidSym || !unquoteStringLit(m_strings.view(m_ast.names[decl]), hdrName)
                    || hdrName.empty()) {
                    m_diags.error("E_SEMA_OVERLAY_INVALID", m_ast.spans[decl],
                                  "expected non-empty header string in overlay");
                    continue;
                }
                ImportedHeaderRef* hdr =
                    importHeaderIntoModule(modId, lm, isCpp, hdrName, kInvalidSym, m_ast.spans[decl]);
                if (!hdr) {
                    continue;
                }

                const uint32_t s = m_ast.a[decl];
                const uint32_t c = m_ast.b[decl];
                // Register struct, enum, const, and dispatch overlay items first.
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId item = listItem(s, i);
                    if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::OverlayItem) {
                        continue;
                    }
                    const std::string_view kind = m_strings.view(m_ast.a[item]);
                    if (kind != "fn") {
                        processOverlayTypeItem(modId, isPub, *hdr, item);
                    }
                }
                // Register function wrapper overlay items next.
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId item = listItem(s, i);
                    if (item == kInvalidNode || m_ast.kinds[item] != NodeKind::OverlayItem) {
                        continue;
                    }
                    const std::string_view kind = m_strings.view(m_ast.a[item]);
                    if (kind == "fn") {
                        processOverlayFnItem(modId, isPub, *hdr, item);
                    }
                }
            }
        }
    }

    std::string cppAbiTypeName(TypeId tid) const
    {
        switch (m_out.types.kindOf(tid)) {
        case TypeKind::Unit:
            return "void";
        case TypeKind::Bool:
            return "bool";
        case TypeKind::I8:
            return "int8_t";
        case TypeKind::I16:
            return "int16_t";
        case TypeKind::I32:
            return "int32_t";
        case TypeKind::I64:
            return "int64_t";
        case TypeKind::ISize:
            return "ptrdiff_t";
        case TypeKind::U8:
            return "uint8_t";
        case TypeKind::U16:
            return "uint16_t";
        case TypeKind::U32:
            return "uint32_t";
        case TypeKind::U64:
            return "uint64_t";
        case TypeKind::USize:
            return "size_t";
        case TypeKind::F32:
            return "float";
        case TypeKind::F64:
            return "double";
        case TypeKind::CStr:
            return "const char*";
        case TypeKind::Enum:
            return "int32_t";
        case TypeKind::Struct: {
            const auto& si = m_out.types.structInfo(tid);
            if (si.isCppOpaque || si.isOpaque) {
                return "void*";
            }
            if (si.isCppByValue) {
                return "stria_cpp_abi_" + std::to_string(tid);
            }
            return "void*";
        }
        case TypeKind::Array: {
            const auto& ai = m_out.types.arrayInfo(tid);
            return "stria_cpp_arr_" + std::to_string(tid) + "_" + std::to_string(ai.length);
        }
        case TypeKind::CPtr: {
            const auto& cp = m_out.types.cPtrInfo(tid);
            const std::string inner = (cp.pointee == kUnitType) ? "void" : cppAbiTypeName(cp.pointee);
            return inner + (cp.isMut ? "*" : " const*");
        }
        default:
            return "void*";
        }
    }

    void emitCppAbiArrayDefs(std::ostream& cpp, TypeId tid, std::unordered_set<TypeId>& emitted) const
    {
        if (tid == kErrorType || !emitted.insert(tid).second) {
            return;
        }
        const TypeKind k = m_out.types.kindOf(tid);
        if (k == TypeKind::Array) {
            const auto& ai = m_out.types.arrayInfo(tid);
            emitCppAbiArrayDefs(cpp, ai.elem, emitted);
            cpp << "struct " << cppAbiTypeName(tid) << " { " << cppAbiTypeName(ai.elem) << " data[" << ai.length
                << "]; };\n";
        } else if (k == TypeKind::Struct) {
            for (const auto& f : m_out.types.structInfo(tid).fields) {
                emitCppAbiArrayDefs(cpp, f.type, emitted);
            }
        }
    }

    void generateCppBridgeSource()
    {
        if (m_cppImportHeaders.empty() && m_out.cppBridgeFns.empty() && m_cppOpaqueTypes.empty()
            && m_cppByValueTypes.empty()) {
            return;
        }

        std::ostringstream cpp;
        cpp << "// Generated by Stria compiler (C++23 FFI bridge).\n"
            << "#include <cstddef>\n"
            << "#include <cstdint>\n"
            << "#include <cstring>\n"
            << "#include <exception>\n"
            << "#include <new>\n"
            << "#include <span>\n"
            << "#include <string_view>\n"
            << "#include <type_traits>\n\n";

        for (const auto& h : m_cppImportHeaders) {
            if (!isSafeHeaderIncludePath(h)) {
                continue;
            }
            cpp << "#include \"" << h << "\"\n";
        }
        cpp << "\nstruct stria_cpp_error_abi {\n"
            << "    int32_t code;\n"
            << "    uint8_t msg[256];\n"
            << "    uint16_t len;\n"
            << "};\n"
            << "static_assert(sizeof(stria_cpp_error_abi) == 264u, \"CppError ABI size mismatch\");\n\n"
            << "static inline void stria_fill_cpp_error(stria_cpp_error_abi* err, int32_t code, const char* what) "
               "noexcept {\n"
            << "    if (!err) return;\n"
            << "    std::memset(err, 0, sizeof(*err));\n"
            << "    err->code = code;\n"
            << "    if (what) {\n"
            << "        const size_t n = std::strlen(what);\n"
            << "        const size_t copy_n = (n < 255u) ? n : 255u;\n"
            << "        std::memcpy(err->msg, what, copy_n);\n"
            << "        err->msg[copy_n] = 0;\n"
            << "        err->len = static_cast<uint16_t>(copy_n);\n"
            << "    }\n"
            << "}\n\n";

        // Emit array helper structs used by any by-value C++ struct or bridge parameter.
        std::unordered_set<TypeId> emittedAbiArrays;
        for (TypeId tid : m_cppByValueTypes) {
            emitCppAbiArrayDefs(cpp, tid, emittedAbiArrays);
        }
        for (const auto& bf : m_out.cppBridgeFns) {
            for (TypeId pty : bf.paramTypes) {
                emitCppAbiArrayDefs(cpp, pty, emittedAbiArrays);
            }
            emitCppAbiArrayDefs(cpp, bf.returnType, emittedAbiArrays);
        }

        // Emit by-value C++ struct ABI mirrors and static_assert checks.
        for (TypeId tid : m_cppByValueTypes) {
            const auto& si = m_out.types.structInfo(tid);
            cpp << "struct stria_cpp_abi_" << tid << " {\n";
            for (const auto& f : si.fields) {
                cpp << "    " << cppAbiTypeName(f.type) << " f_" << m_strings.view(f.name) << ";\n";
            }
            cpp << "};\n"
                << "static_assert(std::is_trivially_copyable_v<" << si.cppFullName
                << ">, \"by-value C++ struct must be trivially copyable\");\n"
                << "static_assert(std::is_standard_layout_v<" << si.cppFullName
                << ">, \"by-value C++ struct must be standard layout\");\n"
                << "static_assert(sizeof(" << si.cppFullName << ") == sizeof(stria_cpp_abi_" << tid
                << "), \"by-value C++ struct size mismatch\");\n"
                << "static_assert(alignof(" << si.cppFullName << ") == alignof(stria_cpp_abi_" << tid
                << "), \"by-value C++ struct alignment mismatch\");\n";
            for (const auto& f : si.fields) {
                const std::string_view fn = m_strings.view(f.name);
                cpp << "static_assert(offsetof(" << si.cppFullName << ", " << fn << ") == offsetof(stria_cpp_abi_"
                    << tid << ", f_" << fn << "), \"by-value C++ struct field offset mismatch\");\n";
            }
            cpp << "\n";
        }

        // Emit extern "C" destructors for boxed C++ opaque classes.
        for (TypeId tid : m_cppOpaqueTypes) {
            const auto& si = m_out.types.structInfo(tid);
            cpp << "extern \"C\" void " << si.cppDestroySymbol << "(void* raw) noexcept {\n"
                << "    delete static_cast<" << si.cppFullName << "*>(raw);\n"
                << "}\n\n";
        }

        // Emit extern "C" exception-catching bridge functions.
        for (const auto& bf : m_out.cppBridgeFns) {
            cpp << "extern \"C\" bool " << bf.bridgeSymbol << "(";
            bool wrote = false;
            auto comma = [&]() {
                if (wrote) {
                    cpp << ", ";
                }
                wrote = true;
            };
            if (bf.isMethod && !bf.isStaticMethod) {
                comma();
                cpp << "void* _self";
            }
            for (size_t i = 0; i < bf.paramTypes.size(); ++i) {
                const TypeId pty = bf.paramTypes[i];
                const bool pIsOpaque =
                    (m_out.types.kindOf(pty) == TypeKind::Struct
                     && (m_out.types.structInfo(pty).isCppOpaque || m_out.types.structInfo(pty).isOpaque));
                const bool pIsMutRef =
                    (i < bf.paramIsRef.size() && bf.paramIsRef[i] && !bf.paramIsConstRef[i] && !pIsOpaque);
                if (bf.paramIsStringView[i]) {
                    comma();
                    cpp << "const uint8_t* _p" << i << "_data";
                    comma();
                    cpp << "size_t _p" << i << "_len";
                } else if (bf.paramIsSpan[i]) {
                    const auto& vs = m_out.types.viewSliceInfo(pty);
                    comma();
                    cpp << (vs.isMut ? "" : "const ") << cppAbiTypeName(vs.elem) << "* _p" << i << "_data";
                    comma();
                    cpp << "size_t _p" << i << "_len";
                } else if (pIsMutRef) {
                    comma();
                    cpp << cppAbiTypeName(pty) << "* _p" << i;
                } else {
                    comma();
                    cpp << cppAbiTypeName(pty) << " _p" << i;
                }
            }
            const bool hasRetOut = (bf.returnType != kUnitType && bf.returnType != kErrorType);
            if (hasRetOut) {
                comma();
                cpp << cppAbiTypeName(bf.returnType) << "* _ret_out";
            }
            comma();
            cpp << "stria_cpp_error_abi* _err_out) noexcept {\n"
                << "    try {\n";

            // Prepare C++ call argument expressions and optional write-backs for non-const references.
            std::vector<std::string> callArgs;
            std::vector<std::string> postCallWritebacks;
            for (size_t i = 0; i < bf.paramTypes.size(); ++i) {
                const TypeId pty = bf.paramTypes[i];
                const bool pIsOpaque =
                    (m_out.types.kindOf(pty) == TypeKind::Struct
                     && (m_out.types.structInfo(pty).isCppOpaque || m_out.types.structInfo(pty).isOpaque));
                const bool pIsRef = (i < bf.paramIsRef.size() && bf.paramIsRef[i]);
                const bool pIsConstRef = (i < bf.paramIsConstRef.size() && bf.paramIsConstRef[i]);
                const bool pIsMutRef = pIsRef && !pIsConstRef && !pIsOpaque;
                const std::string& enumFull =
                    (i < bf.paramCppEnumTypes.size()) ? bf.paramCppEnumTypes[i] : std::string{};
                if (bf.paramIsStringView[i]) {
                    callArgs.push_back("std::string_view(reinterpret_cast<const char*>(_p" + std::to_string(i)
                                       + "_data), _p" + std::to_string(i) + "_len)");
                } else if (bf.paramIsSpan[i]) {
                    const auto& vs = m_out.types.viewSliceInfo(pty);
                    const std::string elemT = std::string(vs.isMut ? "" : "const ") + cppAbiTypeName(vs.elem);
                    callArgs.push_back("std::span<" + elemT + ">(_p" + std::to_string(i) + "_data, _p"
                                       + std::to_string(i) + "_len)");
                } else if (m_out.types.kindOf(pty) == TypeKind::Struct && m_out.types.structInfo(pty).isCppByValue) {
                    const auto& si = m_out.types.structInfo(pty);
                    cpp << "        " << si.cppFullName << " _cv" << i << "{};\n"
                        << "        std::memcpy(&_cv" << i << ", " << (pIsMutRef ? "_p" : "&_p") << i << ", sizeof("
                        << si.cppFullName << "));\n";
                    callArgs.push_back("_cv" + std::to_string(i));
                    if (pIsMutRef) {
                        postCallWritebacks.push_back("std::memcpy(_p" + std::to_string(i) + ", &_cv" + std::to_string(i)
                                                     + ", sizeof(" + si.cppFullName + "));");
                    }
                } else if (pIsOpaque) {
                    const auto& si = m_out.types.structInfo(pty);
                    const std::string qual = pIsConstRef ? ("const " + si.cppFullName + "*") : (si.cppFullName + "*");
                    callArgs.push_back("*static_cast<" + qual + ">(_p" + std::to_string(i) + ")");
                } else if (!enumFull.empty()) {
                    if (pIsMutRef) {
                        cpp << "        " << enumFull << " _ev" << i << " = static_cast<" << enumFull << ">(*_p" << i
                            << ");\n";
                        callArgs.push_back("_ev" + std::to_string(i));
                        postCallWritebacks.push_back("*_p" + std::to_string(i) + " = static_cast<int32_t>(_ev"
                                                     + std::to_string(i) + ");");
                    } else {
                        callArgs.push_back("static_cast<" + enumFull + ">(_p" + std::to_string(i) + ")");
                    }
                } else if (pIsMutRef) {
                    callArgs.push_back("*_p" + std::to_string(i));
                } else {
                    callArgs.push_back("_p" + std::to_string(i));
                }
            }

            std::string argList;
            for (size_t i = 0; i < callArgs.size(); ++i) {
                if (i > 0) {
                    argList += ", ";
                }
                argList += callArgs[i];
            }

            if (bf.isCtor) {
                cpp << "        auto* _obj = new " << bf.cppOwnerType << "(" << argList << ");\n"
                    << "        *_ret_out = static_cast<void*>(_obj);\n";
            } else {
                std::string callExpr;
                if (bf.isMethod && !bf.isStaticMethod) {
                    callExpr =
                        "static_cast<" + bf.cppOwnerType + "*>(_self)->" + bf.cppCallTarget + "(" + argList + ")";
                } else {
                    callExpr = bf.cppCallTarget + "(" + argList + ")";
                }
                if (!hasRetOut) {
                    cpp << "        " << callExpr << ";\n";
                } else if (m_out.types.kindOf(bf.returnType) == TypeKind::Struct
                           && m_out.types.structInfo(bf.returnType).isCppByValue) {
                    const auto& si = m_out.types.structInfo(bf.returnType);
                    cpp << "        auto _r = " << callExpr << ";\n"
                        << "        std::memcpy(_ret_out, &_r, sizeof(" << si.cppFullName << "));\n";
                } else if (m_out.types.kindOf(bf.returnType) == TypeKind::Struct
                           && m_out.types.structInfo(bf.returnType).isCppOpaque) {
                    const auto& si = m_out.types.structInfo(bf.returnType);
                    cpp << "        auto* _r = new " << si.cppFullName << "(" << callExpr << ");\n"
                        << "        *_ret_out = static_cast<void*>(_r);\n";
                } else {
                    cpp << "        *_ret_out = static_cast<" << cppAbiTypeName(bf.returnType) << ">(" << callExpr
                        << ");\n";
                }
            }
            for (const auto& wb : postCallWritebacks) {
                cpp << "        " << wb << "\n";
            }

            cpp << "        return true;\n"
                << "    } catch (const std::exception& e) {\n"
                << "        stria_fill_cpp_error(_err_out, 1, e.what());\n"
                << "        return false;\n"
                << "    } catch (...) {\n"
                << "        stria_fill_cpp_error(_err_out, -1, \"unknown C++ exception\");\n"
                << "        return false;\n"
                << "    }\n"
                << "}\n\n";
        }

        m_out.cppBridgeSource = cpp.str();
    }
};

} // namespace

SemaResult checkModule(AstPool& ast, NodeId fileRoot, StringPool& strings, DiagSink& diags)
{
    Program prog;
    LoadedModule mod;
    mod.id = 0;
    mod.fileRoot = fileRoot;
    if (fileRoot != kInvalidNode && fileRoot < ast.names.size() && ast.names[fileRoot] != kInvalidSym) {
        mod.pathSym = ast.names[fileRoot];
        mod.pathStr = std::string(strings.view(mod.pathSym));
    }
    prog.modules.push_back(std::move(mod));
    prog.entryModuleId = 0;
    return checkProgram(ast, prog, strings, diags);
}

SemaResult checkProgram(AstPool& ast, const Program& program, StringPool& strings, DiagSink& diags)
{
    SemaResult result;
    Checker checker(ast, strings, diags, result);
    checker.checkProgram(program);
    return result;
}

} // namespace Stria
