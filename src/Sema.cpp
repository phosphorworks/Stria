// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Sema.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>

namespace Stria {

namespace {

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

TypeId parseNumericSuffixType(std::string_view text)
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
    return kErrorType;
}

TypeId lookupPrimitiveType(std::string_view name)
{
    if (name == "bool")
        return kBoolType;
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
    if (name == "str")
        return kStrType;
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
    return kErrorType;
}

class Checker
{
public:
    Checker(AstPool& ast, const StringPool& strings, DiagSink& diags, SemaResult& out)
        : m_ast(ast)
        , m_strings(strings)
        , m_diags(diags)
        , m_out(out)
    {
        const size_t n = m_ast.kinds.size();
        m_out.nodeTypes.assign(n, kErrorType);
        m_out.nodeTargetKinds.assign(n, TargetKind::None);
        m_out.nodeTargets.assign(n, 0);
        // LocalId 0 = invalid sentinel.
        m_out.locals.push_back(LocalInfo{});
        m_moved.push_back(false);
        initBuiltinCaps();
    }

    void checkProgram(const Program& program)
    {
        m_out.entryModuleId = program.entryModuleId;
        m_entryMod = program.entryModuleId;
        m_modules.clear();
        m_modules.resize(program.modules.size());

        for (size_t i = 0; i < program.modules.size(); ++i) {
            const auto& lm = program.modules[i];
            auto& env = m_modules[i];
            env.id = static_cast<uint32_t>(i);
            env.pathStr = lm.pathStr;
            env.fileRoot = lm.fileRoot;
            for (const auto& imp : lm.imports) {
                env.importAliasToModId[imp.alias] = imp.targetModuleId;
                env.importAliasByStr[m_strings.view(imp.alias)] = imp.targetModuleId;
            }
        }

        // Pass 1a: Register nominal type names and forward type alias declarations in every module.
        for (uint32_t modId = 0; modId < m_modules.size(); ++modId) {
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
                            registerGenericType(modId, name, decl, isPub);
                        } else {
                            StructInfo info;
                            info.name = name;
                            info.declNode = decl;
                            info.moduleId = modId;
                            info.isPub = isPub;
                            info.isLinear = (m_ast.flags[decl] & kFlagLinear) != 0;
                            info.isView = (m_ast.flags[decl] & kFlagView) != 0;
                            info.isFlat = hasAttr(decl, "flat");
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
        for (uint32_t modId = 0; modId < m_modules.size(); ++modId) {
            m_curMod = modId;
            for (NodeId decl : m_modules[modId].topDecls) {
                if (m_ast.kinds[decl] == NodeKind::TypeDecl && !hasGenParams(decl)) {
                    if ((m_ast.flags[decl] & kFlagDistinct) != 0) {
                        const TypeId tid = m_out.nodeTypes[decl];
                        if (m_out.types.kindOf(tid) == TypeKind::Distinct) {
                            m_out.types.distinctInfo(tid).underlying = resolveType(m_ast.c[decl]);
                        }
                    } else {
                        (void)resolveAliasInModule(modId, m_ast.names[decl]);
                    }
                }
            }
        }

        // Pass 1b: Resolve struct fields, table columns, enum variants, constants, and fn signatures.
        for (uint32_t modId = 0; modId < m_modules.size(); ++modId) {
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
                    m_out.consts.push_back(ConstDeclInfo{name, decl, modId, ty, isPub});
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
                    if (hasGenParams(decl)) {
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
                        pi.type = resolveType(m_ast.a[item]);
                        const uint32_t pf = m_ast.flags[item];
                        if ((pf & kFlagInout) != 0) {
                            pi.mode = ParamMode::Inout;
                        } else if ((pf & kFlagMove) != 0) {
                            pi.mode = ParamMode::Move;
                        } else {
                            pi.mode = ParamMode::In;
                        }
                        setNode(item, pi.type);
                        fn.params.push_back(pi);
                    }
                    resolveFnEffects(decl, fn.needsCaps, fn.failTypes, fn.errorType);
                    if (modId == m_entryMod && m_strings.view(name) == "main" && fn.hasBody) {
                        if (!fn.params.empty() || (fn.returnType != kUnitType && fn.returnType != kI32Type)) {
                            m_diags.error("E_SEMA_MAIN_SIGNATURE", m_ast.spans[decl],
                                          "'main' must take no parameters and return '()' or 'i32'");
                        }
                        for (CapId req : fn.needsCaps) {
                            if (req >= kFirstUserCap) {
                                m_diags.error("E_SEMA_MAIN_USER_CAP", m_ast.spans[decl],
                                              "'main' cannot require user capability '" + m_out.caps[req].nameStr + "'",
                                              "bind it inside 'main' with `with " + m_out.caps[req].nameStr
                                                  + " = ... { ... }`");
                            }
                        }
                    }
                    const auto fnIdx = static_cast<uint32_t>(m_out.fns.size());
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
                    (void)resolveCapsetInModule(modId, m_ast.names[decl]);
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

        // Pass 1c: Detect cyclic value types (infinite-size struct/enum/table/tuple/array/option cycles).
        checkTypeCycles(0);
        const uint32_t typesAfterPass1 = m_out.types.count();

        // Pass 2: Check constant initializers and non-generic function bodies.
        for (uint32_t cid = 0; cid < m_out.consts.size(); ++cid) {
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
            m_curMod = m_out.consts[cid].moduleId;
            std::unordered_set<uint32_t> visiting{cid};
            int64_t folded = 0;
            bool hasSigned = false;
            validateConstExpr(m_ast.b[m_out.consts[cid].declNode], visiting, folded, hasSigned);
        }

        const uint32_t nonGenericFnCount = static_cast<uint32_t>(m_out.fns.size());
        for (uint32_t fnIdx = 0; fnIdx < nonGenericFnCount; ++fnIdx) {
            if (!m_out.fns[fnIdx].hasBody) {
                continue;
            }
            m_curMod = m_out.fns[fnIdx].moduleId;
            checkFnBody(fnIdx);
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

        // Re-check value-type cycles if Pass 2 or monomorphization created new generic struct/enum/distinct types.
        if (m_out.types.count() > typesAfterPass1) {
            checkTypeCycles(typesAfterPass1);
        }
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
        NodeId fileRoot = kInvalidNode;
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

    struct DeferEntry
    {
        NodeId expr = kInvalidNode;
        Span span{};
        bool isErrOnly = false;
        std::vector<uint32_t> readLocals;
        std::vector<uint32_t> movedLocals;
    };

    struct Scope
    {
        std::unordered_map<SymId, uint32_t> locals;
        std::vector<uint32_t> declaredLocals;
        std::vector<DeferEntry> defers;
    };

    struct LoopFrame
    {
        SymId label = kInvalidSym;
        size_t scopeDepth = 0;
        bool isForLoop = false;
        std::vector<bool> movedBefore;
        std::vector<bool> movedAtBreak;
        bool sawBreak = false;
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
                    if (!m_out.types.isAffine(et)) {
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
    const StringPool& m_strings;
    DiagSink& m_diags;
    SemaResult& m_out;

    std::vector<ModuleEnv> m_modules;
    uint32_t m_curMod = 0;
    uint32_t m_entryMod = 0;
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
        std::unordered_set<uint32_t> locals;
    };

    struct PlaceMutInfo
    {
        bool isPlace = false;
        bool isMut = false;
        bool crossedViewSlice = false;
        uint32_t rootLocal = 0;
    };

    std::vector<Scope> m_scopes;
    std::vector<bool> m_moved; // Always matches m_out.locals.size(); never shrinks.
    std::vector<LoopFrame> m_loops;
    std::vector<CallArgTracker> m_callArgTrackers;
    std::vector<CallArgTracker> m_mutatedTrackers;
    std::vector<size_t> m_liveLinearTempScopes;
    std::unordered_set<CapId> m_activeCaps;
    std::vector<TypeId> m_curFailTypes;
    TypeId m_curErrorType = kErrorType;
    uint32_t m_curFnIdx = std::numeric_limits<uint32_t>::max();
    uint32_t m_deferDepth = 0;
    size_t m_deferLoopFloor = 0;
    TypeId m_curReturnType = kUnitType;

    void recordMutatedLocal(uint32_t lid)
    {
        if (lid == 0) {
            return;
        }
        for (auto& tr : m_mutatedTrackers) {
            if (lid < tr.outerLocalLimit) {
                tr.locals.insert(lid);
            }
        }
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
                const NodeId init = m_ast.b[m_out.consts[cit->second].declNode];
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
        return b == "Plain" || b == "BitValid" || b == "ZeroValid" || b == "Affine" || b == "ArenaSafe" || b == "Flat";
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
            info.isFlat = hasAttr(decl, "flat");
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
                if (!m_out.types.structInfo(result).isLinear && fty != kErrorType && m_out.types.isLinear(fty)) {
                    m_diags.error("E_SEMA_LINEAR_FIELD", useSpan,
                                  "struct '" + m_out.types.format(result, m_strings) + "' has linear field '"
                                      + std::string(m_strings.view(fname)) + "' and must be declared `linear struct`");
                }
                m_out.types.structInfo(result).fields.push_back(FieldInfo{fname, fty, false});
            }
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
                m_out.types.distinctInfo(result).underlying = resolveType(m_ast.c[decl]);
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
            } else {
                pi.mode = ParamMode::In;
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
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_SEMA_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                return;
            }
            validateConstExpr(m_ast.b[m_out.consts[targetCid].declNode], visiting, signedOut, hasSigned);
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
        m_diags.error("E_SEMA_CONST_EXPR", m_ast.spans[id],
                      "constant initializer must be a literal, unary expression, or constant reference in Stage 0");
    }

    uint32_t addLocal(SymId name, TypeId type, Span sp, bool isMut, bool isInoutParam, bool isParam)
    {
        const auto id = static_cast<uint32_t>(m_out.locals.size());
        m_out.locals.push_back(LocalInfo{name, type, sp, isMut, isInoutParam, isParam});
        m_moved.resize(m_out.locals.size(), false);
        m_moved[id] = false;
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

    std::vector<bool> checkExitEdge(size_t targetScopeDepth, bool isErrorExit, Span exitSpan)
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
                    }
                }
                for (uint32_t ml : dit->movedLocals) {
                    if (ml < sim.size() && sim[ml]) {
                        m_diags.error("E_SEMA_DEFER_USE_AFTER_MOVE", dit->span,
                                      "deferred action moves '" + std::string(m_strings.view(m_out.locals[ml].name))
                                          + "' after it was already moved");
                    } else if (ml < sim.size()) {
                        sim[ml] = true;
                    }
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
        return sim;
    }

    void checkNeedsSatisfied(const std::vector<CapId>& required, Span callSpan, std::string_view calleeDesc)
    {
        for (CapId capId : required) {
            if (!m_activeCaps.contains(capId)) {
                const std::string& capName = m_out.caps[capId].nameStr;
                m_diags.error("E_SEMA_MISSING_CAP", callSpan,
                              "call to '" + std::string(calleeDesc) + "' requires capability '" + capName + "'",
                              "add `needs " + capName + "` to the enclosing function or bind it with `with " + capName
                                  + " = ... { ... }`");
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
            restoreMovedPrefix(checkExitEdge(m_scopes.size() - 1, /*isErrorExit=*/false, exitSpan));
        }
        m_scopes.pop_back();
    }

    TypeId resolveType(NodeId node)
    {
        if (node == kInvalidNode) {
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
            const TypeId prim = lookupPrimitiveType(name);
            if (prim != kErrorType) {
                if (argCount > 0) {
                    m_diags.error("E_SEMA_GENERIC_ARITY", m_ast.spans[node],
                                  "primitive type '" + std::string(name) + "' takes no generic arguments");
                }
                setNode(node, prim);
                return prim;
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
        default:
            m_diags.error("E_SEMA_UNSUPPORTED_TYPE", m_ast.spans[node],
                          "type form is not yet supported in Stage 0 Milestone 2");
            return kErrorType;
        }
    }

    bool typesCompatible(TypeId expected, TypeId actual) const
    {
        if (expected == kErrorType || actual == kErrorType) {
            return true;
        }
        if (actual == kNeverType) {
            return true;
        }
        return expected == actual;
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

    void checkFnBody(uint32_t fnIdx)
    {
        m_curFnIdx = fnIdx;
        m_curReturnType = m_out.fns[fnIdx].returnType;
        m_curFailTypes = m_out.fns[fnIdx].failTypes;
        m_curErrorType = m_out.fns[fnIdx].errorType;
        m_activeCaps.clear();
        for (CapId cid : m_out.fns[fnIdx].needsCaps) {
            m_activeCaps.insert(cid);
        }
        m_loops.clear();
        m_liveLinearTempScopes.clear();
        m_deferDepth = 0;
        m_deferLoopFloor = 0;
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
            const uint32_t lid = addLocal(p.name, p.type, m_ast.spans[item], isMut, p.mode == ParamMode::Inout, true);
            p.localId = lid;
            setNode(item, p.type, TargetKind::Local, lid);
        }

        const NodeId body = m_ast.d[decl];
        const TypeId bodyTy = checkBlock(body, m_curReturnType);
        if (m_curReturnType != kUnitType) {
            checkAssignable(m_curReturnType, bodyTy, m_ast.spans[body], "function return");
        }
        popScope(m_ast.spans[body], /*checkNormalExit=*/bodyTy != kNeverType);
        m_curFnIdx = std::numeric_limits<uint32_t>::max();
        m_curFailTypes.clear();
        m_curErrorType = kErrorType;
        m_activeCaps.clear();
    }

    TypeId checkBlock(NodeId blk, TypeId expected)
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return kErrorType;
        }
        pushScope();
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        TypeId result = kUnitType;
        bool diverged = false;
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            const bool isLast = (i + 1 == c);
            const TypeId stTy = checkStmt(st, isLast ? expected : kUnitType, isLast);
            if (stTy == kNeverType) {
                diverged = true;
            }
            result = stTy;
        }
        if (diverged) {
            result = kNeverType;
        }
        popScope(m_ast.spans[blk], /*checkNormalExit=*/!diverged);
        setNode(blk, result);
        return result;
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
            consumeValueIfAffine(init);
            bindPattern(pat, bindTy, false);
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
            consumeValueIfAffine(init);
            const uint32_t lid = addLocal(name, bindTy, m_ast.spans[st], true, false, false);
            setNode(st, (initTy == kNeverType) ? kNeverType : bindTy, TargetKind::Local, lid);
            return (initTy == kNeverType) ? kNeverType : kUnitType;
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const bool isBareIdent = (m_ast.kinds[lhs] == NodeKind::IdentExpr);
            const TypeId lhsTy = checkExpr(lhs, kErrorType, /*forPlaceWrite=*/true);
            const uint32_t rootLocal = checkMutablePlace(lhs);
            const bool lhsRootWasMoved = (rootLocal != 0 && rootLocal < m_moved.size() && m_moved[rootLocal]);

            // Runtime evaluates LHS place first, then RHS; forbid mutating/moving a projected LHS root during RHS.
            m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
            const TypeId rhsHint = (lhsTy == kNeverType) ? kErrorType : lhsTy;
            const TypeId rhsTy = checkExpr(rhs, rhsHint);
            if (lhsTy != kNeverType) {
                checkAssignable(lhsTy, rhsTy, m_ast.spans[rhs], "assignment");
            }
            consumeValueIfAffine(rhs);
            const auto rhsMutated = std::move(m_mutatedTrackers.back().locals);
            m_mutatedTrackers.pop_back();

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

            recordMutatedLocal(rootLocal);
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
            const bool isErrOnly = (m_ast.kinds[st] == NodeKind::ErrDeferStmt);
            const size_t outerLocalLimit = m_out.locals.size();
            const std::vector<bool> savedMoved = m_moved;
            const size_t prevLoopFloor = m_deferLoopFloor;
            if (m_deferDepth == 0) {
                m_deferLoopFloor = m_loops.size();
            }
            ++m_deferDepth;
            m_callArgTrackers.push_back(CallArgTracker{outerLocalLimit, {}});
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
            const auto touchedReads = std::move(m_callArgTrackers.back().locals);
            m_callArgTrackers.pop_back();
            --m_deferDepth;
            m_deferLoopFloor = prevLoopFloor;

            DeferEntry entry;
            entry.expr = expr;
            entry.span = m_ast.spans[st];
            entry.isErrOnly = isErrOnly;
            for (size_t lid = 1; lid < outerLocalLimit && lid < m_moved.size(); ++lid) {
                if (!savedMoved[lid] && m_moved[lid]) {
                    entry.movedLocals.push_back(static_cast<uint32_t>(lid));
                }
            }
            for (uint32_t rl : touchedReads) {
                if (std::find(entry.movedLocals.begin(), entry.movedLocals.end(), rl) == entry.movedLocals.end()) {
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
            const uint32_t bs = m_ast.a[st];
            const uint32_t bc = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            std::vector<CapId> boundCaps;
            bool diverged = false;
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
                const TypeId expectedHandler = m_out.caps[cid].handlerType;
                const TypeId valTy = checkExpr(valNode, expectedHandler);
                if (valTy == kNeverType) {
                    diverged = true;
                }
                checkAssignable(expectedHandler, valTy, m_ast.spans[valNode],
                                "'with " + m_out.caps[cid].nameStr + "' capability binding");
                setNode(bind, expectedHandler, TargetKind::CapHandlerLit, cid);
                boundCaps.push_back(cid);
            }
            const auto savedCaps = m_activeCaps;
            for (CapId cid : boundCaps) {
                m_activeCaps.insert(cid);
            }
            const TypeId bodyTy = checkBlock(body, isTail ? expected : kUnitType);
            m_activeCaps = savedCaps;
            const TypeId resTy = (diverged || bodyTy == kNeverType) ? kNeverType : (isTail ? bodyTy : kUnitType);
            setNode(st, resTy);
            return resTy;
        }
        case NodeKind::ReturnStmt: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[st],
                              "'return' is forbidden inside a 'defer' or 'errdefer' statement");
            }
            const NodeId val = m_ast.a[st];
            TypeId valTy = kUnitType;
            if (val != kInvalidNode) {
                valTy = checkExpr(val, m_curReturnType);
                checkAssignable(m_curReturnType, valTy, m_ast.spans[val], "return statement");
                consumeValueIfAffine(val);
            } else if (m_curReturnType != kUnitType && m_curReturnType != kErrorType) {
                m_diags.error("E_SEMA_MISSING_RETURN_VALUE", m_ast.spans[st],
                              "expected return value of type '" + m_out.types.format(m_curReturnType, m_strings) + "'");
            }
            if (valTy != kNeverType) {
                (void)checkExitEdge(0, /*isErrorExit=*/false, m_ast.spans[st]);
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
                }
            }
            TypeId brkValTy = kUnitType;
            if (m_ast.a[st] != kInvalidNode) {
                brkValTy = checkExpr(m_ast.a[st], kErrorType);
            }
            if (hasLoop && brkValTy != kNeverType) {
                const size_t targetDepth = m_loops[lfIdx].scopeDepth;
                const std::vector<bool> afterBreak = checkExitEdge(targetDepth, /*isErrorExit=*/false, m_ast.spans[st]);
                LoopFrame& frame = m_loops[lfIdx];
                if (!frame.sawBreak) {
                    frame.movedAtBreak = afterBreak;
                    frame.sawBreak = true;
                } else {
                    checkLinearBranchAgreement(frame.movedAtBreak, afterBreak, frame.movedBefore.size(),
                                               m_ast.spans[st], "'break' paths");
                    mergeMovedIntoPrefix(frame.movedAtBreak, afterBreak);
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
                    const std::vector<bool> afterCont =
                        checkExitEdge(lf->scopeDepth, /*isErrorExit=*/false, m_ast.spans[st]);
                    checkLoopBackEdgeMoves(m_loops[lfIdx], afterCont, m_ast.spans[st]);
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
            if (isInoutFor) {
                m_diags.error("E_SEMA_UNSUPPORTED_FOR_INOUT", m_ast.spans[st],
                              "'for inout' is not yet supported in Stage 0 Milestone 2");
            }
            TypeId elemTy = kErrorType;
            bool iterDiverged = false;
            if (iter != kInvalidNode && m_ast.kinds[iter] == NodeKind::RangeExpr) {
                elemTy = checkRangeExpr(iter);
                if (elemTy == kNeverType) {
                    iterDiverged = true;
                }
            } else {
                const TypeId iterTy = checkExpr(iter, kErrorType);
                if (iterTy == kNeverType) {
                    iterDiverged = true;
                    elemTy = kNeverType;
                } else if (m_out.types.kindOf(iterTy) == TypeKind::Array) {
                    elemTy = m_out.types.arrayInfo(iterTy).elem;
                    if (elemTy != kErrorType && !m_out.types.isPlain(elemTy)) {
                        m_diags.error("E_SEMA_FOR_NON_PLAIN", m_ast.spans[iter],
                                      "cannot iterate by value over array of non-Plain type '"
                                          + m_out.types.format(elemTy, m_strings) + "'");
                    }
                } else if (m_out.types.kindOf(iterTy) == TypeKind::ViewSlice) {
                    elemTy = m_out.types.viewSliceInfo(iterTy).elem;
                    if (elemTy != kErrorType && !m_out.types.isPlain(elemTy)) {
                        m_diags.error("E_SEMA_FOR_NON_PLAIN", m_ast.spans[iter],
                                      "cannot iterate by value over slice of non-Plain type '"
                                          + m_out.types.format(elemTy, m_strings) + "'");
                    }
                } else if (iterTy != kErrorType) {
                    m_diags.error("E_SEMA_NOT_ITERABLE", m_ast.spans[iter],
                                  "type '" + m_out.types.format(iterTy, m_strings) + "' is not iterable in 'for' loop");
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
            const bool iterColWasMoved = (iterColRoot != 0 && iterColRoot < m_moved.size() && m_moved[iterColRoot]);
            pushScope();
            bindPattern(pat, elemTy, false);
            const std::vector<bool> saved = m_moved;
            m_loops.push_back(LoopFrame{kInvalidSym, m_scopes.size(), /*isForLoop=*/true, saved, {}, false});
            if (iterColRoot != 0) {
                m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
            }
            const TypeId bodyTy = checkBlock(body, kUnitType);
            if (iterColRoot != 0) {
                const auto bodyMutated = std::move(m_mutatedTrackers.back().locals);
                m_mutatedTrackers.pop_back();
                if (bodyMutated.contains(iterColRoot)) {
                    if (!iterColWasMoved && iterColRoot < m_moved.size() && m_moved[iterColRoot]) {
                        m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[body],
                                      "cannot move '" + std::string(m_strings.view(m_out.locals[iterColRoot].name))
                                          + "' while iterating over its column");
                    } else {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[body],
                                      "cannot mutate '" + std::string(m_strings.view(m_out.locals[iterColRoot].name))
                                          + "' while iterating over its column");
                    }
                }
            }
            if (bodyTy != kNeverType) {
                checkLoopBackEdgeMoves(m_loops.back(), m_moved, m_ast.spans[body]);
            }
            if (m_loops.back().sawBreak) {
                checkLinearBranchAgreement(saved, m_loops.back().movedAtBreak, saved.size(), m_ast.spans[body],
                                           "'for' loop exit");
            }
            std::vector<bool> afterFor = saved;
            if (bodyTy != kNeverType) {
                mergeMovedIntoPrefix(afterFor, m_moved);
            }
            if (m_loops.back().sawBreak) {
                mergeMovedIntoPrefix(afterFor, m_loops.back().movedAtBreak);
            }
            m_loops.pop_back();
            popScope(m_ast.spans[body], /*checkNormalExit=*/false);
            restoreMovedPrefix(afterFor);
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
        if (ty == kErrorType || m_out.types.isPlain(ty)) {
            return;
        }
        NodeId target = expr;
        if (m_ast.kinds[target] == NodeKind::MoveExpr) {
            target = m_ast.a[target];
        }
        if (m_ast.kinds[target] == NodeKind::IdentExpr) {
            const uint32_t lid = lookupLocal(m_ast.names[target]);
            if (lid != 0 && lid < m_moved.size()) {
                if (m_out.locals[lid].isInoutParam) {
                    m_diags.error("E_SEMA_MOVE_FROM_INOUT", m_ast.spans[expr],
                                  "cannot move out of 'inout' parameter '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "'");
                } else if (m_out.types.isLinear(m_out.locals[lid].type) && m_out.locals[lid].isParam
                           && !m_out.locals[lid].isMut) {
                    m_diags.error("E_SEMA_MOVE_FROM_IN", m_ast.spans[expr],
                                  "cannot move out of borrowed 'in' linear parameter '"
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + "'",
                                  "declare the parameter as `move "
                                      + std::string(m_strings.view(m_out.locals[lid].name)) + ": ...`");
                } else {
                    m_moved[lid] = true;
                    recordMutatedLocal(lid);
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
            m_diags.error("E_SEMA_UNSUPPORTED_PATTERN", m_ast.spans[pat],
                          "unsupported binding pattern in Stage 0 Milestone 2");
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
                     bool allowTempTableCol = false, bool allowFallible = false)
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
                ty = kStrType;
                break;
            case TokenKind::ByteLit:
                ty = kU8Type;
                break;
            case TokenKind::IntLit: {
                const TypeId suf = parseNumericSuffixType(text);
                if (suf != kErrorType) {
                    ty = suf;
                } else if (m_out.types.isInt(expected)) {
                    ty = expected;
                } else {
                    ty = kI32Type;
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
                    if (lid < tr.outerLocalLimit) {
                        tr.locals.insert(lid);
                    }
                }
                if (!forPlaceWrite && lid < m_moved.size() && m_moved[lid]) {
                    m_diags.error("E_SEMA_USE_AFTER_MOVE", m_ast.spans[id],
                                  "use of moved value '" + std::string(m_strings.view(name)) + "'");
                }
                setNode(id, m_out.locals[lid].type, TargetKind::Local, lid);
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
            const std::string_view sv = m_strings.view(name);
            if (curMod().fnByName.contains(name) || curMod().genericFns.contains(name)
                || curMod().typeByName.contains(name) || curMod().genericTypes.contains(name)
                || curMod().capByName.contains(name) || curMod().capsetByName.contains(name)
                || curMod().importAliasToModId.contains(name) || sv == "io" || sv == "Table" || sv == "Option"
                || sv == "ErrorTrace" || lookupBuiltinCap(sv) != kInvalidCap || lookupPrimitiveType(sv) != kErrorType) {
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
            return ot;
        }
        case NodeKind::BinaryExpr:
            return checkBinaryExpr(id, expected);
        case NodeKind::FailExpr: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[id],
                              "'fail' is forbidden inside a 'defer' or 'errdefer' statement");
            }
            const NodeId valNode = m_ast.a[id];
            const TypeId errHint = (m_curFailTypes.size() == 1) ? m_curFailTypes[0] : kErrorType;
            const TypeId et = checkExpr(valNode, errHint);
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
                (void)checkExitEdge(0, /*isErrorExit=*/true, m_ast.spans[id]);
            }
            setNode(id, kNeverType);
            return kNeverType;
        }
        case NodeKind::TryExpr: {
            if (m_deferDepth > 0) {
                m_diags.error("E_SEMA_DEFER_CONTROL_FLOW", m_ast.spans[id],
                              "'?' is forbidden inside a 'defer' or 'errdefer' statement");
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
                (void)checkExitEdge(0, /*isErrorExit=*/true, m_ast.spans[id]);
            }
            setNode(id, okTy);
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
            popScope(m_ast.spans[handler], /*checkNormalExit=*/handlerTy != kNeverType);

            if (lhsTy != kNeverType && handlerTy != kNeverType) {
                checkLinearBranchAgreement(afterOk, m_moved, outerLimit, m_ast.spans[id], "'catch' handler");
                std::vector<bool> merged = afterOk;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
            } else if (lhsTy != kNeverType) {
                restoreMovedPrefix(afterOk);
            }
            if (lhsTy != kErrorType && lhsTy != kNeverType && handlerTy != kErrorType && handlerTy != kNeverType) {
                checkAssignable(lhsTy, handlerTy, m_ast.spans[handler], "'catch' handler");
            }
            const TypeId resTy = (lhsTy == kNeverType) ? handlerTy : lhsTy;
            const auto catchIdx = static_cast<uint32_t>(m_out.catches.size());
            m_out.catches.push_back(CatchInfo{errLid, traceLid, errTy, resTy});
            setNode(id, resTy);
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
            } else {
                restoreMovedPrefix(beforeRhs);
            }
            checkAssignable(inner, rt, m_ast.spans[rhs],
                            "'?"
                            "?' fallback");
            setNode(id, inner);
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
            const size_t outerLimit = m_out.locals.size();
            const TypeId thenTy = checkBlock(thenBlk, (elseNode == kInvalidNode) ? kUnitType : expected);
            const std::vector<bool> afterThen = m_moved;
            if (elseNode == kInvalidNode) {
                if (thenTy == kNeverType) {
                    restoreMovedPrefix(savedMoved);
                } else {
                    checkLinearBranchAgreement(savedMoved, afterThen, outerLimit, m_ast.spans[id], "'if' branch");
                    std::vector<bool> merged = savedMoved;
                    mergeMovedIntoPrefix(merged, afterThen);
                    restoreMovedPrefix(merged);
                }
                const TypeId res = (ct == kNeverType) ? kNeverType : kUnitType;
                setNode(id, res);
                return res;
            }
            restoreMovedPrefix(savedMoved);
            const TypeId elseTy = (m_ast.kinds[elseNode] == NodeKind::Block) ? checkBlock(elseNode, expected)
                                                                             : checkExpr(elseNode, expected);
            if (thenTy != kNeverType && elseTy != kNeverType) {
                checkLinearBranchAgreement(afterThen, m_moved, outerLimit, m_ast.spans[id], "'if' / 'else' branches");
                std::vector<bool> merged = afterThen;
                mergeMovedIntoPrefix(merged, m_moved);
                restoreMovedPrefix(merged);
            } else if (thenTy != kNeverType) {
                restoreMovedPrefix(afterThen);
            }
            if (ct == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            if (thenTy == kNeverType) {
                setNode(id, elseTy);
                return elseTy;
            }
            if (elseTy == kNeverType) {
                setNode(id, thenTy);
                return thenTy;
            }
            checkAssignable(thenTy, elseTy, m_ast.spans[elseNode], "'if' / 'else' branches");
            setNode(id, thenTy);
            return thenTy;
        }
        case NodeKind::LoopExpr: {
            const SymId label = m_ast.names[id];
            const std::vector<bool> saved = m_moved;
            m_loops.push_back(LoopFrame{label, m_scopes.size(), /*isForLoop=*/false, saved, {}, false});
            const TypeId bodyTy = checkBlock(m_ast.a[id], kUnitType);
            if (bodyTy != kNeverType) {
                checkLoopBackEdgeMoves(m_loops.back(), m_moved, m_ast.spans[m_ast.a[id]]);
            }
            if (m_loops.back().sawBreak) {
                restoreMovedPrefix(m_loops.back().movedAtBreak);
            } else {
                std::vector<bool> merged = saved;
                if (bodyTy != kNeverType) {
                    mergeMovedIntoPrefix(merged, m_moved);
                }
                restoreMovedPrefix(merged);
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
            const size_t linTempMark = m_liveLinearTempScopes.size();
            for (uint32_t i = 0; i < c; ++i) {
                const TypeId hint = hasHint ? m_out.types.tupleInfo(expected).elems[i] : kErrorType;
                const NodeId elem = listItem(s, i);
                const TypeId et = checkExpr(elem, hint);
                if (et == kNeverType) {
                    diverged = true;
                }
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
            const TypeId tid = m_out.types.internArray(elemTy, c);
            setNode(id, tid);
            return tid;
        }
        case NodeKind::StructLitExpr:
            return checkStructLit(id, expected);
        case NodeKind::FieldExpr:
            return checkFieldExpr(id, expected, allowTableColAccess, allowTempTableCol);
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
            setNode(id, elems[static_cast<size_t>(idx)]);
            return elems[static_cast<size_t>(idx)];
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            const TypeId bt = checkExpr(base, kErrorType, /*forPlaceWrite=*/false, /*allowTableColAccess=*/false,
                                        /*allowTempTableCol=*/true);
            const uint32_t baseRoot = rootLocalOf(base);
            const bool baseWasMoved = (baseRoot != 0 && baseRoot < m_moved.size() && m_moved[baseRoot]);
            m_mutatedTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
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
            checkAssignable(kUSizeType, it, m_ast.spans[idxNode], "index expression");
            if (bt == kNeverType) {
                setNode(id, kNeverType);
                return kNeverType;
            }
            TypeId elemTy = kErrorType;
            if (bt != kErrorType) {
                if (m_out.types.kindOf(bt) == TypeKind::Array) {
                    elemTy = m_out.types.arrayInfo(bt).elem;
                } else if (m_out.types.kindOf(bt) == TypeKind::ViewSlice) {
                    elemTy = m_out.types.viewSliceInfo(bt).elem;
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
            return elemTy;
        }
        case NodeKind::CallExpr:
            return checkCallExpr(id, expected, allowFallible);
        case NodeKind::GenericApplyExpr: {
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
            lt = checkExpr(lhs, (rt == kNeverType) ? opHint : rt);
        } else {
            lt = checkExpr(lhs, opHint);
            rt = checkExpr(rhs, isShift ? kU32Type : ((lt == kNeverType) ? opHint : lt));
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
            if (isCmp) {
                if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
                    TypeId eqTy = checkTy;
                    while (m_out.types.kindOf(eqTy) == TypeKind::Distinct) {
                        eqTy = m_out.types.distinctInfo(eqTy).underlying;
                    }
                    const bool isUnitEnum = (m_out.types.kindOf(eqTy) == TypeKind::Enum && !enumHasPayload(eqTy));
                    if (!m_out.types.isNumeric(eqTy) && !m_out.types.isEndianInt(eqTy) && eqTy != kBoolType
                        && eqTy != kStrType && !isUnitEnum) {
                        const std::string hint = (m_out.types.kindOf(eqTy) == TypeKind::Enum)
                            ? "use `match` to inspect payload enum variants"
                            : "";
                        m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                      "cannot compare values of type '" + m_out.types.format(checkTy, m_strings) + "'",
                                      hint);
                    }
                } else if (!m_out.types.isNumeric(checkTy)) {
                    m_diags.error("E_SEMA_BINARY_OP", m_ast.spans[id],
                                  "ordered comparison requires numeric operands, got '"
                                      + m_out.types.format(checkTy, m_strings) + "'");
                }
            } else if (isBit || isWrapOrSat || op == TokenKind::Percent) {
                if (!m_out.types.isInt(checkTy)) {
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

    TypeId resolveGenericTypeApply(NodeId id, bool reportErrors)
    {
        const NodeId base = m_ast.c[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];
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
                if (const auto fit = curMod().fnByName.find(fnSym); fit != curMod().fnByName.end()) {
                    fnIdx = fit->second;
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
            if (fnIdx == std::numeric_limits<uint32_t>::max()) {
                m_diags.error("E_SEMA_CAP_HANDLER", m_ast.spans[valNode],
                              "handler for '" + cap.nameStr + "." + fname + "' must be a concrete function name");
                continue;
            }
            const auto& fn = m_out.fns[fnIdx];
            if (!fn.hasBody) {
                m_diags.error("E_SEMA_EXTERN_FN_UNSUPPORTED", m_ast.spans[valNode],
                              "capability handler function '" + std::string(m_strings.view(fn.name)) + "' has no body");
            }
            if (!fn.needsCaps.empty()) {
                m_diags.error("E_SEMA_CAP_HANDLER_NEEDS", m_ast.spans[valNode],
                              "capability handler function '" + std::string(m_strings.view(fn.name))
                                  + "' cannot declare additional 'needs' capabilities");
            }
            if (fn.params.size() != method->params.size()) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "handler '" + std::string(m_strings.view(fn.name)) + "' expects "
                                  + std::to_string(fn.params.size()) + " parameters, but '" + cap.nameStr + "." + fname
                                  + "' requires " + std::to_string(method->params.size()));
            } else {
                for (size_t pi = 0; pi < fn.params.size(); ++pi) {
                    if (fn.params[pi].mode != method->params[pi].mode
                        || !typesCompatible(method->params[pi].type, fn.params[pi].type)) {
                        m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                                      "parameter " + std::to_string(pi + 1) + " of handler '"
                                          + std::string(m_strings.view(fn.name)) + "' does not match '" + cap.nameStr
                                          + "." + fname + "'");
                    }
                }
            }
            if (!typesCompatible(method->returnType, fn.returnType)) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "return type of handler '" + std::string(m_strings.view(fn.name)) + "' does not match '"
                                  + cap.nameStr + "." + fname + "'");
            }
            if (fn.failTypes != method->failTypes) {
                m_diags.error("E_SEMA_CAP_HANDLER_SIG", m_ast.spans[valNode],
                              "'fails' clause of handler '" + std::string(m_strings.view(fn.name))
                                  + "' does not match '" + cap.nameStr + "." + fname + "'");
            }
            setNode(valNode, fn.returnType, TargetKind::Fn, fnIdx);
            setNode(fi, fn.returnType, TargetKind::Fn, fnIdx);
        }
        for (const auto& m : cap.methods) {
            if (!provided.contains(m.nameStr)) {
                m_diags.error("E_SEMA_MISSING_FIELD", m_ast.spans[id],
                              "missing handler for method '" + m.nameStr + "' in capability '" + cap.nameStr + "'");
            }
        }
        setNode(id, cap.handlerType, TargetKind::CapHandlerLit, capId);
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
            if (const auto tpit = m_typeParamSubst.find(psym); tpit != m_typeParamSubst.end()) {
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
        const std::vector<FieldInfo> fields =
            (tk == TypeKind::Struct) ? m_out.types.structInfo(ty).fields : m_out.types.tableInfo(ty).cols;

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        std::unordered_set<SymId> provided;
        bool diverged = false;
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
        return resTy;
    }

    TypeId checkFieldExpr(NodeId id, TypeId expected, bool allowTableColAccess, bool allowTempTableCol)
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
                if (targetEnv.fnByName.contains(field) || targetEnv.typeByName.contains(field)
                    || targetEnv.genericFns.contains(field) || targetEnv.genericTypes.contains(field)
                    || targetEnv.capByName.contains(field) || targetEnv.capsetByName.contains(field)) {
                    m_diags.error("E_SEMA_NOT_A_VALUE", m_ast.spans[id],
                                  "'" + std::string(m_strings.view(m_ast.names[base])) + "." + std::string(fname)
                                      + "' is a type or function, not a value");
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
                    setNode(id, f.type);
                    return f.type;
                }
            }
            m_diags.error("E_SEMA_UNKNOWN_FIELD", m_ast.spans[id],
                          "struct '" + std::string(m_strings.view(si.name)) + "' has no field '" + std::string(fname)
                              + "'");
            return kErrorType;
        }

        m_diags.error("E_SEMA_NO_FIELD", m_ast.spans[id],
                      "type '" + m_out.types.format(bt, m_strings) + "' has no field '" + std::string(fname)
                          + "' (Stria uses Type.func(x) instead of value methods)");
        return kErrorType;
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
        const bool argDiverged = checkCallArguments(callId, method.params, s, c);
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
            const bool argDiverged = checkCallArguments(callId, params, argStart, argCount);
            const TypeId res = argDiverged ? kNeverType : retTy;
            setNode(callId, res, TargetKind::Fn, fnIdx);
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
        const size_t linTempMark = m_liveLinearTempScopes.size();

        for (uint32_t i = 0; i < n; ++i) {
            const NodeId argNode = listItem(argStart, i);
            const NodeId argExpr = m_ast.a[argNode];
            const bool argInout = (m_ast.flags[argNode] & kFlagInout) != 0;
            const NodeId pNode = paramNodes[i];
            const bool paramIsInout = (m_ast.flags[pNode] & kFlagInout) != 0;

            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
            if (paramIsInout) {
                if (!argInout) {
                    m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[argNode],
                                  "argument for 'inout' parameter '" + std::string(m_strings.view(m_ast.names[pNode]))
                                      + "' must be prefixed with `inout`");
                }
                const TypeId at = checkExpr(argExpr, kErrorType);
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                m_callArgTrackers.pop_back();
                argTypes[i] = at;
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                const uint32_t lid = checkMutablePlace(argExpr);
                recordMutatedLocal(lid);
                if (lid != 0) {
                    if (mutRoots.contains(lid) || readRoots.contains(lid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting 'inout' borrow of '"
                                          + std::string(m_strings.view(m_out.locals[lid].name)) + "' in the same call");
                    }
                    mutRoots.insert(lid);
                }
                for (uint32_t rl : argLocals) {
                    if (rl == lid) {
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
                const TypeId at = checkExpr(argExpr, kErrorType);
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                m_callArgTrackers.pop_back();
                argTypes[i] = at;
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                for (uint32_t rl : argLocals) {
                    if (mutRoots.contains(rl)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot read '" + std::string(m_strings.view(m_out.locals[rl].name))
                                          + "' while it is borrowed 'inout' in the same call");
                    }
                    readRoots.insert(rl);
                }
                const bool paramIsMove = (m_ast.flags[pNode] & kFlagMove) != 0;
                if (!paramIsMove && at != kNeverType && at != kErrorType && m_out.types.isLinear(at)) {
                    if (m_ast.kinds[argExpr] == NodeKind::MoveExpr || !inspectPlaceMutability(argExpr).isPlace) {
                        m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[argExpr],
                                      "cannot pass a temporary or moved linear value to borrowed 'in' parameter '"
                                          + std::string(m_strings.view(m_ast.names[pNode])) + "'",
                                      "bind the linear value to a variable before borrowing it");
                    }
                }
                if (paramIsMove || (!m_out.types.isPlain(at) && !m_out.types.isLinear(at))) {
                    consumeValueIfAffine(argExpr);
                }
                if (paramIsMove && at != kNeverType && at != kErrorType && m_out.types.isLinear(at)) {
                    m_liveLinearTempScopes.push_back(m_scopes.size());
                }
            }
        }
        m_liveLinearTempScopes.resize(linTempMark);
        for (uint32_t i = n; i < argCount; ++i) {
            (void)checkExpr(m_ast.a[listItem(argStart, i)], kErrorType);
        }

        std::unordered_map<SymId, TypeId> inferredTypes;
        std::unordered_map<SymId, uint64_t> inferredConsts;
        for (uint32_t i = 0; i < n; ++i) {
            unifyPatternType(m_ast.a[paramNodes[i]], argTypes[i], tmpl, inferredTypes, inferredConsts);
        }
        if (m_ast.c[tmpl.declNode] != kInvalidNode && expected != kErrorType) {
            unifyPatternType(m_ast.c[tmpl.declNode], expected, tmpl, inferredTypes, inferredConsts);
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
        for (uint32_t i = 0; i < n && i < params.size(); ++i) {
            const NodeId argNode = listItem(argStart, i);
            checkAssignable(params[i].type, argTypes[i], m_ast.spans[argNode],
                            "argument '" + std::string(m_strings.view(params[i].name)) + "'");
        }
        setNode(calleeNode, retTy, TargetKind::Fn, fnIdx);
        const TypeId res = anyDiverged ? kNeverType : retTy;
        setNode(callId, res, TargetKind::Fn, fnIdx);
        return res;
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

        // 1. Bare identifier calls: `assert(...)` or user-defined `fn(...)`.
        if (callee != kInvalidNode && m_ast.kinds[callee] == NodeKind::IdentExpr) {
            const SymId name = m_ast.names[callee];
            const std::string_view sv = m_strings.view(name);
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
            if (const auto fit = curMod().fnByName.find(name); fit != curMod().fnByName.end()) {
                const uint32_t fnIdx = fit->second;
                const bool hasBody = m_out.fns[fnIdx].hasBody;
                const TypeId retTy = m_out.fns[fnIdx].returnType;
                const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
                const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
                const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
                const TypeId errTy = m_out.fns[fnIdx].errorType;
                if (!hasBody) {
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
                const bool argDiverged = checkCallArguments(id, params, s, c);
                const TypeId res = argDiverged ? kNeverType : retTy;
                setNode(id, res, TargetKind::Fn, fnIdx);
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
                        && !m_out.types.isNumeric(at)) {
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
                        const uint32_t tblLid = checkMutablePlace(tblExpr);
                        recordMutatedLocal(tblLid);
                        const NodeId rowExpr = m_ast.a[rowArg];
                        const TypeId expectedRow =
                            (m_out.types.kindOf(tt) == TypeKind::Table) ? m_out.types.internTableRow(tt) : kErrorType;
                        m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
                        const TypeId rt = checkExpr(rowExpr, expectedRow);
                        const auto rowLocals = std::move(m_callArgTrackers.back().locals);
                        m_callArgTrackers.pop_back();
                        if (tblLid != 0 && rowLocals.contains(tblLid)) {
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
                }

                const TypeId primTarget = lookupPrimitiveType(qname);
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
                if (primTarget != kErrorType && m_out.types.isNumeric(primTarget)) {
                    if (mname == "from" || mname == "trunc") {
                        if (c != 1) {
                            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[id],
                                          "cast '" + std::string(qname) + "." + std::string(mname)
                                              + "' takes 1 argument");
                            return primTarget;
                        }
                        const NodeId arg = listItem(s, 0);
                        const TypeId srcTy = checkExpr(m_ast.a[arg], kErrorType);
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
                            && srcTy != kBoolType) {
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
                        const bool isPub = m_out.fns[fnIdx].isPub;
                        const bool hasBody = m_out.fns[fnIdx].hasBody;
                        const TypeId retTy = m_out.fns[fnIdx].returnType;
                        const std::vector<FnParamInfo> params = m_out.fns[fnIdx].params;
                        const std::vector<CapId> needsCaps = m_out.fns[fnIdx].needsCaps;
                        const std::vector<TypeId> failTypes = m_out.fns[fnIdx].failTypes;
                        const TypeId errTy = m_out.fns[fnIdx].errorType;
                        if (targetModId != m_curMod && !isPub) {
                            m_diags.error("E_SEMA_PRIVATE_ITEM", m_ast.spans[callee],
                                          "function '" + std::string(mname) + "' in module '" + targetEnv.pathStr
                                              + "' is private",
                                          "mark the declaration `pub` to export it");
                        }
                        if (!hasBody) {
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
                        const bool argDiverged = checkCallArguments(id, params, s, c);
                        const TypeId res = argDiverged ? kNeverType : retTy;
                        setNode(id, res, TargetKind::Fn, fnIdx);
                        return res;
                    }
                    if (const auto gfit = targetEnv.genericFns.find(member); gfit != targetEnv.genericFns.end()) {
                        return checkGenericFnCall(id, callee, gfit->second, s, c, expected, /*hasExplicitArgs=*/false,
                                                  0, 0, allowFallible);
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
            }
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

    bool checkCallArguments(NodeId callId, const std::vector<FnParamInfo>& params, uint32_t argStart, uint32_t argCount)
    {
        if (argCount != params.size()) {
            m_diags.error("E_SEMA_CALL_ARITY", m_ast.spans[callId],
                          "expected " + std::to_string(params.size()) + " arguments, got " + std::to_string(argCount));
        }

        std::unordered_set<uint32_t> readRoots;
        std::unordered_set<uint32_t> mutRoots;
        bool anyDiverged = false;

        const uint32_t n = std::min(argCount, static_cast<uint32_t>(params.size()));
        const size_t linTempMark = m_liveLinearTempScopes.size();
        for (uint32_t i = 0; i < n; ++i) {
            const NodeId argNode = listItem(argStart, i);
            const NodeId argExpr = m_ast.a[argNode];
            const bool argInout = (m_ast.flags[argNode] & kFlagInout) != 0;
            const auto& param = params[i];

            m_callArgTrackers.push_back(CallArgTracker{m_out.locals.size(), {}});
            if (param.mode == ParamMode::Inout) {
                if (!argInout) {
                    m_diags.error("E_SEMA_INOUT_REQUIRED", m_ast.spans[argNode],
                                  "argument for 'inout' parameter '" + std::string(m_strings.view(param.name))
                                      + "' must be prefixed with `inout`");
                }
                const TypeId at = checkExpr(argExpr, param.type);
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                m_callArgTrackers.pop_back();
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                const uint32_t lid = checkMutablePlace(argExpr);
                if (lid != 0) {
                    if (mutRoots.contains(lid) || readRoots.contains(lid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "conflicting 'inout' borrow of '"
                                          + std::string(m_strings.view(m_out.locals[lid].name)) + "' in the same call");
                    }
                    mutRoots.insert(lid);
                    recordMutatedLocal(lid);
                }
                for (uint32_t other : argLocals) {
                    if (other == lid) {
                        continue;
                    }
                    if (mutRoots.contains(other)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot borrow '" + std::string(m_strings.view(m_out.locals[other].name))
                                          + "' while it is also borrowed 'inout' in the same call");
                    }
                    readRoots.insert(other);
                }
                checkAssignable(param.type, at, m_ast.spans[argExpr], "call argument");
            } else {
                if (argInout) {
                    m_diags.error("E_SEMA_INOUT_UNEXPECTED", m_ast.spans[argNode],
                                  "parameter '" + std::string(m_strings.view(param.name)) + "' is not 'inout'");
                }
                const TypeId at = checkExpr(argExpr, param.type);
                const auto argLocals = std::move(m_callArgTrackers.back().locals);
                m_callArgTrackers.pop_back();
                if (at == kNeverType) {
                    anyDiverged = true;
                }
                for (uint32_t usedLid : argLocals) {
                    if (mutRoots.contains(usedLid)) {
                        m_diags.error("E_SEMA_ALIAS_CONFLICT", m_ast.spans[argNode],
                                      "cannot borrow '" + std::string(m_strings.view(m_out.locals[usedLid].name))
                                          + "' while it is also borrowed 'inout' in the same call");
                    }
                    readRoots.insert(usedLid);
                }
                checkAssignable(param.type, at, m_ast.spans[argExpr], "call argument");
                if (param.mode == ParamMode::In && at != kNeverType && at != kErrorType
                    && m_out.types.isLinear(param.type)) {
                    if (m_ast.kinds[argExpr] == NodeKind::MoveExpr || !inspectPlaceMutability(argExpr).isPlace) {
                        m_diags.error("E_SEMA_LINEAR_DISCARD", m_ast.spans[argExpr],
                                      "cannot pass a temporary or moved linear value to borrowed 'in' parameter '"
                                          + std::string(m_strings.view(param.name)) + "'",
                                      "bind the linear value to a variable before borrowing it");
                    }
                }
                if (param.mode == ParamMode::Move
                    || (!m_out.types.isPlain(param.type) && !m_out.types.isLinear(param.type))) {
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
        const std::vector<bool> savedMoved = m_moved;
        const size_t outerLimit = m_out.locals.size();
        bool sawNonDivergingArm = false;
        std::vector<bool> firstNonDivergingMoved;
        std::vector<bool> mergedMoved = savedMoved;

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arm = listItem(s, i);
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];

            restoreMovedPrefix(savedMoved);
            pushScope();
            const bool unguarded = (guard == kInvalidNode);
            checkMatchPattern(pat, st, unguarded, hasWildcard, sawTrue, sawFalse, sawSome, sawNone, coveredVariants);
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
            }
            popScope(m_ast.spans[body], /*checkNormalExit=*/effectiveBt != kNeverType);
            if (effectiveBt != kNeverType) {
                if (!sawNonDivergingArm) {
                    firstNonDivergingMoved = m_moved;
                    mergedMoved = m_moved;
                    sawNonDivergingArm = true;
                } else {
                    checkLinearBranchAgreement(firstNonDivergingMoved, m_moved, outerLimit, m_ast.spans[arm],
                                               "'match' arms");
                    mergeMovedIntoPrefix(mergedMoved, m_moved);
                }
            }
        }
        restoreMovedPrefix(mergedMoved);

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
                if (coveredVariants.size() < ei.variants.size()) {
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
                const TypeId suf = parseNumericSuffixType(text);
                const TypeId litTy = (suf != kErrorType) ? suf : (m_out.types.isInt(scrutTy) ? scrutTy : kI32Type);
                if (isNeg && m_out.types.isUnsignedInt(litTy)) {
                    m_diags.error("E_SEMA_PATTERN_MISMATCH", m_ast.spans[pat],
                                  "negative literal pattern cannot match unsigned type '"
                                      + m_out.types.format(litTy, m_strings) + "'");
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
            m_diags.error("E_SEMA_UNSUPPORTED_PATTERN", m_ast.spans[pat],
                          "unsupported match pattern in Stage 0 Milestone 2");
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
};

} // namespace

SemaResult checkModule(AstPool& ast, NodeId fileRoot, const StringPool& strings, DiagSink& diags)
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

SemaResult checkProgram(AstPool& ast, const Program& program, const StringPool& strings, DiagSink& diags)
{
    SemaResult result;
    Checker checker(ast, strings, diags, result);
    checker.checkProgram(program);
    return result;
}

} // namespace Stria
