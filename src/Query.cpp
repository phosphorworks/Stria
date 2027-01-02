// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Query.h"

#include "Ast.h"
#include "CacheDir.h"
#include "Diag.h"
#include "Lexer.h"
#include "LinearRegex.h"
#include "Manifest.h"
#include "ModuleGraph.h"
#include "Rvsdg.h"
#include "Sema.h"
#include "Source.h"
#include "Types.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <queue>
#include <set>
#include <sstream>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

void appendJsonString(std::string& out, std::string_view text)
{
    out.push_back('"');
    for (unsigned char c : text) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (c < 0x20U) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
}

namespace {

bool queryAddCheckedU64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (a > std::numeric_limits<uint64_t>::max() - b) {
        return false;
    }
    out = a + b;
    return true;
}

bool queryMulCheckedU64(uint64_t a, uint64_t b, uint64_t& out)
{
    if (a != 0ULL && b > std::numeric_limits<uint64_t>::max() / a) {
        return false;
    }
    out = a * b;
    return true;
}

bool queryAlignUpChecked(uint64_t offset, uint64_t align, uint64_t& out)
{
    if (align <= 1ULL) {
        out = offset;
        return true;
    }
    const uint64_t rem = offset % align;
    if (rem == 0ULL) {
        out = offset;
        return true;
    }
    return queryAddCheckedU64(offset, align - rem, out);
}

bool bytesToBitsChecked(uint64_t bytes, uint64_t& out)
{
    return queryMulCheckedU64(bytes, 8ULL, out);
}

bool computeTableHandleLayout(const TableInfo& ti, TypeLayout& out)
{
    const uint64_t handleAlign = std::max<uint64_t>(alignof(size_t), alignof(void*));
    uint64_t headerBytes = 0;
    uint64_t colsBytes = 0;
    uint64_t rawSize = 0;
    uint64_t alignedSize = 0;
    if (!queryMulCheckedU64(2ULL, sizeof(size_t), headerBytes)
        || !queryMulCheckedU64(static_cast<uint64_t>(ti.cols.size()), sizeof(void*), colsBytes)
        || !queryAddCheckedU64(headerBytes, colsBytes, rawSize)
        || !queryAlignUpChecked(rawSize, handleAlign, alignedSize)) {
        return false;
    }
    out = TypeLayout{alignedSize, handleAlign, alignedSize != rawSize, true};
    return true;
}

std::string hexU64Prefixed(uint64_t value)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

QueryResult makeQueryError(std::string_view message)
{
    QueryResult res;
    res.ok = false;
    res.json = "{\"ok\":false,\"error\":";
    appendJsonString(res.json, message);
    res.json += "}\n";
    res.human = "error: " + std::string(message) + "\n";
    return res;
}

struct QuerySpanInfo
{
    std::string file;
    uint32_t line = 1;
    uint32_t col = 1;
};

QuerySpanInfo resolveSpan(const SourceManager& sources, Span sp)
{
    if (sp.file != kInvalidFile && sp.file <= sources.fileCount()) {
        const LineCol lc = sources.lineCol(sp);
        return QuerySpanInfo{sources.file(sp.file).path, lc.line, lc.col};
    }
    return QuerySpanInfo{"<builtin>", 1, 1};
}

QuerySpanInfo resolveNodeSpan(const SourceManager& sources, const AstPool& ast, NodeId node)
{
    if (node != kInvalidNode && node < ast.spans.size()) {
        return resolveSpan(sources, ast.spans[node]);
    }
    return QuerySpanInfo{"<builtin>", 1, 1};
}

void appendSpanJson(std::string& out, const QuerySpanInfo& sp)
{
    out += "{\"file\":";
    appendJsonString(out, sp.file);
    out += ",\"line\":" + std::to_string(sp.line) + ",\"col\":" + std::to_string(sp.col) + "}";
}

const char* paramModeName(ParamMode mode)
{
    switch (mode) {
    case ParamMode::In:
    case ParamMode::InBorrow:
        return "in";
    case ParamMode::Inout:
        return "inout";
    case ParamMode::Move:
        return "move";
    }
    return "in";
}

const char* layoutKindName(StructLayoutKind kind)
{
    switch (kind) {
    case StructLayoutKind::Default:
        return "default";
    case StructLayoutKind::ReprC:
        return "repr(C)";
    case StructLayoutKind::Std140:
        return "std140";
    case StructLayoutKind::Std430:
        return "std430";
    case StructLayoutKind::Packed:
        return "packed";
    }
    return "default";
}

std::string formatCapName(const SemaResult& sema, CapId cid)
{
    if (cid < sema.caps.size()) {
        return sema.caps[cid].nameStr;
    }
    return "<cap#" + std::to_string(cid) + ">";
}

std::string formatFnSignature(const FnDeclInfo& fn, const SemaResult& sema, const StringPool& strings)
{
    std::string sig;
    if (fn.isPub) {
        sig += "pub ";
    }
    sig += "fn ";
    sig += strings.view(fn.name);
    sig += "(";
    for (size_t i = 0; i < fn.params.size(); ++i) {
        if (i > 0) {
            sig += ", ";
        }
        const auto& p = fn.params[i];
        if (p.mode == ParamMode::Inout) {
            sig += "inout ";
        } else if (p.mode == ParamMode::Move) {
            sig += "move ";
        } else if (p.mode == ParamMode::InBorrow) {
            sig += "in ";
        }
        if (p.name != kInvalidSym) {
            sig += strings.view(p.name);
            sig += ": ";
        }
        sig += sema.types.format(p.type, strings);
    }
    sig += ")";
    if (fn.returnType != kUnitType) {
        sig += " -> ";
        sig += sema.types.format(fn.returnType, strings);
    }
    if (!fn.needsCaps.empty()) {
        sig += " needs ";
        for (size_t i = 0; i < fn.needsCaps.size(); ++i) {
            if (i > 0) {
                sig += ", ";
            }
            sig += formatCapName(sema, fn.needsCaps[i]);
        }
    }
    if (!fn.failTypes.empty()) {
        sig += " fails ";
        for (size_t i = 0; i < fn.failTypes.size(); ++i) {
            if (i > 0) {
                sig += " | ";
            }
            sig += sema.types.format(fn.failTypes[i], strings);
        }
    }
    return sig;
}

std::string formatCapMethodSignature(const CapMethodInfo& m, const SemaResult& sema, const StringPool& strings)
{
    std::string sig = m.isMut ? "mut fn " : "fn ";
    sig += m.nameStr;
    sig += "(";
    for (size_t i = 0; i < m.params.size(); ++i) {
        if (i > 0) {
            sig += ", ";
        }
        const auto& p = m.params[i];
        if (p.mode == ParamMode::Inout) {
            sig += "inout ";
        } else if (p.mode == ParamMode::Move) {
            sig += "move ";
        } else if (p.mode == ParamMode::InBorrow) {
            sig += "in ";
        }
        if (p.name != kInvalidSym) {
            sig += strings.view(p.name);
            sig += ": ";
        }
        sig += sema.types.format(p.type, strings);
    }
    sig += ")";
    if (m.returnType != kUnitType) {
        sig += " -> ";
        sig += sema.types.format(m.returnType, strings);
    }
    if (!m.failTypes.empty()) {
        sig += " fails ";
        for (size_t i = 0; i < m.failTypes.size(); ++i) {
            if (i > 0) {
                sig += " | ";
            }
            sig += sema.types.format(m.failTypes[i], strings);
        }
    }
    return sig;
}

std::vector<std::string> collectStructAttributes(const StructInfo& si)
{
    std::vector<std::string> attrs;
    if (si.isAttr) {
        attrs.emplace_back("@attr");
    }
    if (si.isFlat) {
        attrs.emplace_back("@flat");
    }
    if (si.isZeroPad) {
        attrs.emplace_back("@zero_pad");
    }
    if (si.hasAbiHash) {
        attrs.emplace_back("@abi_hash");
    }
    if (si.isThreadConfined) {
        attrs.emplace_back("@thread_confined");
    }
    switch (si.layoutKind) {
    case StructLayoutKind::Default:
        break;
    case StructLayoutKind::ReprC:
        attrs.emplace_back("@repr(C)");
        break;
    case StructLayoutKind::Std140:
        attrs.emplace_back("@layout(std140)");
        break;
    case StructLayoutKind::Std430:
        attrs.emplace_back("@layout(std430)");
        break;
    case StructLayoutKind::Packed:
        attrs.emplace_back("@packed");
        break;
    }
    if (si.explicitAlign > 0) {
        attrs.push_back("@align(" + std::to_string(si.explicitAlign) + ")");
    }
    if (si.isLinear) {
        attrs.emplace_back("linear");
    }
    if (si.isView) {
        attrs.emplace_back("view");
    }
    if (si.isExternC) {
        attrs.emplace_back("extern(c)");
    }
    if (si.isOpaque || si.isCppOpaque) {
        attrs.emplace_back("opaque");
    }
    return attrs;
}

std::vector<std::string> collectEnumAttributes(const EnumInfo& ei)
{
    std::vector<std::string> attrs;
    if (ei.isFlat) {
        attrs.emplace_back("@flat");
    }
    if (ei.isLinear) {
        attrs.emplace_back("linear");
    }
    if (ei.isOpenExternC) {
        attrs.emplace_back("extern(c)");
    }
    if (ei.isBitflags) {
        attrs.emplace_back("bitflags");
    }
    return attrs;
}

std::string escapeConstString(std::string_view s)
{
    std::string out = "\"";
    for (unsigned char ch : s) {
        switch (ch) {
        case '\\':
            out += "\\\\";
            break;
        case '"':
            out += "\\\"";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        case '\0':
            out += "\\0";
            break;
        default:
            if (ch < 0x20U || ch >= 0x7FU) {
                char esc[8];
                std::snprintf(esc, sizeof(esc), "\\x%02x", static_cast<unsigned>(ch));
                out += esc;
            } else {
                out.push_back(static_cast<char>(ch));
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

std::string formatConstValRecursive(const ConstValue& cv, TypeId ty, const TypePool& types, const StringPool& strings)
{
    switch (cv.kind) {
    case ConstValue::Kind::Bool:
        return cv.boolVal ? "true" : "false";
    case ConstValue::Kind::Signed:
        return std::to_string(cv.signedVal);
    case ConstValue::Kind::Unsigned:
        return std::to_string(cv.unsignedVal);
    case ConstValue::Kind::Float: {
        char buf[64];
        const char* fmt = (ty == kF32Type) ? "%.9g" : "%.17g";
        std::snprintf(buf, sizeof(buf), fmt, cv.floatVal);
        return std::string(buf);
    }
    case ConstValue::Kind::Str:
        return escapeConstString(cv.strVal);
    case ConstValue::Kind::Embed:
        return "<embed:" + std::to_string(cv.unsignedVal) + ">";
    case ConstValue::Kind::IdNull:
        return types.format(ty, strings) + ".NULL";
    case ConstValue::Kind::Zeroed:
        if (types.kindOf(ty) == TypeKind::Struct) {
            return types.format(ty, strings) + ".{ ..zeroed }";
        }
        return "..zeroed";
    case ConstValue::Kind::Distinct:
        if (!cv.elements.empty() && types.kindOf(ty) == TypeKind::Distinct) {
            return types.format(ty, strings) + ".new("
                + formatConstValRecursive(cv.elements[0], types.distinctInfo(ty).underlying, types, strings) + ")";
        }
        return {};
    case ConstValue::Kind::Option:
        if (!cv.boolVal || cv.elements.empty()) {
            return "None";
        }
        if (types.kindOf(ty) == TypeKind::Option) {
            return "Some(" + formatConstValRecursive(cv.elements[0], types.optionInfo(ty).inner, types, strings) + ")";
        }
        return {};
    case ConstValue::Kind::Enum:
        if (types.kindOf(ty) == TypeKind::Enum) {
            const auto& ei = types.enumInfo(ty);
            if (cv.unsignedVal < ei.variants.size()) {
                const auto& var = ei.variants[static_cast<size_t>(cv.unsignedVal)];
                std::string out = std::string(strings.view(ei.name)) + "." + std::string(strings.view(var.name));
                if (!cv.elements.empty()) {
                    out += "(";
                    for (size_t j = 0; j < cv.elements.size() && j < var.payloads.size(); ++j) {
                        if (j > 0) {
                            out += ", ";
                        }
                        out += formatConstValRecursive(cv.elements[j], var.payloads[j], types, strings);
                    }
                    out += ")";
                }
                return out;
            }
        }
        return {};
    case ConstValue::Kind::Array: {
        const TypeId elemTy = (types.kindOf(ty) == TypeKind::Array) ? types.arrayInfo(ty).elem : kErrorType;
        std::string out = "[";
        for (size_t i = 0; i < cv.elements.size(); ++i) {
            if (i > 0) {
                out += ", ";
            }
            out += formatConstValRecursive(cv.elements[i], elemTy, types, strings);
        }
        out += "]";
        return out;
    }
    case ConstValue::Kind::Tuple: {
        std::string out = "(";
        const bool isTup = (types.kindOf(ty) == TypeKind::Tuple);
        for (size_t i = 0; i < cv.elements.size(); ++i) {
            if (i > 0) {
                out += ", ";
            }
            const TypeId elemTy =
                (isTup && i < types.tupleInfo(ty).elems.size()) ? types.tupleInfo(ty).elems[i] : kErrorType;
            out += formatConstValRecursive(cv.elements[i], elemTy, types, strings);
        }
        if (cv.elements.size() == 1) {
            out += ",";
        }
        out += ")";
        return out;
    }
    case ConstValue::Kind::Struct:
        if (types.kindOf(ty) == TypeKind::Struct) {
            const auto& si = types.structInfo(ty);
            std::string out = types.format(ty, strings) + ".{ ";
            for (size_t i = 0; i < si.fields.size() && i < cv.elements.size(); ++i) {
                if (i > 0) {
                    out += ", ";
                }
                out += std::string(strings.view(si.fields[i].name)) + ": "
                    + formatConstValRecursive(cv.elements[i], si.fields[i].type, types, strings);
            }
            out += " }";
            return out;
        }
        return {};
    case ConstValue::Kind::CapHandler:
    case ConstValue::Kind::FnRef:
    case ConstValue::Kind::LambdaRef:
    case ConstValue::Kind::Invalid:
        return {};
    }
    return {};
}

void appendFloatShortestJson(std::string& out, double fv, bool isF32)
{
    if (isF32) {
        fv = static_cast<double>(static_cast<float>(fv));
    }
    if (!std::isfinite(fv)) {
        out += "null";
        return;
    }
    if (fv == 0.0) {
        out.push_back('0');
        return;
    }
    if (fv < 0.0) {
        out.push_back('-');
        fv = -fv;
    }
    char buf[64];
    std::to_chars_result res{};
    if (isF32) {
        res = std::to_chars(buf, buf + sizeof(buf), static_cast<float>(fv), std::chars_format::scientific);
    } else {
        res = std::to_chars(buf, buf + sizeof(buf), fv, std::chars_format::scientific);
    }
    if (res.ec != std::errc{}) {
        out += "null";
        return;
    }
    const std::string_view sci(buf, static_cast<size_t>(res.ptr - buf));
    const size_t epos = sci.find('e');
    if (epos == std::string_view::npos) {
        out += sci;
        return;
    }
    std::string digits;
    digits.reserve(epos);
    for (size_t i = 0; i < epos; ++i) {
        if (sci[i] != '.') {
            digits.push_back(sci[i]);
        }
    }
    int64_t exp10 = 0;
    const char* expStart = buf + epos + 1U;
    if (expStart < res.ptr && *expStart == '+') {
        ++expStart;
    }
    const auto expRes = std::from_chars(expStart, res.ptr, exp10);
    if (expRes.ec != std::errc{}) {
        out += "null";
        return;
    }
    if (exp10 >= -4 && exp10 < 17) {
        if (exp10 < 0) {
            out += "0.";
            out.append(static_cast<size_t>(-exp10 - 1), '0');
            out += digits;
        } else {
            const auto intDigits = static_cast<size_t>(exp10 + 1);
            if (digits.size() <= intDigits) {
                out += digits;
                out.append(intDigits - digits.size(), '0');
            } else {
                out.append(digits, 0U, intDigits);
                out.push_back('.');
                out.append(digits, intDigits, digits.size() - intDigits);
            }
        }
        return;
    }
    out.push_back(digits[0U]);
    if (digits.size() > 1U) {
        out.push_back('.');
        out.append(digits, 1U, digits.size() - 1U);
    }
    out.push_back('e');
    if (exp10 >= 0) {
        out.push_back('+');
        out += std::to_string(exp10);
    } else {
        out.push_back('-');
        out += std::to_string(-exp10);
    }
}

void appendZeroedConstValJson(std::string& out, TypeId ty, const TypePool& types, const StringPool& strings,
                              uint32_t depth);

void appendConstValJson(std::string& out, const ConstValue& cv, TypeId ty, const SemaResult& sema,
                        const StringPool& strings, uint32_t depth)
{
    if (depth >= 32U) {
        out += "null";
        return;
    }
    const TypePool& types = sema.types;
    switch (cv.kind) {
    case ConstValue::Kind::Bool:
        out += cv.boolVal ? "true" : "false";
        return;
    case ConstValue::Kind::Signed:
        out += std::to_string(cv.signedVal);
        return;
    case ConstValue::Kind::Unsigned:
        out += std::to_string(cv.unsignedVal);
        return;
    case ConstValue::Kind::Float:
        appendFloatShortestJson(out, cv.floatVal, ty == kF32Type);
        return;
    case ConstValue::Kind::Str:
        appendJsonString(out, cv.strVal);
        return;
    case ConstValue::Kind::Embed:
        if (cv.unsignedVal < sema.embeddedAssets.size()) {
            const auto& bytes = sema.embeddedAssets[static_cast<size_t>(cv.unsignedVal)].bytes;
            appendJsonString(out, std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
            return;
        }
        out += "null";
        return;
    case ConstValue::Kind::Enum:
        if (types.kindOf(ty) == TypeKind::Enum) {
            const auto& ei = types.enumInfo(ty);
            if (cv.unsignedVal < ei.variants.size()) {
                const auto& var = ei.variants[static_cast<size_t>(cv.unsignedVal)];
                const std::string ename =
                    std::string(strings.view(ei.name)) + "." + std::string(strings.view(var.name));
                appendJsonString(out, ename);
                return;
            }
        }
        out += "null";
        return;
    case ConstValue::Kind::Struct:
        if (types.kindOf(ty) == TypeKind::Struct) {
            const auto& si = types.structInfo(ty);
            out.push_back('{');
            for (size_t i = 0; i < si.fields.size() && i < cv.elements.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                appendJsonString(out, strings.view(si.fields[i].name));
                out.push_back(':');
                appendConstValJson(out, cv.elements[i], si.fields[i].type, sema, strings, depth + 1U);
            }
            out.push_back('}');
            return;
        }
        out += "null";
        return;
    case ConstValue::Kind::Zeroed:
        appendZeroedConstValJson(out, ty, types, strings, depth + 1U);
        return;
    default:
        out += "null";
        return;
    }
}

void appendZeroedConstValJson(std::string& out, TypeId ty, const TypePool& types, const StringPool& strings,
                              uint32_t depth)
{
    if (depth >= 32U) {
        out += "null";
        return;
    }
    const TypeKind tk = types.kindOf(ty);
    if (tk == TypeKind::Bool) {
        out += "false";
        return;
    }
    if (types.isInt(ty) || types.isFloat(ty)) {
        out += "0";
        return;
    }
    if (tk == TypeKind::Struct) {
        const auto& si = types.structInfo(ty);
        out.push_back('{');
        for (size_t i = 0; i < si.fields.size(); ++i) {
            if (i > 0) {
                out.push_back(',');
            }
            appendJsonString(out, strings.view(si.fields[i].name));
            out.push_back(':');
            appendZeroedConstValJson(out, si.fields[i].type, types, strings, depth + 1U);
        }
        out.push_back('}');
        return;
    }
    out += "null";
}

bool hasCustomAttrsFor(const SemaResult& sema, CustomAttrTargetKind targetKind, uint32_t targetId, uint32_t memberIndex)
{
    for (const auto& ca : sema.customAttrs) {
        if (ca.targetKind == targetKind && ca.targetId == targetId && ca.memberIndex == memberIndex) {
            return true;
        }
    }
    return false;
}

void appendCustomAttrsJsonField(std::string& out, const Program& program, const SemaResult& sema,
                                const StringPool& strings, CustomAttrTargetKind targetKind, uint32_t targetId,
                                uint32_t memberIndex)
{
    if (!hasCustomAttrsFor(sema, targetKind, targetId, memberIndex)) {
        return;
    }
    out += ",\"custom_attributes\":[";
    bool first = true;
    for (const auto& ca : sema.customAttrs) {
        if (ca.targetKind != targetKind || ca.targetId != targetId || ca.memberIndex != memberIndex) {
            continue;
        }
        if (sema.types.kindOf(ca.attrType) != TypeKind::Struct) {
            continue;
        }
        const auto& attrSi = sema.types.structInfo(ca.attrType);
        const std::string attrMod = (attrSi.moduleId < program.modules.size())
            ? program.modules[attrSi.moduleId].pathStr
            : std::string("<unknown>");
        if (!first) {
            out.push_back(',');
        }
        first = false;
        out += "{\"name\":";
        appendJsonString(out, strings.view(attrSi.name));
        out += ",\"module\":";
        appendJsonString(out, attrMod);
        out += ",\"fields\":{";
        for (size_t fi = 0; fi < ca.fields.size(); ++fi) {
            if (fi > 0) {
                out.push_back(',');
            }
            appendJsonString(out, strings.view(ca.fields[fi].name));
            out.push_back(':');
            appendConstValJson(out, ca.fields[fi].value, ca.fields[fi].type, sema, strings, 0U);
        }
        out += "}}";
    }
    out.push_back(']');
}

bool implHasAnyCustomAttrs(const SemaResult& sema, uint32_t implIdx)
{
    if (implIdx >= sema.implDecls.size()) {
        return false;
    }
    if (hasCustomAttrsFor(sema, CustomAttrTargetKind::Impl, implIdx, 0U)) {
        return true;
    }
    for (uint32_t fnIdx : sema.implDecls[implIdx].methodFnIndices) {
        if (hasCustomAttrsFor(sema, CustomAttrTargetKind::Fn, fnIdx, 0U)) {
            return true;
        }
    }
    return false;
}

void appendImplSummariesJson(std::string& out, const SourceManager& sources, const AstPool& ast, const Program& program,
                             const SemaResult& sema, const StringPool& strings,
                             const std::vector<uint32_t>& implIndices)
{
    if (implIndices.empty()) {
        return;
    }
    out += ",\"impls\":[";
    for (size_t i = 0; i < implIndices.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        const uint32_t implIdx = implIndices[i];
        const auto& imp = sema.implDecls[implIdx];
        const QuerySpanInfo sp = resolveNodeSpan(sources, ast, imp.declNode);
        out += "{\"target\":";
        appendJsonString(out, imp.targetType != kErrorType ? sema.types.format(imp.targetType, strings) : "<generic>");
        if (imp.traitId < sema.traits.size()) {
            out += ",\"trait\":";
            appendJsonString(out, sema.traits[imp.traitId].nameStr);
        }
        appendCustomAttrsJsonField(out, program, sema, strings, CustomAttrTargetKind::Impl, implIdx, 0U);
        out += ",\"methods\":[";
        for (size_t m = 0; m < imp.methodFnIndices.size(); ++m) {
            if (m > 0) {
                out.push_back(',');
            }
            const uint32_t fnIdx = imp.methodFnIndices[m];
            const auto& fn = sema.fns[fnIdx];
            const QuerySpanInfo msp = resolveNodeSpan(sources, ast, fn.declNode);
            out += "{\"name\":";
            appendJsonString(out, strings.view(fn.name));
            out += ",\"signature\":";
            appendJsonString(out, formatFnSignature(fn, sema, strings));
            out += ",\"pub\":";
            out += fn.isPub ? "true" : "false";
            appendCustomAttrsJsonField(out, program, sema, strings, CustomAttrTargetKind::Fn, fnIdx, 0U);
            out += ",\"span\":";
            appendSpanJson(out, msp);
            out.push_back('}');
        }
        out += "],\"span\":";
        appendSpanJson(out, sp);
        out.push_back('}');
    }
    out.push_back(']');
}

std::string formatConstValue(const ConstDeclInfo& ci, const TypePool& types, const StringPool& strings)
{
    if (!ci.stringVal.empty()) {
        return escapeConstString(ci.stringVal);
    }
    return formatConstValRecursive(ci.foldedValue, ci.type, types, strings);
}

struct LoadedCheckedProgram
{
    SourceManager sources;
    StringPool strings;
    DiagSink diags;
    AstPool ast;
    Program program;
    SemaResult sema;
    bool loaded = false;
};

bool loadAndCheckForQuery(const std::string& path, LoadedCheckedProgram& out, std::string& errOut)
{
    if (path.empty()) {
        errOut = "missing input path";
        return false;
    }
    if (path.find('\0') != std::string::npos) {
        errOut = "invalid input path containing embedded NUL byte";
        return false;
    }
    LoadOptions loadOpts;
    loadOpts.noCodegen = true;
    out.loaded = loadProgram(path, out.sources, out.strings, out.ast, out.diags, out.program, loadOpts);
    if (!out.loaded || out.program.modules.empty()) {
        if (!out.diags.diagnostics().empty()) {
            errOut = out.diags.diagnostics().front().message;
        } else {
            errOut = "failed to load '" + path + "'";
        }
        return false;
    }
    out.sema = checkProgram(out.ast, out.program, out.strings, out.diags);
    return true;
}

std::string modulePathOf(const Program& program, uint32_t moduleId)
{
    if (moduleId < program.modules.size()) {
        return program.modules[moduleId].pathStr;
    }
    return "<imported>";
}

bool moduleMatchesFilter(const LoadedModule& lm, std::string_view filter)
{
    if (filter.empty()) {
        return true;
    }
    if (lm.pathStr == filter || lm.packageLocalPath == filter) {
        return true;
    }
    if (lm.pathStr.size() > filter.size() && lm.pathStr.ends_with(filter)
        && lm.pathStr[lm.pathStr.size() - filter.size() - 1] == '/') {
        return true;
    }
    return false;
}

struct QualifiedQuery
{
    std::string modQualifier;
    std::string itemName;
};

QualifiedQuery splitQualifiedName(std::string_view name)
{
    const size_t dot = name.rfind('.');
    if (dot == std::string_view::npos) {
        return QualifiedQuery{{}, std::string(name)};
    }
    return QualifiedQuery{std::string(name.substr(0, dot)), std::string(name.substr(dot + 1))};
}

std::vector<uint32_t> resolveCandidateModules(const Program& program, const StringPool& strings,
                                              std::string_view modQualifier, std::string_view moduleFilter)
{
    const std::string_view effective = !modQualifier.empty() ? modQualifier : moduleFilter;
    std::vector<uint32_t> result;
    std::unordered_set<uint32_t> seen;
    auto pushUnique = [&](uint32_t id) {
        if (id < program.modules.size() && seen.insert(id).second) {
            result.push_back(id);
        }
    };

    if (!effective.empty()) {
        // 1. Exact pathStr or packageLocalPath match.
        for (uint32_t i = 0; i < program.modules.size(); ++i) {
            if (program.modules[i].pathStr == effective || program.modules[i].packageLocalPath == effective) {
                pushUnique(i);
            }
        }
        // 2. Import alias match (entry module first, then all modules).
        if (program.entryModuleId < program.modules.size()) {
            for (const auto& imp : program.modules[program.entryModuleId].imports) {
                if (strings.view(imp.alias) == effective) {
                    pushUnique(imp.targetModuleId);
                }
            }
        }
        for (const auto& lm : program.modules) {
            for (const auto& imp : lm.imports) {
                if (strings.view(imp.alias) == effective) {
                    pushUnique(imp.targetModuleId);
                }
            }
        }
        // 3. Path suffix match (e.g., `mylib` matches `sys/mylib`).
        for (uint32_t i = 0; i < program.modules.size(); ++i) {
            if (moduleMatchesFilter(program.modules[i], effective)) {
                pushUnique(i);
            }
        }
        if (!modQualifier.empty() && !moduleFilter.empty() && modQualifier != moduleFilter) {
            std::vector<uint32_t> filtered;
            for (uint32_t id : result) {
                if (moduleMatchesFilter(program.modules[id], moduleFilter)) {
                    filtered.push_back(id);
                }
            }
            return filtered;
        }
        return result;
    }

    // No qualifier/filter: entry module first, then non-std modules, then std modules.
    if (program.entryModuleId < program.modules.size()) {
        pushUnique(program.entryModuleId);
    }
    for (uint32_t i = 0; i < program.modules.size(); ++i) {
        if (!program.modules[i].isStd) {
            pushUnique(i);
        }
    }
    for (uint32_t i = 0; i < program.modules.size(); ++i) {
        if (program.modules[i].isStd) {
            pushUnique(i);
        }
    }
    return result;
}

void appendTraitsJson(std::string& out, const TypePool& types, TypeId tid)
{
    out += "{\"plain\":";
    out += types.isPlain(tid) ? "true" : "false";
    out += ",\"bit_valid\":";
    out += types.isBitValid(tid) ? "true" : "false";
    out += ",\"zero_valid\":";
    out += types.isZeroValid(tid) ? "true" : "false";
    out += ",\"flat\":";
    out += types.isFlat(tid) ? "true" : "false";
    out += ",\"arena_safe\":";
    out += types.isArenaSafe(tid) ? "true" : "false";
    out += ",\"linear\":";
    out += types.isLinear(tid) ? "true" : "false";
    out += ",\"view\":";
    out += types.isView(tid) ? "true" : "false";
    out += ",\"needs_drop\":";
    out += types.needsDrop(tid) ? "true" : "false";
    out += ",\"interior_mut\":";
    out += types.isInteriorMut(tid) ? "true" : "false";
    out += ",\"send\":";
    out += types.isSend(tid) ? "true" : "false";
    out += ",\"share\":";
    out += types.isShare(tid) ? "true" : "false";
    out += "}";
}

std::string formatTraitsHuman(const TypePool& types, TypeId tid)
{
    std::vector<std::string_view> active;
    if (types.isPlain(tid)) {
        active.push_back("Plain");
    }
    if (types.isBitValid(tid)) {
        active.push_back("BitValid");
    }
    if (types.isZeroValid(tid)) {
        active.push_back("ZeroValid");
    }
    if (types.isFlat(tid)) {
        active.push_back("Flat");
    }
    if (types.isArenaSafe(tid)) {
        active.push_back("ArenaSafe");
    }
    if (types.isLinear(tid)) {
        active.push_back("linear");
    }
    if (types.isView(tid)) {
        active.push_back("view");
    }
    if (types.needsDrop(tid)) {
        active.push_back("NeedsDrop");
    }
    if (types.isInteriorMut(tid)) {
        active.push_back("InteriorMut");
    }
    if (types.isSend(tid)) {
        active.push_back("Send");
    }
    if (types.isShare(tid)) {
        active.push_back("Share");
    }
    std::string out;
    for (size_t i = 0; i < active.size(); ++i) {
        if (i > 0) {
            out += ", ";
        }
        out += active[i];
    }
    return out;
}

TypeId lookupPrimitiveByName(std::string_view name)
{
    if (name == "unit" || name == "()") {
        return kUnitType;
    }
    if (name == "bool") {
        return kBoolType;
    }
    if (name == "never") {
        return kNeverType;
    }
    if (name == "i8") {
        return kI8Type;
    }
    if (name == "i16") {
        return kI16Type;
    }
    if (name == "i32") {
        return kI32Type;
    }
    if (name == "i64") {
        return kI64Type;
    }
    if (name == "isize") {
        return kISizeType;
    }
    if (name == "u8") {
        return kU8Type;
    }
    if (name == "u16") {
        return kU16Type;
    }
    if (name == "u32") {
        return kU32Type;
    }
    if (name == "u64") {
        return kU64Type;
    }
    if (name == "usize") {
        return kUSizeType;
    }
    if (name == "f32") {
        return kF32Type;
    }
    if (name == "f64") {
        return kF64Type;
    }
    if (name == "Str") {
        return kStrType;
    }
    if (name == "CStr") {
        return kCStrType;
    }
    if (name == "ErrorTrace") {
        return kErrorTraceType;
    }
    if (name == "ScopeHandle") {
        return kScopeHandleType;
    }
    if (name == "u16_le") {
        return kU16LeType;
    }
    if (name == "u32_le") {
        return kU32LeType;
    }
    if (name == "u64_le") {
        return kU64LeType;
    }
    if (name == "u16_be") {
        return kU16BeType;
    }
    if (name == "u32_be") {
        return kU32BeType;
    }
    if (name == "u64_be") {
        return kU64BeType;
    }
    if (name == "i16_le") {
        return kI16LeType;
    }
    if (name == "i32_le") {
        return kI32LeType;
    }
    if (name == "i64_le") {
        return kI64LeType;
    }
    if (name == "i16_be") {
        return kI16BeType;
    }
    if (name == "i32_be") {
        return kI32BeType;
    }
    if (name == "i64_be") {
        return kI64BeType;
    }
    return kErrorType;
}

bool containsSubstr(std::string_view haystack, std::string_view needle)
{
    if (needle.empty()) {
        return true;
    }
    return haystack.find(needle) != std::string_view::npos;
}

struct CompiledNameFilter
{
    std::string effectiveFilter;
    std::optional<LinearRegex> regex;

    [[nodiscard]] bool active() const
    {
        return !effectiveFilter.empty();
    }

    [[nodiscard]] bool matches(std::string_view text) const
    {
        if (regex.has_value()) {
            return regex->isMatch(text);
        }
        return containsSubstr(text, effectiveFilter);
    }
};

std::expected<CompiledNameFilter, std::string> compileNameFilter(std::string_view raw, bool forceRegex)
{
    const ParsedFilterPattern parsed = parseFilterPattern(raw, forceRegex);
    CompiledNameFilter out;
    out.effectiveFilter = parsed.pattern;
    if (parsed.isRegex) {
        auto compiled = LinearRegex::compile(parsed.pattern);
        if (!compiled) {
            return std::unexpected("invalid regex filter: " + compiled.error());
        }
        out.regex = std::move(*compiled);
    }
    return out;
}

std::string formatCTypeRef(const CTypeRef& t)
{
    std::string out;
    if (t.isStdStringView) {
        out = "std::string_view";
    } else if (t.isStdSpan) {
        out = t.isSpanConst ? "std::span<const " : "std::span<";
        CTypeRef inner = t;
        inner.isStdSpan = false;
        inner.isSpanConst = false;
        inner.pointerDepth = 0;
        inner.isRef = false;
        out += formatCTypeRef(inner);
        out += ">";
    } else {
        if (t.isConst) {
            out += "const ";
        }
        switch (t.kind) {
        case CTypeRef::Kind::Void:
            out += "void";
            break;
        case CTypeRef::Kind::Bool:
            out += "bool";
            break;
        case CTypeRef::Kind::I8:
            out += "i8";
            break;
        case CTypeRef::Kind::I16:
            out += "i16";
            break;
        case CTypeRef::Kind::I32:
            out += "i32";
            break;
        case CTypeRef::Kind::I64:
            out += "i64";
            break;
        case CTypeRef::Kind::ISize:
            out += "isize";
            break;
        case CTypeRef::Kind::U8:
            out += "u8";
            break;
        case CTypeRef::Kind::U16:
            out += "u16";
            break;
        case CTypeRef::Kind::U32:
            out += "u32";
            break;
        case CTypeRef::Kind::U64:
            out += "u64";
            break;
        case CTypeRef::Kind::USize:
            out += "usize";
            break;
        case CTypeRef::Kind::F32:
            out += "f32";
            break;
        case CTypeRef::Kind::F64:
            out += "f64";
            break;
        case CTypeRef::Kind::Named:
            out += t.name.empty() ? "<named>" : t.name;
            break;
        }
    }
    for (uint8_t i = 0; i < t.pointerDepth; ++i) {
        out.push_back('*');
    }
    if (t.isRef) {
        out.push_back('&');
    }
    if (t.isArray) {
        out += "[" + std::to_string(t.arrayLen) + "]";
    }
    return out;
}

bool unquoteSimpleString(std::string_view raw, std::string& out)
{
    if (raw.size() < 2 || raw.front() != '"' || raw.back() != '"') {
        return false;
    }
    out.clear();
    for (size_t i = 1; i + 1 < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 2 < raw.size()) {
            const char n = raw[++i];
            if (n == 'n') {
                out.push_back('\n');
            } else if (n == 't') {
                out.push_back('\t');
            } else if (n == 'r') {
                out.push_back('\r');
            } else {
                out.push_back(n);
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return true;
}

// Lookup a named type (struct, table, enum, distinct, or type alias) in candidate modules.
struct ResolvedNamedType
{
    TypeId typeId = kErrorType;
    bool isAlias = false;
    uint32_t aliasIdx = 0;
    uint32_t moduleId = 0;
    std::string displayName;
    bool isPub = false;
    NodeId declNode = kInvalidNode;
};

bool resolveNamedType(const LoadedCheckedProgram& lcp, const std::vector<uint32_t>& candidateMods,
                      std::string_view itemName, ResolvedNamedType& out)
{
    const auto& types = lcp.sema.types;
    for (uint32_t modId : candidateMods) {
        for (TypeId tid : types.allStructTypes()) {
            const auto& si = types.structInfo(tid);
            if (si.isGenericInst || si.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(si.name) == itemName) {
                out = ResolvedNamedType{tid, false, 0, modId, std::string(itemName), si.isPub, si.declNode};
                return true;
            }
        }
        for (TypeId tid : types.allTableTypes()) {
            const auto& ti = types.tableInfo(tid);
            if (ti.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(ti.name) == itemName) {
                out = ResolvedNamedType{tid, false, 0, modId, std::string(itemName), ti.isPub, ti.declNode};
                return true;
            }
        }
        for (TypeId tid : types.allEnumTypes()) {
            const auto& ei = types.enumInfo(tid);
            if (ei.isGenericInst || ei.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(ei.name) == itemName) {
                out = ResolvedNamedType{tid, false, 0, modId, std::string(itemName), ei.isPub, ei.declNode};
                return true;
            }
        }
        for (TypeId tid : types.allDistinctTypes()) {
            const auto& di = types.distinctInfo(tid);
            if (di.isGenericInst || di.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(di.name) == itemName) {
                out = ResolvedNamedType{tid, false, 0, modId, std::string(itemName), di.isPub, di.declNode};
                return true;
            }
        }
        for (uint32_t ai = 0; ai < lcp.sema.typeAliases.size(); ++ai) {
            const auto& ta = lcp.sema.typeAliases[ai];
            if (ta.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(ta.name) == itemName && ta.target != kErrorType) {
                out = ResolvedNamedType{ta.target, true, ai, modId, std::string(itemName), ta.isPub, ta.declNode};
                return true;
            }
        }
    }
    return false;
}

// Capability call-graph analysis structures for `queryCapTrace`.
struct CapDirectUse
{
    CapId capId = 0;
    std::string reason;
    Span span{};
};

struct CapCallEdge
{
    uint32_t calleeFnIdx = 0;
    Span callSpan{};
    std::unordered_set<CapId> dischargedCaps;
};

struct FnCapGraphNode
{
    std::vector<CapDirectUse> directUses;
    std::vector<CapCallEdge> edges;
};

class CapGraphBuilder
{
public:
    CapGraphBuilder(const AstPool& ast, const SemaResult& sema, const StringPool& strings)
        : m_ast(ast)
        , m_sema(sema)
        , m_strings(strings)
    {
    }

    FnCapGraphNode analyzeFn(uint32_t fnIdx)
    {
        m_cur = FnCapGraphNode{};
        m_discharged.clear();
        if (fnIdx >= m_sema.fns.size()) {
            return m_cur;
        }
        const auto& fn = m_sema.fns[fnIdx];
        if (!fn.hasBody || fn.declNode == kInvalidNode || fn.declNode >= m_ast.kinds.size()) {
            return m_cur;
        }
        const NodeId body = m_ast.d[fn.declNode];
        if (body != kInvalidNode) {
            walk(body, /*isAssignLhs=*/false);
        }
        return std::move(m_cur);
    }

private:
    const AstPool& m_ast;
    const SemaResult& m_sema;
    const StringPool& m_strings;
    FnCapGraphNode m_cur;
    std::unordered_set<CapId> m_discharged;
    std::vector<TypeId> m_defaultWalkStructs;

    void recordDirect(CapId cid, std::string reason, Span sp)
    {
        if (cid >= m_sema.caps.size() || m_discharged.contains(cid)) {
            return;
        }
        m_cur.directUses.push_back(CapDirectUse{cid, std::move(reason), sp});
    }

    CapId resolveCapNameFallback(std::string_view name) const
    {
        const size_t dot = name.rfind('.');
        const std::string_view leaf = (dot == std::string_view::npos) ? name : name.substr(dot + 1);
        for (const auto& c : m_sema.caps) {
            if (c.nameStr == leaf) {
                return c.id;
            }
        }
        return std::numeric_limits<CapId>::max();
    }

    void walkList(uint32_t start, uint32_t count)
    {
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
            if (idx >= m_ast.listPool.size()) {
                break;
            }
            walk(m_ast.listPool[static_cast<size_t>(idx)], /*isAssignLhs=*/false);
        }
    }

    void walk(NodeId id, bool isAssignLhs)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind kind = m_ast.kinds[id];
        const Span sp = m_ast.spans[id];

        switch (kind) {
        case NodeKind::WithStmt: {
            const uint32_t start = m_ast.a[id];
            const uint32_t count = m_ast.b[id];
            std::vector<CapId> added;
            for (uint32_t i = 0; i < count; ++i) {
                const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
                if (idx >= m_ast.listPool.size()) {
                    break;
                }
                const NodeId bind = m_ast.listPool[static_cast<size_t>(idx)];
                if (bind == kInvalidNode || m_ast.kinds[bind] != NodeKind::CapBind) {
                    continue;
                }
                // Handler expression is evaluated outside the new capability binding.
                if (m_ast.d[bind] != kInvalidNode) {
                    walk(m_ast.d[bind], /*isAssignLhs=*/false);
                }
                walk(m_ast.a[bind], /*isAssignLhs=*/false);
                CapId cid = std::numeric_limits<CapId>::max();
                if (bind < m_sema.nodeTargetKinds.size() && m_sema.nodeTargetKinds[bind] == TargetKind::CapHandlerLit) {
                    cid = m_sema.nodeTargets[bind];
                } else if (m_ast.names[bind] != kInvalidSym) {
                    cid = resolveCapNameFallback(m_strings.view(m_ast.names[bind]));
                }
                if (cid < m_sema.caps.size() && !m_discharged.contains(cid)) {
                    added.push_back(cid);
                }
            }
            for (CapId cid : added) {
                m_discharged.insert(cid);
            }
            walk(m_ast.c[id], /*isAssignLhs=*/false);
            for (CapId cid : added) {
                m_discharged.erase(cid);
            }
            return;
        }
        case NodeKind::TrustExpr: {
            const bool already = m_discharged.contains(kCapFfi);
            m_discharged.insert(kCapFfi);
            walk(m_ast.a[id], /*isAssignLhs=*/false);
            if (!already) {
                m_discharged.erase(kCapFfi);
            }
            return;
        }
        case NodeKind::ScopeStmt: {
            recordDirect(kCapTasks, "scope", sp);
            walk(m_ast.a[id], /*isAssignLhs=*/false);
            return;
        }
        case NodeKind::RaceExpr: {
            recordDirect(kCapTasks, "race", sp);
            walkList(m_ast.a[id], m_ast.b[id]);
            return;
        }
        case NodeKind::AssignStmt: {
            walk(m_ast.a[id], /*isAssignLhs=*/true);
            walk(m_ast.b[id], /*isAssignLhs=*/false);
            return;
        }
        case NodeKind::FieldExpr: {
            const NodeId base = m_ast.a[id];
            walk(base, /*isAssignLhs=*/false);
            if (!isAssignLhs && base != kInvalidNode && base < m_sema.nodeTypes.size()) {
                const TypeId bt = m_sema.nodeTypes[base];
                if (m_sema.types.kindOf(bt) == TypeKind::Struct) {
                    const auto& si = m_sema.types.structInfo(bt);
                    if (si.isUnion) {
                        bool allBitValid = true;
                        for (const auto& uf : si.fields) {
                            if (!m_sema.types.isBitValid(uf.type)) {
                                allBitValid = false;
                                break;
                            }
                        }
                        if (!allBitValid) {
                            std::string desc = "C union read ";
                            desc += m_strings.view(si.name);
                            if (m_ast.names[id] != kInvalidSym) {
                                desc += ".";
                                desc += m_strings.view(m_ast.names[id]);
                            }
                            recordDirect(kCapFfi, std::move(desc), sp);
                        }
                    }
                }
            }
            return;
        }
        case NodeKind::CallExpr: {
            walk(m_ast.c[id], /*isAssignLhs=*/false);
            walkList(m_ast.a[id], m_ast.b[id]);

            if (id < m_sema.nodeTargetKinds.size()) {
                const TargetKind tk = m_sema.nodeTargetKinds[id];
                const uint32_t target = m_sema.nodeTargets[id];
                if (tk == TargetKind::CapCall && target < m_sema.capCalls.size()) {
                    const auto& cc = m_sema.capCalls[target];
                    std::string reason = formatCapName(m_sema, cc.capId);
                    if (cc.capId < m_sema.caps.size() && cc.methodIdx < m_sema.caps[cc.capId].methods.size()) {
                        reason += ".";
                        reason += m_sema.caps[cc.capId].methods[cc.methodIdx].nameStr;
                    }
                    recordDirect(cc.capId, std::move(reason), sp);
                } else if (tk == TargetKind::TableParEach) {
                    recordDirect(kCapTasks, "Table.par_each", sp);
                    if (target < m_sema.tableEaches.size()) {
                        const auto& te = m_sema.tableEaches[target];
                        if (m_sema.types.kindOf(te.fnType) == TypeKind::FnType) {
                            for (CapId cid : m_sema.types.fnTypeInfo(te.fnType).needsCaps) {
                                recordDirect(cid, "Table.par_each callback", sp);
                            }
                        }
                    }
                } else if (tk == TargetKind::TableEach) {
                    if (target < m_sema.tableEaches.size()) {
                        const auto& te = m_sema.tableEaches[target];
                        if (m_sema.types.kindOf(te.fnType) == TypeKind::FnType) {
                            for (CapId cid : m_sema.types.fnTypeInfo(te.fnType).needsCaps) {
                                recordDirect(cid, "Table.each callback", sp);
                            }
                        }
                    }
                } else if (tk == TargetKind::ScopeSpawn) {
                    if (target < m_sema.scopeSpawns.size()) {
                        const auto& ss = m_sema.scopeSpawns[target];
                        if (m_sema.types.kindOf(ss.fnType) == TypeKind::FnType) {
                            for (CapId cid : m_sema.types.fnTypeInfo(ss.fnType).needsCaps) {
                                recordDirect(cid, "Scope.spawn callback", sp);
                            }
                        }
                    }
                } else if (tk == TargetKind::ThreadSpawn) {
                    recordDirect(kCapThreads, "Thread.spawn", sp);
                    if (target < m_sema.threadSpawns.size()) {
                        const auto& ts = m_sema.threadSpawns[target];
                        if (m_sema.types.kindOf(ts.fnType) == TypeKind::FnType) {
                            for (CapId cid : m_sema.types.fnTypeInfo(ts.fnType).needsCaps) {
                                recordDirect(cid, "Thread.spawn callback", sp);
                            }
                        }
                    }
                } else if (tk == TargetKind::ClosureCall) {
                    const TypeId fty = target;
                    if (m_sema.types.kindOf(fty) == TypeKind::FnType) {
                        for (CapId cid : m_sema.types.fnTypeInfo(fty).needsCaps) {
                            recordDirect(cid, "closure call", sp);
                        }
                    }
                } else if (tk == TargetKind::CFnCall) {
                    recordDirect(kCapFfi, "CFn call", sp);
                } else if (tk == TargetKind::Fn && target < m_sema.fns.size()) {
                    const auto& callee = m_sema.fns[target];
                    const bool hasStriaBody = callee.hasBody && callee.declNode != kInvalidNode
                        && callee.declNode < m_ast.d.size() && m_ast.d[callee.declNode] != kInvalidNode;
                    if (hasStriaBody) {
                        m_cur.edges.push_back(CapCallEdge{target, sp, m_discharged});
                    } else {
                        std::string prefix = "call ";
                        if (callee.isCppBridge) {
                            prefix = "cppimport ";
                        } else if (callee.isFromHeader) {
                            prefix = "cimport ";
                        } else if (callee.isExternC) {
                            prefix = "@extern(\"C\") ";
                        }
                        const std::string calleeName(m_strings.view(callee.name));
                        for (CapId cid : callee.needsCaps) {
                            recordDirect(cid, prefix + calleeName, sp);
                        }
                    }
                }
            }
            return;
        }
        case NodeKind::LambdaExpr: {
            std::vector<CapId> added;
            if (id < m_sema.nodeTargetKinds.size() && m_sema.nodeTargetKinds[id] == TargetKind::Lambda) {
                const uint32_t lamIdx = m_sema.nodeTargets[id];
                if (lamIdx < m_sema.lambdas.size()) {
                    for (CapId cid : m_sema.lambdas[lamIdx].needsCaps) {
                        if (!m_discharged.contains(cid)) {
                            added.push_back(cid);
                        }
                    }
                }
            }
            for (CapId cid : added) {
                m_discharged.insert(cid);
            }
            walk(m_ast.d[id], /*isAssignLhs=*/false);
            for (CapId cid : added) {
                m_discharged.erase(cid);
            }
            return;
        }
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
        case NodeKind::EmbedExpr:
            walkList(m_ast.a[id], m_ast.b[id]);
            return;
        case NodeKind::StructLitExpr: {
            walk(m_ast.c[id], /*isAssignLhs=*/false);
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            walkList(s, c);
            if (m_ast.d[id] != kInvalidNode) {
                walk(m_ast.d[id], /*isAssignLhs=*/false);
            } else if ((m_ast.flags[id] & kFlagZeroed) == 0U && id < m_sema.nodeTypes.size()) {
                const TypeId sty = m_sema.nodeTypes[id];
                if (m_sema.types.kindOf(sty) == TypeKind::Struct && !std::ranges::contains(m_defaultWalkStructs, sty)) {
                    m_defaultWalkStructs.push_back(sty);
                    const auto& si = m_sema.types.structInfo(sty);
                    for (const auto& f : si.fields) {
                        if (f.defaultExpr == kInvalidNode) {
                            continue;
                        }
                        bool isSet = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const uint64_t lidx = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
                            const NodeId fi = (lidx < m_ast.listPool.size()) ? m_ast.listPool[static_cast<size_t>(lidx)]
                                                                             : kInvalidNode;
                            if (fi != kInvalidNode && m_ast.names[fi] == f.name) {
                                isSet = true;
                                break;
                            }
                        }
                        if (!isSet) {
                            walk(f.defaultExpr, /*isAssignLhs=*/false);
                        }
                    }
                    m_defaultWalkStructs.pop_back();
                }
            }
            return;
        }
        case NodeKind::GenericApplyExpr:
        case NodeKind::MatchExpr:
            walk(m_ast.c[id], /*isAssignLhs=*/false);
            walkList(m_ast.a[id], m_ast.b[id]);
            return;
        case NodeKind::MatchArm:
        case NodeKind::IfExpr:
        case NodeKind::ForStmt:
        case NodeKind::WeakStmt:
        case NodeKind::LetStmt:
            walk(m_ast.a[id], /*isAssignLhs=*/false);
            walk(m_ast.b[id], /*isAssignLhs=*/false);
            walk(m_ast.c[id], /*isAssignLhs=*/false);
            return;
        case NodeKind::VarStmt:
        case NodeKind::CatchExpr:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::IndexExpr:
            walk(m_ast.a[id], /*isAssignLhs=*/false);
            walk(m_ast.b[id], /*isAssignLhs=*/false);
            return;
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
        case NodeKind::CallArg:
        case NodeKind::TupleIndexExpr:
        case NodeKind::FieldInit:
            walk(m_ast.a[id], /*isAssignLhs=*/false);
            return;
        default:
            return;
        }
    }
};

void appendCFuncJson(std::string& out, const CFuncDecl& fn, bool isMethod)
{
    out += "{\"name\":";
    appendJsonString(out, fn.isCppDtor ? ("~" + fn.name) : fn.name);
    if (!fn.cppNamespace.empty()) {
        out += ",\"namespace\":";
        appendJsonString(out, fn.cppNamespace);
    }
    if (isMethod && !fn.cppOwner.empty()) {
        out += ",\"owner\":";
        appendJsonString(out, fn.cppOwner);
    }
    out += ",\"is_ctor\":";
    out += fn.isCppCtor ? "true" : "false";
    out += ",\"is_dtor\":";
    out += fn.isCppDtor ? "true" : "false";
    out += ",\"is_const\":";
    out += fn.isCppConstMethod ? "true" : "false";
    out += ",\"is_deleted\":";
    out += fn.isDeleted ? "true" : "false";
    out += ",\"is_static\":";
    out += fn.isStaticMethod ? "true" : "false";
    out += ",\"is_noexcept\":";
    out += fn.isNoexcept ? "true" : "false";
    out += ",\"is_variadic\":";
    out += fn.isVariadic ? "true" : "false";
    out += ",\"is_ref\":";
    out += fn.returnType.isRef ? "true" : "false";
    out += ",\"return_type\":";
    appendJsonString(out, formatCTypeRef(fn.returnType));
    out += ",\"params\":[";
    for (size_t i = 0; i < fn.params.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        const auto& p = fn.params[i];
        out += "{\"name\":";
        appendJsonString(out, p.name);
        out += ",\"type\":";
        appendJsonString(out, formatCTypeRef(p.type));
        out += ",\"is_ref\":";
        out += p.type.isRef ? "true" : "false";
        out += ",\"is_const\":";
        out += p.type.isConst ? "true" : "false";
        out.push_back('}');
    }
    out += "]}";
}

bool isDirectHeaderPath(const std::filesystem::path& p)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) {
        return false;
    }
    const std::string fname = p.filename().string();
    if (fname == "stria.toml") {
        return false;
    }
    const std::string ext = p.extension().string();
    return ext != ".stria";
}

} // namespace

QueryResult querySymbols(const SymbolsQueryOptions& opts)
{
    const auto compiledFilter = compileNameFilter(opts.nameFilter, opts.filterIsRegex);
    if (!compiledFilter) {
        return makeQueryError(compiledFilter.error());
    }
    const CompiledNameFilter& nameFilter = *compiledFilter;

    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    const bool entryIsStd = (lcp.program.entryModuleId < lcp.program.modules.size()
                             && lcp.program.modules[lcp.program.entryModuleId].isStd);

    std::vector<uint32_t> selectedMods;
    for (uint32_t i = 0; i < lcp.program.modules.size(); ++i) {
        const auto& lm = lcp.program.modules[i];
        if (!opts.moduleFilter.empty()) {
            if (moduleMatchesFilter(lm, opts.moduleFilter)) {
                selectedMods.push_back(i);
            }
        } else if (!lm.isStd || entryIsStd) {
            selectedMods.push_back(i);
        }
    }

    if (!opts.moduleFilter.empty() && selectedMods.empty()) {
        return makeQueryError("module '" + opts.moduleFilter + "' not found");
    }

    std::string json = "{\"ok\":true,\"modules\":[";
    std::ostringstream human;
    bool firstMod = true;

    for (uint32_t modId : selectedMods) {
        const auto& lm = lcp.program.modules[modId];

        std::vector<uint32_t> fns;
        for (uint32_t fi = 0; fi < lcp.sema.fns.size(); ++fi) {
            const auto& fn = lcp.sema.fns[fi];
            if (fn.moduleId != modId || fn.isGenericInst || fn.isFromHeader || fn.isImplMethod
                || fn.isSyntheticCapHandlerMethod) {
                continue;
            }
            const std::string_view fnName = lcp.strings.view(fn.name);
            if (!nameFilter.matches(fnName) && !nameFilter.matches(lm.pathStr + "." + std::string(fnName))) {
                continue;
            }
            fns.push_back(fi);
        }

        struct TypeEntry
        {
            std::string name;
            std::string kind;
            std::string target;
            bool isPub = false;
            std::vector<std::string> attrs;
            QuerySpanInfo span;
            bool hasCustomAttrTarget = false;
            CustomAttrTargetKind customAttrKind = CustomAttrTargetKind::Struct;
            uint32_t customAttrId = 0;
        };
        std::vector<TypeEntry> typeEntries;

        for (TypeId tid : lcp.sema.types.allStructTypes()) {
            const auto& si = lcp.sema.types.structInfo(tid);
            if (si.moduleId != modId || si.isGenericInst) {
                continue;
            }
            const std::string name(lcp.strings.view(si.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            typeEntries.push_back(TypeEntry{name,
                                            si.isUnion ? "union" : "struct",
                                            {},
                                            si.isPub,
                                            collectStructAttributes(si),
                                            resolveNodeSpan(lcp.sources, lcp.ast, si.declNode),
                                            true,
                                            CustomAttrTargetKind::Struct,
                                            tid});
        }
        for (TypeId tid : lcp.sema.types.allTableTypes()) {
            const auto& ti = lcp.sema.types.tableInfo(tid);
            if (ti.moduleId != modId) {
                continue;
            }
            const std::string name(lcp.strings.view(ti.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            typeEntries.push_back(TypeEntry{name,
                                            "table",
                                            {},
                                            ti.isPub,
                                            {},
                                            resolveNodeSpan(lcp.sources, lcp.ast, ti.declNode),
                                            true,
                                            CustomAttrTargetKind::Table,
                                            tid});
        }
        for (TypeId tid : lcp.sema.types.allEnumTypes()) {
            const auto& ei = lcp.sema.types.enumInfo(tid);
            if (ei.moduleId != modId || ei.isGenericInst) {
                continue;
            }
            const std::string name(lcp.strings.view(ei.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            typeEntries.push_back(TypeEntry{name,
                                            "enum",
                                            {},
                                            ei.isPub,
                                            collectEnumAttributes(ei),
                                            resolveNodeSpan(lcp.sources, lcp.ast, ei.declNode),
                                            true,
                                            CustomAttrTargetKind::Enum,
                                            tid});
        }
        for (TypeId tid : lcp.sema.types.allDistinctTypes()) {
            const auto& di = lcp.sema.types.distinctInfo(tid);
            if (di.moduleId != modId || di.isGenericInst) {
                continue;
            }
            const std::string name(lcp.strings.view(di.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            typeEntries.push_back(TypeEntry{name,
                                            "distinct",
                                            lcp.sema.types.format(di.underlying, lcp.strings),
                                            di.isPub,
                                            {},
                                            resolveNodeSpan(lcp.sources, lcp.ast, di.declNode)});
        }
        for (const auto& ta : lcp.sema.typeAliases) {
            if (ta.moduleId != modId) {
                continue;
            }
            const std::string name(lcp.strings.view(ta.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            typeEntries.push_back(TypeEntry{name,
                                            "type_alias",
                                            lcp.sema.types.format(ta.target, lcp.strings),
                                            ta.isPub,
                                            {},
                                            resolveNodeSpan(lcp.sources, lcp.ast, ta.declNode)});
        }

        std::vector<uint32_t> capIndices;
        for (uint32_t ci = 0; ci < lcp.sema.caps.size(); ++ci) {
            const auto& cap = lcp.sema.caps[ci];
            if (cap.isBuiltin || cap.moduleId != modId) {
                continue;
            }
            if (!nameFilter.matches(cap.nameStr) && !nameFilter.matches(lm.pathStr + "." + cap.nameStr)) {
                continue;
            }
            capIndices.push_back(ci);
        }

        std::vector<uint32_t> capsetIndices;
        for (uint32_t csi = 0; csi < lcp.sema.capsets.size(); ++csi) {
            const auto& cs = lcp.sema.capsets[csi];
            if (cs.moduleId != modId) {
                continue;
            }
            const std::string name(lcp.strings.view(cs.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            capsetIndices.push_back(csi);
        }

        std::vector<uint32_t> constIndices;
        for (uint32_t ki = 0; ki < lcp.sema.consts.size(); ++ki) {
            const auto& c = lcp.sema.consts[ki];
            if (c.isSynthetic || c.moduleId != modId) {
                continue;
            }
            const std::string name(lcp.strings.view(c.name));
            if (!nameFilter.matches(name) && !nameFilter.matches(lm.pathStr + "." + name)) {
                continue;
            }
            constIndices.push_back(ki);
        }

        std::vector<uint32_t> testIndices;
        for (uint32_t ti = 0; ti < lcp.sema.tests.size(); ++ti) {
            const auto& t = lcp.sema.tests[ti];
            if (t.moduleId != modId) {
                continue;
            }
            if (!nameFilter.matches(t.name) && !nameFilter.matches(lm.pathStr + "::" + t.name)) {
                continue;
            }
            testIndices.push_back(ti);
        }

        std::vector<uint32_t> annotatedImplIndices;
        for (uint32_t ii = 0; ii < lcp.sema.implDecls.size(); ++ii) {
            const auto& imp = lcp.sema.implDecls[ii];
            if (imp.moduleId != modId || !implHasAnyCustomAttrs(lcp.sema, ii)) {
                continue;
            }
            const std::string targetName =
                (imp.targetType != kErrorType) ? lcp.sema.types.format(imp.targetType, lcp.strings) : "<generic>";
            if (nameFilter.active() && !nameFilter.matches(targetName)
                && !nameFilter.matches(lm.pathStr + "." + targetName)) {
                continue;
            }
            annotatedImplIndices.push_back(ii);
        }

        std::vector<uint32_t> capHandlerIndices;
        for (uint32_t hi = 0; hi < lcp.sema.capHandlerDecls.size(); ++hi) {
            const auto& h = lcp.sema.capHandlerDecls[hi];
            if (h.moduleId != modId) {
                continue;
            }
            const std::string capName =
                (h.capId < lcp.sema.caps.size()) ? lcp.sema.caps[h.capId].nameStr : std::string{};
            const std::string capQualified = capName.empty() ? h.nameStr : (capName + "." + h.nameStr);
            const std::string modQualified = lm.pathStr + "." + h.nameStr;
            const std::string fullQualified = lm.pathStr + "." + capQualified;
            if (!nameFilter.matches(h.nameStr) && !nameFilter.matches(capQualified) && !nameFilter.matches(modQualified)
                && !nameFilter.matches(fullQualified)) {
                continue;
            }
            capHandlerIndices.push_back(hi);
        }

        if (nameFilter.active() && fns.empty() && typeEntries.empty() && capIndices.empty() && capsetIndices.empty()
            && capHandlerIndices.empty() && constIndices.empty() && testIndices.empty()
            && annotatedImplIndices.empty()) {
            continue;
        }

        if (!firstMod) {
            json.push_back(',');
        }
        firstMod = false;

        json += "{\"module\":";
        appendJsonString(json, lm.pathStr);
        json += ",\"file\":";
        appendJsonString(json, lm.filePath.string());
        json += ",\"is_std\":";
        json += lm.isStd ? "true" : "false";

        human << "module " << lm.pathStr << " (" << lm.filePath.string() << ")\n";

        json += ",\"types\":[";
        for (size_t i = 0; i < typeEntries.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& te = typeEntries[i];
            json += "{\"name\":";
            appendJsonString(json, te.name);
            json += ",\"kind\":";
            appendJsonString(json, te.kind);
            json += ",\"pub\":";
            json += te.isPub ? "true" : "false";
            json += ",\"attributes\":[";
            for (size_t j = 0; j < te.attrs.size(); ++j) {
                if (j > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, te.attrs[j]);
            }
            json += "]";
            if (!te.target.empty()) {
                json += ",\"target\":";
                appendJsonString(json, te.target);
            }
            if (te.hasCustomAttrTarget) {
                appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, te.customAttrKind, te.customAttrId,
                                           0U);
            }
            json += ",\"span\":";
            appendSpanJson(json, te.span);
            json.push_back('}');

            human << "  " << (te.isPub ? "pub " : "") << te.kind << " " << te.name;
            if (!te.target.empty()) {
                human << " = " << te.target;
            }
            human << " (" << te.span.file << ":" << te.span.line << ":" << te.span.col << ")\n";
        }
        json += "]";

        json += ",\"functions\":[";
        for (size_t i = 0; i < fns.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& fn = lcp.sema.fns[fns[i]];
            const std::string sig = formatFnSignature(fn, lcp.sema, lcp.strings);
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, fn.declNode);
            json += "{\"name\":";
            appendJsonString(json, lcp.strings.view(fn.name));
            json += ",\"signature\":";
            appendJsonString(json, sig);
            json += ",\"return_type\":";
            appendJsonString(json, lcp.sema.types.format(fn.returnType, lcp.strings));
            json += ",\"params\":[";
            for (size_t p = 0; p < fn.params.size(); ++p) {
                if (p > 0) {
                    json.push_back(',');
                }
                const auto& pi = fn.params[p];
                json += "{\"name\":";
                appendJsonString(json, pi.name != kInvalidSym ? lcp.strings.view(pi.name) : std::string_view{});
                json += ",\"mode\":";
                appendJsonString(json, paramModeName(pi.mode));
                json += ",\"type\":";
                appendJsonString(json, lcp.sema.types.format(pi.type, lcp.strings));
                json.push_back('}');
            }
            json += "],\"needs\":[";
            for (size_t c = 0; c < fn.needsCaps.size(); ++c) {
                if (c > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, formatCapName(lcp.sema, fn.needsCaps[c]));
            }
            json += "],\"fails\":[";
            for (size_t f = 0; f < fn.failTypes.size(); ++f) {
                if (f > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, lcp.sema.types.format(fn.failTypes[f], lcp.strings));
            }
            json += "],\"pub\":";
            json += fn.isPub ? "true" : "false";
            json += ",\"is_extern_c\":";
            json += fn.isExternC ? "true" : "false";
            json += ",\"is_overlay\":";
            json += fn.isOverlayWrapper ? "true" : "false";
            json += ",\"is_cpp_bridge\":";
            json += fn.isCppBridge ? "true" : "false";
            appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::Fn, fns[i], 0U);
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json.push_back('}');

            human << "  " << sig << " (" << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
        }
        json += "]";

        json += ",\"caps\":[";
        for (size_t i = 0; i < capIndices.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& cap = lcp.sema.caps[capIndices[i]];
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, cap.declNode);
            json += "{\"name\":";
            appendJsonString(json, cap.nameStr);
            json += ",\"pub\":";
            json += cap.isPub ? "true" : "false";
            json += ",\"is_par\":";
            json += cap.isPar ? "true" : "false";
            json += ",\"methods\":[";
            for (size_t m = 0; m < cap.methods.size(); ++m) {
                if (m > 0) {
                    json.push_back(',');
                }
                const auto& mi = cap.methods[m];
                json += "{\"name\":";
                appendJsonString(json, mi.nameStr);
                json += ",\"is_mut\":";
                json += mi.isMut ? "true" : "false";
                json += ",\"signature\":";
                appendJsonString(json, formatCapMethodSignature(mi, lcp.sema, lcp.strings));
                json.push_back('}');
            }
            json += "],\"span\":";
            appendSpanJson(json, sp);
            json.push_back('}');

            human << "  " << (cap.isPub ? "pub " : "") << (cap.isPar ? "par " : "") << "cap " << cap.nameStr << " ("
                  << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
        }
        json += "]";

        json += ",\"capsets\":[";
        for (size_t i = 0; i < capsetIndices.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& cs = lcp.sema.capsets[capsetIndices[i]];
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, cs.declNode);
            json += "{\"name\":";
            appendJsonString(json, lcp.strings.view(cs.name));
            json += ",\"pub\":";
            json += cs.isPub ? "true" : "false";
            json += ",\"caps\":[";
            for (size_t c = 0; c < cs.caps.size(); ++c) {
                if (c > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, formatCapName(lcp.sema, cs.caps[c]));
            }
            json += "],\"span\":";
            appendSpanJson(json, sp);
            json.push_back('}');

            human << "  " << (cs.isPub ? "pub " : "") << "capset " << lcp.strings.view(cs.name) << " (" << sp.file
                  << ":" << sp.line << ":" << sp.col << ")\n";
        }
        json += "]";

        if (!capHandlerIndices.empty()) {
            json += ",\"cap_handlers\":[";
            for (size_t i = 0; i < capHandlerIndices.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& h = lcp.sema.capHandlerDecls[capHandlerIndices[i]];
                const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, h.declNode);
                const std::string capName =
                    (h.capId < lcp.sema.caps.size()) ? lcp.sema.caps[h.capId].nameStr : std::string{};
                json += "{\"name\":";
                appendJsonString(json, h.nameStr);
                json += ",\"cap\":";
                appendJsonString(json, capName);
                json += ",\"pub\":";
                json += h.isPub ? "true" : "false";
                json += ",\"params\":[";
                for (size_t p = 0; p < h.params.size(); ++p) {
                    if (p > 0) {
                        json.push_back(',');
                    }
                    const auto& pm = h.params[p];
                    json += "{\"name\":";
                    appendJsonString(json, lcp.strings.view(pm.name));
                    json += ",\"type\":";
                    appendJsonString(json, lcp.sema.types.format(pm.type, lcp.strings));
                    json += ",\"mode\":";
                    appendJsonString(json, paramModeName(pm.mode));
                    json.push_back('}');
                }
                json += "],\"needs\":[";
                for (size_t c = 0; c < h.needsCaps.size(); ++c) {
                    if (c > 0) {
                        json.push_back(',');
                    }
                    appendJsonString(json, formatCapName(lcp.sema, h.needsCaps[c]));
                }
                json += "],\"span\":";
                appendSpanJson(json, sp);
                json.push_back('}');

                human << "  " << (h.isPub ? "pub " : "") << "impl " << capName << " as " << h.nameStr << " (" << sp.file
                      << ":" << sp.line << ":" << sp.col << ")\n";
            }
            json += "]";
        }

        json += ",\"consts\":[";
        for (size_t i = 0; i < constIndices.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& c = lcp.sema.consts[constIndices[i]];
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, c.declNode);
            const std::string valStr = formatConstValue(c, lcp.sema.types, lcp.strings);
            json += "{\"name\":";
            appendJsonString(json, lcp.strings.view(c.name));
            json += ",\"type\":";
            appendJsonString(json, lcp.sema.types.format(c.type, lcp.strings));
            json += ",\"pub\":";
            json += c.isPub ? "true" : "false";
            if (!valStr.empty()) {
                json += ",\"value\":";
                appendJsonString(json, valStr);
            }
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json.push_back('}');

            human << "  " << (c.isPub ? "pub " : "") << "const " << lcp.strings.view(c.name) << ": "
                  << lcp.sema.types.format(c.type, lcp.strings);
            if (!valStr.empty()) {
                human << " = " << valStr;
            }
            human << " (" << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
        }
        json += "]";

        json += ",\"tests\":[";
        for (size_t i = 0; i < testIndices.size(); ++i) {
            if (i > 0) {
                json.push_back(',');
            }
            const auto& t = lcp.sema.tests[testIndices[i]];
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, t.declNode);
            json += "{\"name\":";
            appendJsonString(json, t.name);
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json.push_back('}');

            human << "  test \"" << t.name << "\" (" << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
        }
        json += "]";
        appendImplSummariesJson(json, lcp.sources, lcp.ast, lcp.program, lcp.sema, lcp.strings, annotatedImplIndices);
        json += "}";
    }

    json += "]}\n";
    QueryResult res;
    res.ok = true;
    res.json = std::move(json);
    res.human = human.str();
    return res;
}

QueryResult queryType(const TypeQueryOptions& opts)
{
    if (opts.name.empty()) {
        return makeQueryError("missing symbol name");
    }
    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    const QualifiedQuery q = splitQualifiedName(opts.name);
    const std::vector<uint32_t> mods =
        resolveCandidateModules(lcp.program, lcp.strings, q.modQualifier, opts.moduleFilter);

    // 1. Named types (struct, table, enum, distinct, type alias).
    ResolvedNamedType rt;
    if (resolveNamedType(lcp, mods, q.itemName, rt)) {
        const TypeId tid = rt.typeId;
        const TypeKind tk = lcp.sema.types.kindOf(tid);
        const std::string modStr = modulePathOf(lcp.program, rt.moduleId);
        const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, rt.declNode);
        const std::string formatted = lcp.sema.types.format(tid, lcp.strings);

        std::string kindStr = "type";
        if (rt.isAlias) {
            kindStr = "type_alias";
        } else if (tk == TypeKind::Struct) {
            kindStr = lcp.sema.types.structInfo(tid).isUnion ? "union" : "struct";
        } else if (tk == TypeKind::Table) {
            kindStr = "table";
        } else if (tk == TypeKind::Enum) {
            kindStr = "enum";
        } else if (tk == TypeKind::Distinct) {
            kindStr = "distinct";
        }

        TypeLayout tl = lcp.sema.types.layoutOf(tid);
        if (!tl.valid && tk == TypeKind::Table) {
            (void)computeTableHandleLayout(lcp.sema.types.tableInfo(tid), tl);
        }
        bool hasAbiHash = false;
        uint64_t abiHash = 0;
        if (tk == TypeKind::Struct && lcp.sema.types.structInfo(tid).hasAbiHash) {
            hasAbiHash = true;
            abiHash = lcp.sema.types.abiHashOf(tid, lcp.strings);
        }

        std::string json = "{\"ok\":true,\"name\":";
        appendJsonString(json, rt.displayName);
        json += ",\"kind\":";
        appendJsonString(json, kindStr);
        json += ",\"type\":";
        appendJsonString(json, formatted);
        json += ",\"module\":";
        appendJsonString(json, modStr);
        json += ",\"pub\":";
        json += rt.isPub ? "true" : "false";
        json += ",\"span\":";
        appendSpanJson(json, sp);
        json += ",\"traits\":";
        appendTraitsJson(json, lcp.sema.types, tid);

        if (tl.valid) {
            json += ",\"layout\":{\"size\":" + std::to_string(tl.size) + ",\"align\":" + std::to_string(tl.align)
                + ",\"has_padding\":" + (tl.hasPadding ? "true" : "false");
            if (hasAbiHash) {
                json += ",\"abi_hash\":" + std::to_string(abiHash) + ",\"abi_hash_hex\":";
                appendJsonString(json, hexU64Prefixed(abiHash));
            }
            json.push_back('}');
        }

        std::ostringstream human;
        human << (rt.isPub ? "pub " : "") << kindStr << " " << rt.displayName;
        if (rt.isAlias) {
            human << " = " << formatted;
        }
        human << " (module " << modStr << ", " << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
        human << "  traits: " << formatTraitsHuman(lcp.sema.types, tid) << "\n";
        if (tl.valid) {
            human << "  layout: size=" << tl.size << " align=" << tl.align;
            if (hasAbiHash) {
                human << " abi_hash=" << hexU64Prefixed(abiHash);
            }
            human << "\n";
        }

        if (tk == TypeKind::Struct) {
            const auto& si = lcp.sema.types.structInfo(tid);
            const auto attrs = collectStructAttributes(si);
            json += ",\"attributes\":[";
            for (size_t i = 0; i < attrs.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, attrs[i]);
            }
            json += "]";
            appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::Struct, tid, 0U);
            json += ",\"fields\":[";
            for (size_t i = 0; i < si.fields.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& f = si.fields[i];
                const std::string ft = lcp.sema.types.format(f.type, lcp.strings);
                json += "{\"name\":";
                appendJsonString(json, lcp.strings.view(f.name));
                json += ",\"type\":";
                appendJsonString(json, ft);
                json += ",\"is_cold\":";
                json += f.isCold ? "true" : "false";
                appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::StructField,
                                           tid, static_cast<uint32_t>(i));
                json.push_back('}');
                human << "  field " << lcp.strings.view(f.name) << ": " << ft << "\n";
            }
            json += "]";
            std::vector<uint32_t> typeImpls;
            for (uint32_t ii = 0; ii < lcp.sema.implDecls.size(); ++ii) {
                if (!lcp.sema.implDecls[ii].isGeneric && lcp.sema.implDecls[ii].targetType == tid
                    && implHasAnyCustomAttrs(lcp.sema, ii)) {
                    typeImpls.push_back(ii);
                }
            }
            appendImplSummariesJson(json, lcp.sources, lcp.ast, lcp.program, lcp.sema, lcp.strings, typeImpls);
        } else if (tk == TypeKind::Table) {
            const auto& ti = lcp.sema.types.tableInfo(tid);
            appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::Table, tid, 0U);
            json += ",\"columns\":[";
            for (size_t i = 0; i < ti.cols.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& c = ti.cols[i];
                const std::string ct = lcp.sema.types.format(c.type, lcp.strings);
                json += "{\"name\":";
                appendJsonString(json, lcp.strings.view(c.name));
                json += ",\"type\":";
                appendJsonString(json, ct);
                json += ",\"is_cold\":";
                json += c.isCold ? "true" : "false";
                appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::TableCol,
                                           tid, static_cast<uint32_t>(i));
                json.push_back('}');
                human << "  column " << (c.isCold ? "cold " : "") << lcp.strings.view(c.name) << ": " << ct << "\n";
            }
            json += "]";
            std::vector<uint32_t> typeImpls;
            for (uint32_t ii = 0; ii < lcp.sema.implDecls.size(); ++ii) {
                if (!lcp.sema.implDecls[ii].isGeneric && lcp.sema.implDecls[ii].targetType == tid
                    && implHasAnyCustomAttrs(lcp.sema, ii)) {
                    typeImpls.push_back(ii);
                }
            }
            appendImplSummariesJson(json, lcp.sources, lcp.ast, lcp.program, lcp.sema, lcp.strings, typeImpls);
        } else if (tk == TypeKind::Enum) {
            const auto& ei = lcp.sema.types.enumInfo(tid);
            const auto attrs = collectEnumAttributes(ei);
            json += ",\"attributes\":[";
            for (size_t i = 0; i < attrs.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, attrs[i]);
            }
            json += "]";
            appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::Enum, tid, 0U);
            json += ",\"is_open_extern_c\":";
            json += ei.isOpenExternC ? "true" : "false";
            json += ",\"is_bitflags\":";
            json += ei.isBitflags ? "true" : "false";
            json += ",\"variants\":[";
            for (size_t i = 0; i < ei.variants.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& v = ei.variants[i];
                json += "{\"name\":";
                appendJsonString(json, lcp.strings.view(v.name));
                json += ",\"payloads\":[";
                for (size_t p = 0; p < v.payloads.size(); ++p) {
                    if (p > 0) {
                        json.push_back(',');
                    }
                    appendJsonString(json, lcp.sema.types.format(v.payloads[p], lcp.strings));
                }
                json += "]";
                if (v.hasExplicitValue) {
                    json += ",\"value\":" + std::to_string(v.value);
                }
                appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::EnumVariant,
                                           tid, static_cast<uint32_t>(i));
                json.push_back('}');
                human << "  variant " << lcp.strings.view(v.name);
                if (!v.payloads.empty()) {
                    human << "(";
                    for (size_t p = 0; p < v.payloads.size(); ++p) {
                        if (p > 0) {
                            human << ", ";
                        }
                        human << lcp.sema.types.format(v.payloads[p], lcp.strings);
                    }
                    human << ")";
                }
                if (v.hasExplicitValue) {
                    human << " = " << v.value;
                }
                human << "\n";
            }
            json += "]";
            std::vector<uint32_t> typeImpls;
            for (uint32_t ii = 0; ii < lcp.sema.implDecls.size(); ++ii) {
                if (!lcp.sema.implDecls[ii].isGeneric && lcp.sema.implDecls[ii].targetType == tid
                    && implHasAnyCustomAttrs(lcp.sema, ii)) {
                    typeImpls.push_back(ii);
                }
            }
            appendImplSummariesJson(json, lcp.sources, lcp.ast, lcp.program, lcp.sema, lcp.strings, typeImpls);
        } else if (tk == TypeKind::Distinct) {
            const auto& di = lcp.sema.types.distinctInfo(tid);
            const std::string und = lcp.sema.types.format(di.underlying, lcp.strings);
            json += ",\"underlying\":";
            appendJsonString(json, und);
            human << "  underlying: " << und << "\n";
        }

        json += "}\n";
        return QueryResult{true, std::move(json), human.str()};
    }

    // 2. Functions.
    for (uint32_t modId : mods) {
        for (uint32_t fi = 0; fi < lcp.sema.fns.size(); ++fi) {
            const auto& fn = lcp.sema.fns[fi];
            if (fn.moduleId != modId || fn.isGenericInst || fn.isFromHeader || fn.isImplMethod
                || fn.isSyntheticCapHandlerMethod) {
                continue;
            }
            if (lcp.strings.view(fn.name) != q.itemName) {
                continue;
            }
            const std::string modStr = modulePathOf(lcp.program, modId);
            const std::string sig = formatFnSignature(fn, lcp.sema, lcp.strings);
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, fn.declNode);

            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, lcp.strings.view(fn.name));
            json += ",\"kind\":\"fn\",\"signature\":";
            appendJsonString(json, sig);
            json += ",\"module\":";
            appendJsonString(json, modStr);
            json += ",\"pub\":";
            json += fn.isPub ? "true" : "false";
            json += ",\"is_extern_c\":";
            json += fn.isExternC ? "true" : "false";
            json += ",\"is_overlay\":";
            json += fn.isOverlayWrapper ? "true" : "false";
            json += ",\"is_cpp_bridge\":";
            json += fn.isCppBridge ? "true" : "false";
            json += ",\"return_type\":";
            appendJsonString(json, lcp.sema.types.format(fn.returnType, lcp.strings));
            json += ",\"params\":[";
            for (size_t i = 0; i < fn.params.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& p = fn.params[i];
                json += "{\"name\":";
                appendJsonString(json, p.name != kInvalidSym ? lcp.strings.view(p.name) : std::string_view{});
                json += ",\"mode\":";
                appendJsonString(json, paramModeName(p.mode));
                json += ",\"type\":";
                appendJsonString(json, lcp.sema.types.format(p.type, lcp.strings));
                json.push_back('}');
            }
            json += "],\"needs\":[";
            for (size_t i = 0; i < fn.needsCaps.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, formatCapName(lcp.sema, fn.needsCaps[i]));
            }
            json += "],\"fails\":[";
            for (size_t i = 0; i < fn.failTypes.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                appendJsonString(json, lcp.sema.types.format(fn.failTypes[i], lcp.strings));
            }
            json += "]";
            appendCustomAttrsJsonField(json, lcp.program, lcp.sema, lcp.strings, CustomAttrTargetKind::Fn, fi, 0U);
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json += "}\n";

            std::ostringstream human;
            human << sig << " (module " << modStr << ", " << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
            return QueryResult{true, std::move(json), human.str()};
        }
    }

    // 3. Consts.
    for (uint32_t modId : mods) {
        for (const auto& c : lcp.sema.consts) {
            if (c.isSynthetic || c.moduleId != modId) {
                continue;
            }
            if (lcp.strings.view(c.name) != q.itemName) {
                continue;
            }
            const std::string modStr = modulePathOf(lcp.program, modId);
            const std::string typeStr = lcp.sema.types.format(c.type, lcp.strings);
            const std::string valStr = formatConstValue(c, lcp.sema.types, lcp.strings);
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, c.declNode);
            const TypeLayout tl = lcp.sema.types.layoutOf(c.type);

            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, lcp.strings.view(c.name));
            json += ",\"kind\":\"const\",\"type\":";
            appendJsonString(json, typeStr);
            if (!valStr.empty()) {
                json += ",\"value\":";
                appendJsonString(json, valStr);
            }
            json += ",\"module\":";
            appendJsonString(json, modStr);
            json += ",\"pub\":";
            json += c.isPub ? "true" : "false";
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json += ",\"traits\":";
            appendTraitsJson(json, lcp.sema.types, c.type);
            if (tl.valid) {
                json +=
                    ",\"layout\":{\"size\":" + std::to_string(tl.size) + ",\"align\":" + std::to_string(tl.align) + "}";
            }
            json += "}\n";

            std::ostringstream human;
            human << (c.isPub ? "pub " : "") << "const " << lcp.strings.view(c.name) << ": " << typeStr;
            if (!valStr.empty()) {
                human << " = " << valStr;
            }
            human << " (module " << modStr << ", " << sp.file << ":" << sp.line << ":" << sp.col << ")\n";
            return QueryResult{true, std::move(json), human.str()};
        }
    }

    // 4. User capabilities & capsets.
    for (uint32_t modId : mods) {
        for (const auto& cap : lcp.sema.caps) {
            if (cap.isBuiltin || cap.moduleId != modId || cap.nameStr != q.itemName) {
                continue;
            }
            const std::string modStr = modulePathOf(lcp.program, modId);
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, cap.declNode);
            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, cap.nameStr);
            json += ",\"kind\":\"cap\",\"module\":";
            appendJsonString(json, modStr);
            json += ",\"pub\":";
            json += cap.isPub ? "true" : "false";
            json += ",\"is_par\":";
            json += cap.isPar ? "true" : "false";
            json += ",\"is_builtin\":false,\"span\":";
            appendSpanJson(json, sp);
            json += ",\"methods\":[";
            std::ostringstream human;
            human << (cap.isPub ? "pub " : "") << (cap.isPar ? "par " : "") << "cap " << cap.nameStr << " (module "
                  << modStr << ")\n";
            for (size_t i = 0; i < cap.methods.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& m = cap.methods[i];
                const std::string sig = formatCapMethodSignature(m, lcp.sema, lcp.strings);
                json += "{\"name\":";
                appendJsonString(json, m.nameStr);
                json += ",\"is_mut\":";
                json += m.isMut ? "true" : "false";
                json += ",\"signature\":";
                appendJsonString(json, sig);
                json.push_back('}');
                human << "  " << sig << "\n";
            }
            json += "]}\n";
            return QueryResult{true, std::move(json), human.str()};
        }
        for (const auto& cs : lcp.sema.capsets) {
            if (cs.moduleId != modId || lcp.strings.view(cs.name) != q.itemName) {
                continue;
            }
            const std::string modStr = modulePathOf(lcp.program, modId);
            const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, cs.declNode);
            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, lcp.strings.view(cs.name));
            json += ",\"kind\":\"capset\",\"module\":";
            appendJsonString(json, modStr);
            json += ",\"pub\":";
            json += cs.isPub ? "true" : "false";
            json += ",\"span\":";
            appendSpanJson(json, sp);
            json += ",\"caps\":[";
            std::ostringstream human;
            human << (cs.isPub ? "pub " : "") << "capset " << lcp.strings.view(cs.name) << " = ";
            for (size_t i = 0; i < cs.caps.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                    human << ", ";
                }
                const std::string cn = formatCapName(lcp.sema, cs.caps[i]);
                appendJsonString(json, cn);
                human << cn;
            }
            json += "]}\n";
            human << "\n";
            return QueryResult{true, std::move(json), human.str()};
        }
    }

    // 5. Built-in capabilities & primitive types (when unqualified).
    if (q.modQualifier.empty() && opts.moduleFilter.empty()) {
        for (const auto& cap : lcp.sema.caps) {
            if (!cap.isBuiltin || cap.nameStr != q.itemName) {
                continue;
            }
            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, cap.nameStr);
            json += ",\"kind\":\"cap\",\"module\":\"<builtin>\",\"pub\":true,\"is_par\":";
            json += cap.isPar ? "true" : "false";
            json += ",\"is_builtin\":true,\"span\":{\"file\":\"<builtin>\",\"line\":1,\"col\":1},\"methods\":[";
            std::ostringstream human;
            human << "builtin cap " << cap.nameStr << "\n";
            for (size_t i = 0; i < cap.methods.size(); ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                const auto& m = cap.methods[i];
                const std::string sig = formatCapMethodSignature(m, lcp.sema, lcp.strings);
                json += "{\"name\":";
                appendJsonString(json, m.nameStr);
                json += ",\"is_mut\":";
                json += m.isMut ? "true" : "false";
                json += ",\"signature\":";
                appendJsonString(json, sig);
                json.push_back('}');
                human << "  " << sig << "\n";
            }
            json += "]}\n";
            return QueryResult{true, std::move(json), human.str()};
        }

        const TypeId prim = lookupPrimitiveByName(q.itemName);
        if (prim != kErrorType) {
            const TypeLayout tl = lcp.sema.types.layoutOf(prim);
            const std::string formatted = lcp.sema.types.format(prim, lcp.strings);
            std::string json = "{\"ok\":true,\"name\":";
            appendJsonString(json, formatted);
            json += ",\"kind\":\"primitive\",\"type\":";
            appendJsonString(json, formatted);
            json +=
                ",\"module\":\"<builtin>\",\"pub\":true,\"span\":{\"file\":\"<builtin>\",\"line\":1,\"col\":1},"
                "\"traits\":";
            appendTraitsJson(json, lcp.sema.types, prim);
            if (tl.valid) {
                json += ",\"layout\":{\"size\":" + std::to_string(tl.size) + ",\"align\":" + std::to_string(tl.align)
                    + ",\"has_padding\":" + (tl.hasPadding ? "true" : "false") + "}";
            }
            json += "}\n";
            std::ostringstream human;
            human << "primitive " << formatted << "\n";
            human << "  traits: " << formatTraitsHuman(lcp.sema.types, prim) << "\n";
            if (tl.valid) {
                human << "  layout: size=" << tl.size << " align=" << tl.align << "\n";
            }
            return QueryResult{true, std::move(json), human.str()};
        }
    }

    return makeQueryError("symbol '" + opts.name + "' not found");
}

QueryResult queryLayout(const LayoutQueryOptions& opts)
{
    if (opts.typeName.empty()) {
        return makeQueryError("missing type name");
    }
    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    const QualifiedQuery q = splitQualifiedName(opts.typeName);
    const std::vector<uint32_t> mods =
        resolveCandidateModules(lcp.program, lcp.strings, q.modQualifier, opts.moduleFilter);

    ResolvedNamedType rt;
    if (!resolveNamedType(lcp, mods, q.itemName, rt)) {
        return makeQueryError("type '" + opts.typeName + "' not found");
    }

    const TypeId tid = rt.typeId;
    const TypeKind tk = lcp.sema.types.kindOf(tid);
    const std::string modStr = modulePathOf(lcp.program, rt.moduleId);
    const QuerySpanInfo sp = resolveNodeSpan(lcp.sources, lcp.ast, rt.declNode);

    struct LayoutEntry
    {
        std::string name;
        std::string type;
        uint64_t byteOffset = 0;
        uint64_t bitOffset = 0;
        uint64_t bitWidth = 0;
        uint64_t size = 0;
        uint64_t align = 1;
        uint64_t arrayStride = 0;
        bool isCold = false;
        bool isPadding = false;
        bool isStridedStd140Array = false;
    };

    std::string kindStr;
    std::string layoutKindStr = "default";
    uint64_t totalSize = 0;
    uint64_t totalAlign = 1;
    bool zeroPad = false;
    bool hasPadding = false;
    bool isUnion = false;
    bool hasAbiHash = false;
    uint64_t abiHash = 0;
    std::vector<LayoutEntry> entries;

    if (tk == TypeKind::Struct) {
        const auto& si = lcp.sema.types.structInfo(tid);
        const StructLayout sl = lcp.sema.types.structLayoutOf(tid);
        if (!sl.valid) {
            return makeQueryError("failed to compute layout for '" + opts.typeName + "'");
        }
        kindStr = si.isUnion ? "union" : "struct";
        layoutKindStr = layoutKindName(si.layoutKind);
        totalSize = sl.size;
        totalAlign = sl.align;
        zeroPad = si.isZeroPad;
        hasPadding = sl.hasPadding;
        isUnion = si.isUnion;
        if (si.hasAbiHash) {
            hasAbiHash = true;
            abiHash = lcp.sema.types.abiHashOf(tid, lcp.strings);
        }

        if (si.layoutKind == StructLayoutKind::Packed) {
            for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
                const auto& f = si.fields[i];
                const auto& fl = sl.fields[i];
                entries.push_back(LayoutEntry{
                    std::string(lcp.strings.view(f.name)),
                    lcp.sema.types.format(f.type, lcp.strings),
                    fl.byteOffset,
                    fl.bitOffset,
                    fl.bitWidth,
                    fl.byteSize,
                    fl.align,
                    0,
                    f.isCold,
                    false,
                    false,
                });
            }
            if ((sl.totalBits % 8ULL) != 0) {
                const uint64_t remBits = 8ULL - (sl.totalBits % 8ULL);
                entries.push_back(LayoutEntry{
                    "<padding>",
                    "bits",
                    sl.totalBits / 8ULL,
                    sl.totalBits,
                    remBits,
                    1ULL,
                    1ULL,
                    0,
                    false,
                    true,
                    false,
                });
            }
        } else if (si.isUnion) {
            for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
                const auto& f = si.fields[i];
                const auto& fl = sl.fields[i];
                uint64_t fieldBits = 0;
                if (!bytesToBitsChecked(fl.byteSize, fieldBits)) {
                    return makeQueryError("bit-width overflow for union '" + opts.typeName + "'");
                }
                entries.push_back(LayoutEntry{
                    std::string(lcp.strings.view(f.name)),
                    lcp.sema.types.format(f.type, lcp.strings),
                    0ULL,
                    0ULL,
                    fieldBits,
                    fl.byteSize,
                    fl.align,
                    0,
                    f.isCold,
                    false,
                    false,
                });
            }
        } else if (!si.isOpaque && !si.isCppOpaque) {
            if (si.fields.empty()) {
                // Empty structs use a 1-byte C11 sentinel; only emit padding for extra alignment bytes beyond 1.
                if (sl.size > 1ULL) {
                    const uint64_t padBytes = sl.size - 1ULL;
                    uint64_t padBits = 0;
                    if (!bytesToBitsChecked(padBytes, padBits)) {
                        return makeQueryError("bit-width overflow for struct '" + opts.typeName + "'");
                    }
                    entries.push_back(LayoutEntry{
                        "<padding>",
                        "[u8; " + std::to_string(padBytes) + "]",
                        1ULL,
                        8ULL,
                        padBits,
                        padBytes,
                        1ULL,
                        0,
                        false,
                        true,
                        false,
                    });
                }
            } else {
                uint64_t cursor = 0;
                const bool hasOrder =
                    (sl.physicalOrder.size() == si.fields.size() && sl.fields.size() == si.fields.size());
                for (size_t pi = 0; pi < si.fields.size() && pi < sl.fields.size(); ++pi) {
                    const size_t i = hasOrder ? static_cast<size_t>(sl.physicalOrder[pi]) : pi;
                    const auto& f = si.fields[i];
                    const auto& fl = sl.fields[i];
                    if (fl.byteOffset > cursor) {
                        const uint64_t padBytes = fl.byteOffset - cursor;
                        uint64_t cursorBits = 0;
                        uint64_t padBits = 0;
                        if (!bytesToBitsChecked(cursor, cursorBits) || !bytesToBitsChecked(padBytes, padBits)) {
                            return makeQueryError("bit-width overflow for struct '" + opts.typeName + "'");
                        }
                        entries.push_back(LayoutEntry{
                            "<padding>",
                            "[u8; " + std::to_string(padBytes) + "]",
                            cursor,
                            cursorBits,
                            padBits,
                            padBytes,
                            1ULL,
                            0,
                            false,
                            true,
                            false,
                        });
                    }
                    uint64_t offBits = 0;
                    uint64_t fieldBits = 0;
                    if (!bytesToBitsChecked(fl.byteOffset, offBits) || !bytesToBitsChecked(fl.byteSize, fieldBits)
                        || !queryAddCheckedU64(fl.byteOffset, fl.byteSize, cursor)) {
                        return makeQueryError("layout overflow for struct '" + opts.typeName + "'");
                    }
                    entries.push_back(LayoutEntry{
                        std::string(lcp.strings.view(f.name)),
                        lcp.sema.types.format(f.type, lcp.strings),
                        fl.byteOffset,
                        offBits,
                        fieldBits,
                        fl.byteSize,
                        fl.align,
                        fl.arrayStride,
                        f.isCold,
                        false,
                        fl.isStridedStd140Array,
                    });
                }
                if (sl.size > cursor) {
                    const uint64_t padBytes = sl.size - cursor;
                    uint64_t cursorBits = 0;
                    uint64_t padBits = 0;
                    if (!bytesToBitsChecked(cursor, cursorBits) || !bytesToBitsChecked(padBytes, padBits)) {
                        return makeQueryError("bit-width overflow for struct '" + opts.typeName + "'");
                    }
                    entries.push_back(LayoutEntry{
                        "<padding>",
                        "[u8; " + std::to_string(padBytes) + "]",
                        cursor,
                        cursorBits,
                        padBits,
                        padBytes,
                        1ULL,
                        0,
                        false,
                        true,
                        false,
                    });
                }
            }
        }
    } else if (tk == TypeKind::Table) {
        const auto& ti = lcp.sema.types.tableInfo(tid);
        TypeLayout handleLayout;
        if (!computeTableHandleLayout(ti, handleLayout)) {
            return makeQueryError("layout overflow for table '" + opts.typeName + "'");
        }
        kindStr = "table";
        layoutKindStr = "default";
        totalSize = handleLayout.size;
        totalAlign = handleLayout.align;
        hasPadding = handleLayout.hasPadding;
        for (const auto& col : ti.cols) {
            const TypeLayout cl = lcp.sema.types.layoutOf(col.type);
            if (!cl.valid) {
                return makeQueryError("failed to compute layout for column '" + std::string(lcp.strings.view(col.name))
                                      + "' of table '" + opts.typeName + "'");
            }
            uint64_t colBits = 0;
            if (!bytesToBitsChecked(cl.size, colBits)) {
                return makeQueryError("bit-width overflow for column '" + std::string(lcp.strings.view(col.name))
                                      + "' of table '" + opts.typeName + "'");
            }
            const uint64_t colAlign = col.isCold ? cl.align : std::max<uint64_t>(cl.align, 64ULL);
            entries.push_back(LayoutEntry{
                std::string(lcp.strings.view(col.name)),
                lcp.sema.types.format(col.type, lcp.strings),
                0ULL,
                0ULL,
                colBits,
                cl.size,
                colAlign,
                0,
                col.isCold,
                false,
                false,
            });
        }
    } else if (tk == TypeKind::Enum) {
        const auto& ei = lcp.sema.types.enumInfo(tid);
        const TypeLayout tl = lcp.sema.types.layoutOf(tid);
        if (!tl.valid) {
            return makeQueryError("failed to compute layout for enum '" + opts.typeName + "'");
        }
        kindStr = "enum";
        layoutKindStr = ei.isOpenExternC ? "repr(C)" : "default";
        totalSize = tl.size;
        totalAlign = tl.align;
        hasPadding = tl.hasPadding;

        uint64_t maxPayloadSize = 0;
        uint64_t maxPayloadAlign = 1;
        bool hasPayload = false;
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                hasPayload = true;
                uint64_t off = 0;
                uint64_t pal = 1;
                for (TypeId pt : v.payloads) {
                    const TypeLayout pl = lcp.sema.types.layoutOf(pt);
                    if (!pl.valid) {
                        return makeQueryError("failed to compute payload layout for enum '" + opts.typeName + "'");
                    }
                    const uint64_t a = std::max<uint64_t>(pl.align, 1ULL);
                    uint64_t aligned = 0;
                    if (!queryAlignUpChecked(off, a, aligned) || !queryAddCheckedU64(aligned, pl.size, off)) {
                        return makeQueryError("payload layout overflow for enum '" + opts.typeName + "'");
                    }
                    pal = std::max(pal, a);
                }
                uint64_t variantSize = 0;
                if (!queryAlignUpChecked(off, pal, variantSize)) {
                    return makeQueryError("payload layout overflow for enum '" + opts.typeName + "'");
                }
                maxPayloadSize = std::max(maxPayloadSize, variantSize);
                maxPayloadAlign = std::max(maxPayloadAlign, pal);
            }
        }
        const uint64_t tagSize = 4ULL;
        entries.push_back(LayoutEntry{
            "<tag>",
            "i32",
            0ULL,
            0ULL,
            tagSize * 8ULL,
            tagSize,
            tagSize,
            0,
            false,
            false,
            false,
        });
        if (hasPayload) {
            uint64_t paddedUnionSize = 0;
            uint64_t payloadOff = 0;
            uint64_t endOff = 0;
            uint64_t payloadOffBits = 0;
            uint64_t paddedUnionBits = 0;
            if (!queryAlignUpChecked(maxPayloadSize, maxPayloadAlign, paddedUnionSize)
                || !queryAlignUpChecked(tagSize, maxPayloadAlign, payloadOff)
                || !queryAddCheckedU64(payloadOff, paddedUnionSize, endOff)
                || !bytesToBitsChecked(payloadOff, payloadOffBits)
                || !bytesToBitsChecked(paddedUnionSize, paddedUnionBits)) {
                return makeQueryError("payload layout overflow for enum '" + opts.typeName + "'");
            }
            if (payloadOff > tagSize) {
                const uint64_t pad = payloadOff - tagSize;
                uint64_t padBits = 0;
                if (!bytesToBitsChecked(pad, padBits)) {
                    return makeQueryError("bit-width overflow for enum '" + opts.typeName + "'");
                }
                entries.push_back(LayoutEntry{
                    "<padding>",
                    "[u8; " + std::to_string(pad) + "]",
                    tagSize,
                    tagSize * 8ULL,
                    padBits,
                    pad,
                    1ULL,
                    0,
                    false,
                    true,
                    false,
                });
            }
            entries.push_back(LayoutEntry{
                "<payload>",
                "union",
                payloadOff,
                payloadOffBits,
                paddedUnionBits,
                paddedUnionSize,
                maxPayloadAlign,
                0,
                false,
                false,
                false,
            });
            if (tl.size > endOff) {
                const uint64_t tailPad = tl.size - endOff;
                uint64_t endOffBits = 0;
                uint64_t tailPadBits = 0;
                if (!bytesToBitsChecked(endOff, endOffBits) || !bytesToBitsChecked(tailPad, tailPadBits)) {
                    return makeQueryError("bit-width overflow for enum '" + opts.typeName + "'");
                }
                entries.push_back(LayoutEntry{
                    "<padding>",
                    "[u8; " + std::to_string(tailPad) + "]",
                    endOff,
                    endOffBits,
                    tailPadBits,
                    tailPad,
                    1ULL,
                    0,
                    false,
                    true,
                    false,
                });
            }
        }
    } else if (tk == TypeKind::Distinct) {
        const auto& di = lcp.sema.types.distinctInfo(tid);
        const TypeLayout tl = lcp.sema.types.layoutOf(tid);
        if (!tl.valid) {
            return makeQueryError("failed to compute layout for distinct '" + opts.typeName + "'");
        }
        uint64_t rawBits = 0;
        if (!bytesToBitsChecked(tl.size, rawBits)) {
            return makeQueryError("bit-width overflow for distinct '" + opts.typeName + "'");
        }
        kindStr = "distinct";
        layoutKindStr = "default";
        totalSize = tl.size;
        totalAlign = tl.align;
        hasPadding = tl.hasPadding;
        entries.push_back(LayoutEntry{
            "raw",
            lcp.sema.types.format(di.underlying, lcp.strings),
            0ULL,
            0ULL,
            rawBits,
            tl.size,
            tl.align,
            0,
            false,
            false,
            false,
        });
    } else {
        return makeQueryError("type '" + opts.typeName + "' does not have a nominal struct/table/enum/distinct layout");
    }

    std::string json = "{\"ok\":true,\"name\":";
    appendJsonString(json, rt.displayName);
    json += ",\"kind\":";
    appendJsonString(json, kindStr);
    json += ",\"module\":";
    appendJsonString(json, modStr);
    json += ",\"span\":";
    appendSpanJson(json, sp);
    json += ",\"layout_kind\":";
    appendJsonString(json, layoutKindStr);
    json += ",\"size\":" + std::to_string(totalSize);
    json += ",\"align\":" + std::to_string(totalAlign);
    json += ",\"zero_pad\":";
    json += zeroPad ? "true" : "false";
    json += ",\"has_padding\":";
    json += hasPadding ? "true" : "false";
    json += ",\"is_union\":";
    json += isUnion ? "true" : "false";
    if (hasAbiHash) {
        json += ",\"abi_hash\":" + std::to_string(abiHash);
        json += ",\"abi_hash_hex\":";
        appendJsonString(json, hexU64Prefixed(abiHash));
    }
    json += ",\"fields\":[";

    std::ostringstream human;
    human << kindStr << " " << rt.displayName << " (layout=" << layoutKindStr << ", size=" << totalSize
          << ", align=" << totalAlign << ", zero_pad=" << (zeroPad ? "true" : "false")
          << ", union=" << (isUnion ? "true" : "false");
    if (hasAbiHash) {
        human << ", abi_hash=" << hexU64Prefixed(abiHash);
    }
    human << ")\n";

    for (size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) {
            json.push_back(',');
        }
        const auto& e = entries[i];
        json += "{\"name\":";
        appendJsonString(json, e.name);
        json += ",\"type\":";
        appendJsonString(json, e.type);
        json += ",\"byte_offset\":" + std::to_string(e.byteOffset);
        json += ",\"bit_offset\":" + std::to_string(e.bitOffset);
        json += ",\"bit_width\":" + std::to_string(e.bitWidth);
        json += ",\"size\":" + std::to_string(e.size);
        json += ",\"align\":" + std::to_string(e.align);
        json += ",\"is_cold\":";
        json += e.isCold ? "true" : "false";
        json += ",\"is_padding\":";
        json += e.isPadding ? "true" : "false";
        json += ",\"is_strided_std140_array\":";
        json += e.isStridedStd140Array ? "true" : "false";
        if (e.arrayStride > 0) {
            json += ",\"array_stride\":" + std::to_string(e.arrayStride);
        }
        json.push_back('}');

        human << "  +" << e.byteOffset << " (bit " << e.bitOffset << ", " << e.bitWidth << "b) " << e.name << ": "
              << e.type << " [size=" << e.size << ", align=" << e.align;
        if (e.isCold) {
            human << ", cold";
        }
        if (e.isStridedStd140Array) {
            human << ", std140_stride=" << e.arrayStride;
        }
        human << "]\n";
    }
    json += "]}\n";

    return QueryResult{true, std::move(json), human.str()};
}

QueryResult queryCapTrace(const CapTraceQueryOptions& opts)
{
    if (opts.fnName.empty()) {
        return makeQueryError("missing function name");
    }
    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    const QualifiedQuery q = splitQualifiedName(opts.fnName);
    const std::vector<uint32_t> mods =
        resolveCandidateModules(lcp.program, lcp.strings, q.modQualifier, opts.moduleFilter);

    uint32_t rootFnIdx = std::numeric_limits<uint32_t>::max();
    for (uint32_t modId : mods) {
        for (uint32_t fi = 0; fi < lcp.sema.fns.size(); ++fi) {
            const auto& fn = lcp.sema.fns[fi];
            if (fn.moduleId != modId || fn.isGenericInst || fn.isFromHeader || fn.isImplMethod
                || fn.isSyntheticCapHandlerMethod) {
                continue;
            }
            if (lcp.strings.view(fn.name) == q.itemName) {
                rootFnIdx = fi;
                break;
            }
        }
        if (rootFnIdx != std::numeric_limits<uint32_t>::max()) {
            break;
        }
    }
    if (rootFnIdx == std::numeric_limits<uint32_t>::max()) {
        return makeQueryError("function '" + opts.fnName + "' not found");
    }

    bool filterByCap = false;
    CapId targetCapId = 0;
    if (!opts.capFilter.empty()) {
        const QualifiedQuery cq = splitQualifiedName(opts.capFilter);
        bool foundCap = false;
        for (const auto& cap : lcp.sema.caps) {
            if (cap.nameStr == cq.itemName) {
                if (!cq.modQualifier.empty() && !cap.isBuiltin) {
                    const auto cMods = resolveCandidateModules(lcp.program, lcp.strings, cq.modQualifier, {});
                    if (std::find(cMods.begin(), cMods.end(), cap.moduleId) == cMods.end()) {
                        continue;
                    }
                }
                targetCapId = cap.id;
                foundCap = true;
                break;
            }
        }
        if (!foundCap) {
            return makeQueryError("unknown capability '" + opts.capFilter + "'");
        }
        filterByCap = true;
    }

    // Build per-function direct cap uses and call graph edges across all functions.
    CapGraphBuilder builder(lcp.ast, lcp.sema, lcp.strings);
    std::vector<FnCapGraphNode> graph(lcp.sema.fns.size());
    for (uint32_t fi = 0; fi < lcp.sema.fns.size(); ++fi) {
        graph[fi] = builder.analyzeFn(fi);
    }

    // Determine candidate capabilities to trace.
    std::set<CapId> candidateCaps;
    if (filterByCap) {
        candidateCaps.insert(targetCapId);
    } else {
        // BFS the full call graph from rootFnIdx to discover all reachable capabilities.
        std::unordered_set<uint32_t> visited;
        std::queue<uint32_t> work;
        visited.insert(rootFnIdx);
        work.push(rootFnIdx);
        while (!work.empty()) {
            const uint32_t u = work.front();
            work.pop();
            for (const auto& du : graph[u].directUses) {
                candidateCaps.insert(du.capId);
            }
            for (CapId cid : lcp.sema.fns[u].needsCaps) {
                if (u != rootFnIdx) {
                    candidateCaps.insert(cid);
                }
            }
            for (const auto& e : graph[u].edges) {
                if (visited.insert(e.calleeFnIdx).second) {
                    work.push(e.calleeFnIdx);
                }
            }
        }
    }

    struct ChainStep
    {
        std::string label;
        std::string kind; // "fn" | "call" | "cap_site" | "declared"
        QuerySpanInfo span;
    };

    struct CapChain
    {
        CapId capId = 0;
        std::string summary;
        std::vector<ChainStep> steps;
    };

    auto fnDisplayName = [&](uint32_t fi) -> std::string {
        const auto& fn = lcp.sema.fns[fi];
        const std::string base(lcp.strings.view(fn.name));
        if (fn.moduleId == lcp.sema.fns[rootFnIdx].moduleId || fn.moduleId >= lcp.program.modules.size()) {
            return base;
        }
        return lcp.program.modules[fn.moduleId].pathStr + "." + base;
    };

    std::vector<CapChain> chains;
    for (CapId cid : candidateCaps) {
        // Shortest-path BFS from rootFnIdx respecting `with`/`trust` discharge edges for `cid`.
        struct BfsParent
        {
            uint32_t prevFn = std::numeric_limits<uint32_t>::max();
            Span viaSpan{};
        };
        std::unordered_map<uint32_t, BfsParent> parent;
        std::queue<uint32_t> qBfs;
        parent[rootFnIdx] = BfsParent{};
        qBfs.push(rootFnIdx);

        uint32_t hitFn = std::numeric_limits<uint32_t>::max();
        const CapDirectUse* hitSite = nullptr;
        uint32_t fallbackDeclFn = std::numeric_limits<uint32_t>::max();

        while (!qBfs.empty()) {
            const uint32_t u = qBfs.front();
            qBfs.pop();

            for (const auto& du : graph[u].directUses) {
                if (du.capId == cid) {
                    hitFn = u;
                    hitSite = &du;
                    break;
                }
            }
            if (hitSite != nullptr) {
                break;
            }

            if (u != rootFnIdx && fallbackDeclFn == std::numeric_limits<uint32_t>::max()) {
                const auto& nc = lcp.sema.fns[u].needsCaps;
                if (std::find(nc.begin(), nc.end(), cid) != nc.end()) {
                    fallbackDeclFn = u;
                }
            }

            for (const auto& edge : graph[u].edges) {
                if (edge.dischargedCaps.contains(cid)) {
                    continue;
                }
                if (!parent.contains(edge.calleeFnIdx)) {
                    parent[edge.calleeFnIdx] = BfsParent{u, edge.callSpan};
                    qBfs.push(edge.calleeFnIdx);
                }
            }
        }

        if (hitSite == nullptr && fallbackDeclFn == std::numeric_limits<uint32_t>::max()) {
            continue;
        }

        const uint32_t endFn = (hitSite != nullptr) ? hitFn : fallbackDeclFn;
        std::vector<std::pair<uint32_t, Span>> revPath;
        uint32_t cur = endFn;
        while (cur != std::numeric_limits<uint32_t>::max()) {
            const auto& bp = parent.at(cur);
            revPath.emplace_back(cur, bp.viaSpan);
            cur = bp.prevFn;
        }
        std::reverse(revPath.begin(), revPath.end());

        CapChain chain;
        chain.capId = cid;
        for (size_t i = 0; i < revPath.size(); ++i) {
            const uint32_t fi = revPath[i].first;
            const std::string label = fnDisplayName(fi);
            const QuerySpanInfo stepSpan = (i == 0) ? resolveNodeSpan(lcp.sources, lcp.ast, lcp.sema.fns[fi].declNode)
                                                    : resolveSpan(lcp.sources, revPath[i].second);
            chain.steps.push_back(ChainStep{label, (i == 0) ? "fn" : "call", stepSpan});
            if (i > 0) {
                chain.summary += " -> ";
            }
            chain.summary += label;
        }
        if (hitSite != nullptr) {
            chain.steps.push_back(ChainStep{hitSite->reason, "cap_site", resolveSpan(lcp.sources, hitSite->span)});
            chain.summary += " -> " + hitSite->reason;
        } else {
            const std::string declReason = "needs " + formatCapName(lcp.sema, cid);
            chain.steps.push_back(
                ChainStep{declReason, "declared", resolveNodeSpan(lcp.sources, lcp.ast, lcp.sema.fns[endFn].declNode)});
            chain.summary += " -> " + declReason;
        }
        chains.push_back(std::move(chain));
    }

    const auto& rootFn = lcp.sema.fns[rootFnIdx];
    const std::string rootMod = modulePathOf(lcp.program, rootFn.moduleId);
    const std::string rootName(lcp.strings.view(rootFn.name));
    const QuerySpanInfo rootSpan = resolveNodeSpan(lcp.sources, lcp.ast, rootFn.declNode);

    std::unordered_set<CapId> declaredSet(rootFn.needsCaps.begin(), rootFn.needsCaps.end());
    std::vector<CapId> missingCaps;
    for (const auto& ch : chains) {
        if (declaredSet.contains(ch.capId)) {
            continue;
        }
        missingCaps.push_back(ch.capId);
    }

    std::string json = "{\"ok\":true,\"function\":";
    appendJsonString(json, rootName);
    json += ",\"module\":";
    appendJsonString(json, rootMod);
    json += ",\"span\":";
    appendSpanJson(json, rootSpan);
    json += ",\"has_errors\":";
    json += lcp.diags.hasErrors() ? "true" : "false";

    json += ",\"declared_caps\":[";
    for (size_t i = 0; i < rootFn.needsCaps.size(); ++i) {
        if (i > 0) {
            json.push_back(',');
        }
        appendJsonString(json, formatCapName(lcp.sema, rootFn.needsCaps[i]));
    }
    json += "],\"missing_caps\":[";
    for (size_t i = 0; i < missingCaps.size(); ++i) {
        if (i > 0) {
            json.push_back(',');
        }
        appendJsonString(json, formatCapName(lcp.sema, missingCaps[i]));
    }
    json += "],\"direct_uses\":[";
    bool firstDirect = true;
    for (const auto& du : graph[rootFnIdx].directUses) {
        if (filterByCap && du.capId != targetCapId) {
            continue;
        }
        if (!firstDirect) {
            json.push_back(',');
        }
        firstDirect = false;
        const QuerySpanInfo sp = resolveSpan(lcp.sources, du.span);
        json += "{\"cap\":";
        appendJsonString(json, formatCapName(lcp.sema, du.capId));
        json += ",\"reason\":";
        appendJsonString(json, du.reason);
        json += ",\"file\":";
        appendJsonString(json, sp.file);
        json += ",\"line\":" + std::to_string(sp.line) + ",\"col\":" + std::to_string(sp.col) + "}";
    }
    json += "],\"chains\":[";
    for (size_t i = 0; i < chains.size(); ++i) {
        if (i > 0) {
            json.push_back(',');
        }
        const auto& ch = chains[i];
        json += "{\"cap\":";
        appendJsonString(json, formatCapName(lcp.sema, ch.capId));
        json += ",\"summary\":";
        appendJsonString(json, ch.summary);
        json += ",\"steps\":[";
        for (size_t s = 0; s < ch.steps.size(); ++s) {
            if (s > 0) {
                json.push_back(',');
            }
            const auto& st = ch.steps[s];
            json += "{\"label\":";
            appendJsonString(json, st.label);
            json += ",\"kind\":";
            appendJsonString(json, st.kind);
            json += ",\"file\":";
            appendJsonString(json, st.span.file);
            json += ",\"line\":" + std::to_string(st.span.line) + ",\"col\":" + std::to_string(st.span.col) + "}";
        }
        json += "]}";
    }
    json += "]}\n";

    std::ostringstream human;
    human << "cap-trace " << rootMod << "." << rootName << " (" << rootSpan.file << ":" << rootSpan.line << ":"
          << rootSpan.col << ")\n";
    human << "  declared:";
    if (rootFn.needsCaps.empty()) {
        human << " (none)";
    } else {
        for (CapId cid : rootFn.needsCaps) {
            human << " " << formatCapName(lcp.sema, cid);
        }
    }
    human << "\n";
    if (!missingCaps.empty()) {
        human << "  missing:";
        for (CapId cid : missingCaps) {
            human << " " << formatCapName(lcp.sema, cid);
        }
        human << "\n";
    }
    if (chains.empty()) {
        human << "  chains: (none)\n";
    } else {
        for (const auto& ch : chains) {
            human << "  [" << formatCapName(lcp.sema, ch.capId) << "] " << ch.summary << "\n";
        }
    }

    return QueryResult{true, std::move(json), human.str()};
}

QueryResult queryHeader(const HeaderQueryOptions& opts)
{
    if (opts.path.empty()) {
        return makeQueryError("missing path or header");
    }
    if (opts.path.find('\0') != std::string::npos) {
        return makeQueryError("invalid path containing embedded NUL byte");
    }
    if (opts.lang == CIndexLang::Cpp && !opts.cppStd.empty() && !isSafeCppStd(opts.cppStd)) {
        return makeQueryError("unsafe C++ standard '" + opts.cppStd + "'");
    }
    for (const auto& d : opts.includeDirs) {
        if (!isSafeSystemPath(d)) {
            return makeQueryError("unsafe include directory '" + d + "'");
        }
    }
    for (const auto& def : opts.defines) {
        if (!isSafeDefineString(def)) {
            return makeQueryError("unsafe preprocessor define '" + def + "'");
        }
    }

    const auto compiledFilter = compileNameFilter(opts.filter, opts.filterIsRegex);
    if (!compiledFilter) {
        return makeQueryError(compiledFilter.error());
    }
    const CompiledNameFilter& nameFilter = *compiledFilter;

    std::vector<CIndexRequest> requests;
    const std::filesystem::path inputPath(opts.path);
    std::error_code ec;

    if (isDirectHeaderPath(inputPath)) {
        const auto canon = std::filesystem::weakly_canonical(inputPath, ec);
        const std::filesystem::path resolved = ec ? inputPath : canon;
        CIndexRequest req;
        req.lang = opts.lang;
        req.headerName = resolved.filename().string();
        req.cppStd = opts.cppStd.empty() ? "c++23" : opts.cppStd;
        req.includeDirs.push_back(resolved.parent_path());
        for (const auto& d : opts.includeDirs) {
            const std::filesystem::path dp(d);
            if (dp.is_absolute()) {
                req.includeDirs.push_back(dp);
            } else if (std::filesystem::exists(resolved.parent_path() / dp, ec)) {
                req.includeDirs.push_back(resolved.parent_path() / dp);
            } else {
                req.includeDirs.push_back(dp);
            }
        }
        req.defines = opts.defines;
        requests.push_back(std::move(req));
    } else {
        // Inspect a Stria project / directory / stria.toml / .stria file.
        SourceManager sources;
        StringPool strings;
        DiagSink diags;
        AstPool ast;
        Program program;
        LoadOptions loadOpts;
        loadOpts.noCodegen = true;
        if (!loadProgram(inputPath, sources, strings, ast, diags, program, loadOpts) || program.modules.empty()) {
            const std::string msg = !diags.diagnostics().empty() ? diags.diagnostics().front().message
                                                                 : ("failed to load '" + opts.path + "'");
            return makeQueryError(msg);
        }

        std::unordered_set<std::string> seenHeaders;
        auto addFromManifestC = [&](const CHeaderEntry& he, const std::filesystem::path& pkgRoot) {
            if (!seenHeaders.insert(he.header).second) {
                return;
            }
            CIndexRequest req;
            req.lang = CIndexLang::C;
            req.headerName = he.header;
            for (const auto& d : he.includeDirs) {
                if (isSafeRelativePath(d)) {
                    req.includeDirs.push_back(pkgRoot.empty() ? std::filesystem::path(d) : (pkgRoot / d));
                }
            }
            for (const auto& d : opts.includeDirs) {
                const std::filesystem::path dp(d);
                req.includeDirs.push_back((dp.is_absolute() || pkgRoot.empty()) ? dp : (pkgRoot / dp));
            }
            req.defines = he.defines;
            for (const auto& def : opts.defines) {
                req.defines.push_back(def);
            }
            req.pkgConfig = he.pkgConfig;
            if (!pkgRoot.empty()) {
                req.cacheDir = resolveProjectCacheDir(pkgRoot) / "cidx";
            }
            requests.push_back(std::move(req));
        };
        auto addFromManifestCpp = [&](const CppHeaderEntry& he, const std::filesystem::path& pkgRoot) {
            if (!seenHeaders.insert(he.header).second) {
                return;
            }
            CIndexRequest req;
            req.lang = CIndexLang::Cpp;
            req.headerName = he.header;
            req.cppStd = !he.std.empty() ? he.std : (opts.cppStd.empty() ? "c++23" : opts.cppStd);
            for (const auto& d : he.includeDirs) {
                if (isSafeRelativePath(d)) {
                    req.includeDirs.push_back(pkgRoot.empty() ? std::filesystem::path(d) : (pkgRoot / d));
                }
            }
            for (const auto& d : opts.includeDirs) {
                const std::filesystem::path dp(d);
                req.includeDirs.push_back((dp.is_absolute() || pkgRoot.empty()) ? dp : (pkgRoot / dp));
            }
            req.defines = he.defines;
            for (const auto& def : opts.defines) {
                req.defines.push_back(def);
            }
            if (!pkgRoot.empty()) {
                req.cacheDir = resolveProjectCacheDir(pkgRoot) / "cidx";
            }
            requests.push_back(std::move(req));
        };

        if (program.manifest) {
            if (opts.lang == CIndexLang::C) {
                for (const auto& he : program.manifest->cHeaders) {
                    addFromManifestC(he, program.manifest->rootDir);
                }
            } else {
                for (const auto& he : program.manifest->cppHeaders) {
                    addFromManifestCpp(he, program.manifest->rootDir);
                }
            }
        }

        // Also inspect module-level headers and `cimport` / `cppimport` declarations.
        for (const auto& lm : program.modules) {
            if (opts.lang == CIndexLang::C) {
                for (const auto& he : lm.cHeaders) {
                    addFromManifestC(he, lm.packageRoot);
                }
            } else {
                for (const auto& he : lm.cppHeaders) {
                    addFromManifestCpp(he, lm.packageRoot);
                }
            }
            if (lm.fileRoot == kInvalidNode || lm.fileRoot >= ast.kinds.size()) {
                continue;
            }
            const uint32_t start = ast.a[lm.fileRoot];
            const uint32_t count = ast.b[lm.fileRoot];
            for (uint32_t i = 0; i < count; ++i) {
                const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
                if (idx >= ast.listPool.size()) {
                    break;
                }
                const NodeId decl = ast.listPool[static_cast<size_t>(idx)];
                const NodeKind nk = ast.kinds[decl];
                if ((opts.lang == CIndexLang::C && nk != NodeKind::CImportDecl)
                    || (opts.lang == CIndexLang::Cpp && nk != NodeKind::CppImportDecl)) {
                    continue;
                }
                if (!evalDeclTargetAttrs(ast, strings, decl, program.target, nullptr)) {
                    continue;
                }
                std::string hdrName;
                if (ast.names[decl] == kInvalidSym || !unquoteSimpleString(strings.view(ast.names[decl]), hdrName)
                    || hdrName.empty()) {
                    continue;
                }
                if (!seenHeaders.insert(hdrName).second) {
                    continue;
                }
                CIndexRequest req;
                req.lang = opts.lang;
                req.headerName = hdrName;
                req.cppStd = opts.cppStd.empty() ? "c++23" : opts.cppStd;
                if (!lm.filePath.empty()) {
                    req.includeDirs.push_back(lm.filePath.parent_path());
                }
                if (!lm.packageRoot.empty()) {
                    req.includeDirs.push_back(lm.packageRoot);
                    req.cacheDir = resolveProjectCacheDir(lm.packageRoot) / "cidx";
                }
                for (const auto& d : opts.includeDirs) {
                    req.includeDirs.emplace_back(d);
                }
                req.defines = opts.defines;
                requests.push_back(std::move(req));
            }
        }

        if (requests.empty()) {
            const std::string kind = (opts.lang == CIndexLang::Cpp) ? "C++" : "C";
            return makeQueryError("no " + kind + " headers configured or imported in '" + opts.path + "'");
        }
    }

    std::string json = "{\"ok\":true,\"lang\":";
    appendJsonString(json, opts.lang == CIndexLang::Cpp ? "cpp" : "c");
    json += ",\"headers\":[";
    std::ostringstream human;

    for (size_t hi = 0; hi < requests.size(); ++hi) {
        CIndex idx;
        std::string idxErr;
        if (!indexHeader(requests[hi], idx, idxErr)) {
            return makeQueryError("failed to index header '" + requests[hi].headerName + "': " + idxErr);
        }
        if (hi > 0) {
            json.push_back(',');
        }
        json += "{\"header\":";
        appendJsonString(json, idx.headerName);
        json += ",\"resolved_path\":";
        appendJsonString(json, idx.resolvedHeaderPath);
        json += ",\"cached\":";
        json += idx.loadedFromCache ? "true" : "false";

        human << "header " << idx.headerName << " (" << idx.resolvedHeaderPath << ")\n";

        json += ",\"records\":[";
        bool firstRec = true;
        for (const auto& r : idx.records) {
            bool matches = nameFilter.matches(r.name);
            if (!matches) {
                for (const auto& m : r.methods) {
                    if (nameFilter.matches(m.name)) {
                        matches = true;
                        break;
                    }
                }
            }
            if (!matches) {
                for (const auto& c : r.ctors) {
                    if (nameFilter.matches(c.name)) {
                        matches = true;
                        break;
                    }
                }
            }
            if (!matches) {
                continue;
            }
            if (!firstRec) {
                json.push_back(',');
            }
            firstRec = false;

            const bool stdLayout = !r.isOpaque && !r.hasVirtualOrBase && !r.hasNonPublicFields;
            const std::string recKind = r.isUnion ? "union" : (r.isClass ? "class" : "struct");
            json += "{\"name\":";
            appendJsonString(json, r.name);
            if (!r.cppNamespace.empty()) {
                json += ",\"namespace\":";
                appendJsonString(json, r.cppNamespace);
            }
            json += ",\"kind\":";
            appendJsonString(json, recKind);
            json += ",\"is_union\":";
            json += r.isUnion ? "true" : "false";
            json += ",\"is_opaque\":";
            json += r.isOpaque ? "true" : "false";
            json += ",\"trivially_copyable\":";
            json += r.isTrivialByValue ? "true" : "false";
            json += ",\"standard_layout\":";
            json += stdLayout ? "true" : "false";
            json += ",\"fields\":[";
            for (size_t fi = 0; fi < r.fields.size(); ++fi) {
                if (fi > 0) {
                    json.push_back(',');
                }
                const auto& f = r.fields[fi];
                json += "{\"name\":";
                appendJsonString(json, f.name);
                json += ",\"type\":";
                appendJsonString(json, formatCTypeRef(f.type));
                json += ",\"is_public\":";
                json += f.isPublic ? "true" : "false";
                json += ",\"is_ref\":";
                json += f.type.isRef ? "true" : "false";
                json.push_back('}');
            }
            json += "],\"ctors\":[";
            for (size_t ci = 0; ci < r.ctors.size(); ++ci) {
                if (ci > 0) {
                    json.push_back(',');
                }
                appendCFuncJson(json, r.ctors[ci], /*isMethod=*/true);
            }
            json += "],\"methods\":[";
            for (size_t mi = 0; mi < r.methods.size(); ++mi) {
                if (mi > 0) {
                    json.push_back(',');
                }
                appendCFuncJson(json, r.methods[mi], /*isMethod=*/true);
            }
            json += "]}";

            human << "  " << recKind << " " << r.name;
            if (r.isOpaque) {
                human << " (opaque)";
            } else {
                human << " (trivially_copyable=" << (r.isTrivialByValue ? "true" : "false")
                      << ", standard_layout=" << (stdLayout ? "true" : "false") << ")";
            }
            human << "\n";
        }
        json += "]";

        json += ",\"enums\":[";
        bool firstEnum = true;
        for (const auto& e : idx.enums) {
            bool matches = nameFilter.matches(e.name);
            if (!matches) {
                for (const auto& v : e.values) {
                    if (nameFilter.matches(v.name)) {
                        matches = true;
                        break;
                    }
                }
            }
            if (!matches) {
                continue;
            }
            if (!firstEnum) {
                json.push_back(',');
            }
            firstEnum = false;
            json += "{\"name\":";
            appendJsonString(json, e.name);
            if (!e.cppNamespace.empty()) {
                json += ",\"namespace\":";
                appendJsonString(json, e.cppNamespace);
            }
            json += ",\"is_scoped\":";
            json += e.isScopedCpp ? "true" : "false";
            if (!e.underlyingType.empty()) {
                json += ",\"underlying_type\":";
                appendJsonString(json, e.underlyingType);
            }
            json += ",\"enumerators\":[";
            for (size_t vi = 0; vi < e.values.size(); ++vi) {
                if (vi > 0) {
                    json.push_back(',');
                }
                json += "{\"name\":";
                appendJsonString(json, e.values[vi].name);
                json += ",\"value\":" + std::to_string(e.values[vi].value) + "}";
            }
            json += "]}";

            human << "  enum " << e.name << " (" << e.values.size() << " enumerators)\n";
        }
        json += "]";

        json += ",\"typedefs\":[";
        bool firstTd = true;
        for (const auto& td : idx.typedefs) {
            if (!nameFilter.matches(td.name)) {
                continue;
            }
            if (!firstTd) {
                json.push_back(',');
            }
            firstTd = false;
            const std::string tgt = formatCTypeRef(td.target);
            json += "{\"name\":";
            appendJsonString(json, td.name);
            json += ",\"target\":";
            appendJsonString(json, tgt);
            json.push_back('}');
            human << "  typedef " << td.name << " = " << tgt << "\n";
        }
        json += "]";

        json += ",\"functions\":[";
        bool firstFn = true;
        for (const auto& fn : idx.functions) {
            if (!nameFilter.matches(fn.name)) {
                continue;
            }
            if (!firstFn) {
                json.push_back(',');
            }
            firstFn = false;
            appendCFuncJson(json, fn, /*isMethod=*/false);

            human << "  fn " << fn.name << "(";
            for (size_t pi = 0; pi < fn.params.size(); ++pi) {
                if (pi > 0) {
                    human << ", ";
                }
                if (!fn.params[pi].name.empty()) {
                    human << fn.params[pi].name << ": ";
                }
                human << formatCTypeRef(fn.params[pi].type);
            }
            human << ") -> " << formatCTypeRef(fn.returnType) << "\n";
        }
        json += "]";

        json += ",\"macros\":[";
        bool firstMacro = true;
        for (const auto& m : idx.macros) {
            if (!nameFilter.matches(m.name)) {
                continue;
            }
            if (!firstMacro) {
                json.push_back(',');
            }
            firstMacro = false;
            json += "{\"name\":";
            appendJsonString(json, m.name);
            if (m.kind == CMacroConst::Kind::Int) {
                json += ",\"kind\":\"int\",\"value\":" + std::to_string(m.intVal);
                human << "  #define " << m.name << " " << m.intVal << "\n";
            } else if (m.kind == CMacroConst::Kind::UInt) {
                json += ",\"kind\":\"uint\",\"value\":" + std::to_string(m.uintVal);
                human << "  #define " << m.name << " " << m.uintVal << "\n";
            } else {
                json += ",\"kind\":\"string\",\"value\":";
                appendJsonString(json, m.strVal);
                human << "  #define " << m.name << " \"" << m.strVal << "\"\n";
            }
            json.push_back('}');
        }
        json += "]}";
    }

    json += "]}\n";
    return QueryResult{true, std::move(json), human.str()};
}

QueryResult queryIr(const IrQueryOptions& opts)
{
    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    const RvsdgModule rvsdg = buildAndOptimizeRvsdg(lcp.ast, lcp.strings, lcp.sema);

    std::vector<uint32_t> selected;
    if (!opts.fnName.empty()) {
        const QualifiedQuery q = splitQualifiedName(opts.fnName);
        const std::vector<uint32_t> mods =
            resolveCandidateModules(lcp.program, lcp.strings, q.modQualifier, opts.moduleFilter);
        for (uint32_t ri = 0; ri < rvsdg.functions.size(); ++ri) {
            const auto& rf = rvsdg.functions[ri];
            if (std::find(mods.begin(), mods.end(), rf.moduleId) == mods.end()) {
                continue;
            }
            if (lcp.strings.view(rf.name) == q.itemName) {
                selected.push_back(ri);
            }
        }
        if (selected.empty()) {
            return makeQueryError("function '" + opts.fnName + "' not found");
        }
    } else {
        const std::vector<uint32_t> mods = resolveCandidateModules(lcp.program, lcp.strings, {}, opts.moduleFilter);
        for (uint32_t ri = 0; ri < rvsdg.functions.size(); ++ri) {
            const auto& rf = rvsdg.functions[ri];
            if (rf.moduleId < lcp.program.modules.size() && lcp.program.modules[rf.moduleId].isStd
                && opts.moduleFilter.empty()) {
                continue;
            }
            if (std::find(mods.begin(), mods.end(), rf.moduleId) == mods.end()) {
                continue;
            }
            selected.push_back(ri);
        }
    }

    uint32_t sumCse = 0;
    uint32_t sumConst = 0;
    uint32_t sumBce = 0;
    uint32_t sumDce = 0;
    for (uint32_t ri : selected) {
        sumCse += rvsdg.functions[ri].cseEliminated;
        sumConst += rvsdg.functions[ri].constFolded;
        sumBce += rvsdg.functions[ri].bceEliminated;
        sumDce += rvsdg.functions[ri].dceEliminated;
    }

    std::string json = "{\"ok\":true,\"query\":\"ir\",\"cse_eliminated\":" + std::to_string(sumCse)
        + ",\"const_folded\":" + std::to_string(sumConst) + ",\"bce_eliminated\":" + std::to_string(sumBce)
        + ",\"dce_eliminated\":" + std::to_string(sumDce) + ",\"functions\":[";
    std::ostringstream human;

    const auto& g = rvsdg.graph;
    for (size_t fi = 0; fi < selected.size(); ++fi) {
        const auto& rf = rvsdg.functions[selected[fi]];
        const std::string fnName(lcp.strings.view(rf.name));
        const std::string modPath =
            (rf.moduleId < lcp.program.modules.size()) ? lcp.program.modules[rf.moduleId].pathStr : "";
        if (fi > 0) {
            json.push_back(',');
        }
        json += "{\"name\":";
        appendJsonString(json, fnName);
        json += ",\"module\":";
        appendJsonString(json, modPath);
        json += ",\"is_kernel\":" + std::string(rf.isKernel ? "true" : "false");
        const char* stagePrefix = "fn ";
        if (rf.isKernel && rf.kernelIdx < lcp.sema.kernels.size()) {
            const auto& ki = lcp.sema.kernels[rf.kernelIdx];
            const char* stageName = (ki.stage == ShaderStage::Vertex) ? "vertex"
                : (ki.stage == ShaderStage::Fragment)                 ? "fragment"
                                                                      : "compute";
            stagePrefix = (ki.stage == ShaderStage::Vertex) ? "@vertex "
                : (ki.stage == ShaderStage::Fragment)       ? "@fragment "
                                                            : "@compute ";
            json += ",\"stage\":\"" + std::string(stageName) + "\",\"workgroup\":[" + std::to_string(ki.wgX) + ","
                + std::to_string(ki.wgY) + "," + std::to_string(ki.wgZ)
                + "],\"fp_mode\":" + (ki.fpMode == KernelFpMode::Exact ? "\"exact\"" : "\"fast_gpu\"");
        }
        json += ",\"root_region\":" + std::to_string(rf.rootRegion) + ",\"cse_eliminated\":"
            + std::to_string(rf.cseEliminated) + ",\"const_folded\":" + std::to_string(rf.constFolded)
            + ",\"bce_eliminated\":" + std::to_string(rf.bceEliminated)
            + ",\"dce_eliminated\":" + std::to_string(rf.dceEliminated)
            + ",\"live_nodes\":" + std::to_string(rf.liveNodeCount) + ",\"regions\":[";

        human << stagePrefix << (modPath.empty() ? fnName : (modPath + "." + fnName)) << " (cse=" << rf.cseEliminated
              << ", const_folded=" << rf.constFolded << ", bce=" << rf.bceEliminated << ", dce=" << rf.dceEliminated
              << ")\n";

        std::vector<RvsdgRegionId> regOrder;
        auto collectRegs = [&](auto&& self, RvsdgRegionId reg) -> void {
            if (reg == kInvalidRvsdgRegion) {
                return;
            }
            regOrder.push_back(reg);
            for (RvsdgNodeId n = g.regionFirstNode[reg]; n != kInvalidRvsdgNode; n = g.nodeNextInRegion[n]) {
                if (g.nodeOps[n] == RvsdgOp::Gamma || g.nodeOps[n] == RvsdgOp::Switch
                    || g.nodeOps[n] == RvsdgOp::WeakLock) {
                    const RvsdgRegionId gr = g.nodeAux[n];
                    regOrder.push_back(gr);
                    const uint32_t ss = g.regionSubStart[gr];
                    const uint32_t sc = g.regionSubCount[gr];
                    for (uint32_t si = 0; si < sc; ++si) {
                        self(self, g.subregionPool[ss + si]);
                    }
                } else if (g.nodeOps[n] == RvsdgOp::Theta || g.nodeOps[n] == RvsdgOp::Catch
                           || g.nodeOps[n] == RvsdgOp::Scope || g.nodeOps[n] == RvsdgOp::Defer
                           || g.nodeOps[n] == RvsdgOp::ErrDefer || g.nodeOps[n] == RvsdgOp::WithAlloc
                           || g.nodeOps[n] == RvsdgOp::WithScratch || g.nodeOps[n] == RvsdgOp::ArcWith
                           || g.nodeOps[n] == RvsdgOp::WithCap || g.nodeOps[n] == RvsdgOp::ParScope
                           || g.nodeOps[n] == RvsdgOp::TableEach) {
                    if (g.nodeAux[n] != kInvalidRvsdgRegion) {
                        self(self, g.nodeAux[n]);
                    }
                }
            }
        };
        collectRegs(collectRegs, rf.rootRegion);

        for (size_t ri = 0; ri < regOrder.size(); ++ri) {
            const RvsdgRegionId reg = regOrder[ri];
            if (ri > 0) {
                json.push_back(',');
            }
            json += "{\"id\":" + std::to_string(reg) + ",\"kind\":";
            appendJsonString(json, rvsdgRegionKindName(g.regionKinds[reg]));
            json += ",\"parent\":" + std::to_string(g.regionParents[reg]) + ",\"args\":[";
            const uint32_t as = g.regionArgStart[reg];
            const uint32_t ac = g.regionArgCount[reg];
            for (uint32_t i = 0; i < ac; ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                json += std::to_string(g.portPool[as + i]);
            }
            json += "],\"results\":[";
            const uint32_t rs = g.regionResultStart[reg];
            const uint32_t rc = g.regionResultCount[reg];
            for (uint32_t i = 0; i < rc; ++i) {
                if (i > 0) {
                    json.push_back(',');
                }
                json += std::to_string(g.portPool[rs + i]);
            }
            json += "],\"nodes\":[";
            human << "  region r" << reg << " (" << rvsdgRegionKindName(g.regionKinds[reg]) << ")\n";
            bool firstNode = true;
            for (RvsdgNodeId n = g.regionFirstNode[reg]; n != kInvalidRvsdgNode; n = g.nodeNextInRegion[n]) {
                if (!firstNode) {
                    json.push_back(',');
                }
                firstNode = false;
                const bool proven = (g.nodeFlags[n] & kRvsdgFlagProvenInBounds) != 0;
                const std::string tyStr = lcp.sema.types.format(g.nodeTypes[n], lcp.strings);
                json += "{\"id\":" + std::to_string(n) + ",\"op\":";
                appendJsonString(json, rvsdgOpName(g.nodeOps[n]));
                json += ",\"type\":";
                appendJsonString(json, tyStr);
                json += ",\"inputs\":[";
                const uint32_t is = g.nodeInputStart[n];
                const uint32_t ic = g.nodeInputCount[n];
                for (uint32_t i = 0; i < ic; ++i) {
                    if (i > 0) {
                        json.push_back(',');
                    }
                    json += std::to_string(g.inputPool[is + i]);
                }
                json += "],\"proven_in_bounds\":" + std::string(proven ? "true" : "false") + "}";
                human << "    n" << n << " = " << rvsdgOpName(g.nodeOps[n]) << " : " << tyStr;
                if (proven) {
                    human << " [in_bounds]";
                }
                human << "\n";
            }
            json += "]}";
        }
        json += "]}";
    }

    json += "]}\n";
    return QueryResult{true, std::move(json), human.str()};
}

namespace {

const char* shaderStageName(ShaderStage stage)
{
    switch (stage) {
    case ShaderStage::Vertex:
        return "vertex";
    case ShaderStage::Fragment:
        return "fragment";
    case ShaderStage::Compute:
        return "compute";
    }
    return "compute";
}

const char* shaderBindingKindName(KernelParamBinding::Kind kind)
{
    switch (kind) {
    case KernelParamBinding::Kind::StorageRead:
    case KernelParamBinding::Kind::StorageReadWrite:
        return "storage_buffer";
    case KernelParamBinding::Kind::UniformBuffer:
        return "uniform_buffer";
    case KernelParamBinding::Kind::Sampler2D:
        return "sampler_2d";
    case KernelParamBinding::Kind::Sampler2DArray:
        return "sampler_2d_array";
    case KernelParamBinding::Kind::Sampler3D:
        return "sampler_3d";
    case KernelParamBinding::Kind::SamplerCube:
        return "sampler_cube";
    case KernelParamBinding::Kind::Sampler2DShadow:
        return "sampler_2d_shadow";
    case KernelParamBinding::Kind::Texture2D:
        return "texture_2d";
    case KernelParamBinding::Kind::Sampler:
        return "sampler";
    case KernelParamBinding::Kind::StorageImage2D:
        return "storage_image_2d";
    default:
        return "";
    }
}

bool isResourceBindingKind(KernelParamBinding::Kind kind)
{
    return shaderBindingKindName(kind)[0] != '\0';
}

const char* shaderBindingAccessName(const KernelParamBinding& b)
{
    if (b.kind == KernelParamBinding::Kind::StorageReadWrite) {
        return "read_write";
    }
    if (b.kind == KernelParamBinding::Kind::StorageImage2D) {
        if ((b.imageAccessFlags & kStorageImageReadOnly) != 0U) {
            return "read_only";
        }
        if ((b.imageAccessFlags & kStorageImageWriteOnly) != 0U) {
            return "write_only";
        }
        return "read_write";
    }
    return "read_only";
}

const char* storageImageFormatName(StorageImageFormat fmt)
{
    switch (fmt) {
    case StorageImageFormat::Rgba8:
        return "rgba8";
    case StorageImageFormat::Rgba8Snorm:
        return "rgba8_snorm";
    case StorageImageFormat::Rgba16f:
        return "rgba16f";
    case StorageImageFormat::Rgba32f:
        return "rgba32f";
    case StorageImageFormat::R32f:
        return "r32f";
    case StorageImageFormat::Rg32f:
        return "rg32f";
    case StorageImageFormat::R32u:
        return "r32u";
    case StorageImageFormat::Rgba8u:
        return "rgba8u";
    case StorageImageFormat::Rgba16u:
        return "rgba16u";
    case StorageImageFormat::Rgba32u:
        return "rgba32u";
    case StorageImageFormat::R32i:
        return "r32i";
    case StorageImageFormat::Rgba8i:
        return "rgba8i";
    case StorageImageFormat::Rgba16i:
        return "rgba16i";
    case StorageImageFormat::Rgba32i:
        return "rgba32i";
    }
    return "rgba8";
}

const char* shaderBuiltInName(ShaderBuiltIn bi)
{
    switch (bi) {
    case ShaderBuiltIn::Position:
        return "position";
    case ShaderBuiltIn::FragCoord:
        return "frag_coord";
    case ShaderBuiltIn::VertexIndex:
        return "vertex_index";
    case ShaderBuiltIn::InstanceIndex:
        return "instance_index";
    case ShaderBuiltIn::FrontFacing:
        return "front_facing";
    case ShaderBuiltIn::FragDepth:
        return "frag_depth";
    case ShaderBuiltIn::GlobalInvocationId:
        return "global_invocation_id";
    case ShaderBuiltIn::LocalInvocationId:
        return "local_invocation_id";
    case ShaderBuiltIn::WorkgroupId:
        return "workgroup_id";
    case ShaderBuiltIn::NumWorkgroups:
        return "num_workgroups";
    case ShaderBuiltIn::LocalInvocationIndex:
        return "local_invocation_index";
    case ShaderBuiltIn::BaseVertex:
        return "base_vertex";
    case ShaderBuiltIn::BaseInstance:
        return "base_instance";
    case ShaderBuiltIn::DrawIndex:
        return "draw_index";
    case ShaderBuiltIn::PointSize:
        return "point_size";
    case ShaderBuiltIn::Layer:
        return "layer";
    case ShaderBuiltIn::ViewportIndex:
        return "viewport_index";
    case ShaderBuiltIn::PointCoord:
        return "point_coord";
    case ShaderBuiltIn::SampleId:
        return "sample_id";
    case ShaderBuiltIn::SamplePosition:
        return "sample_position";
    case ShaderBuiltIn::SampleMask:
        return "sample_mask";
    case ShaderBuiltIn::HelperInvocation:
        return "helper_invocation";
    case ShaderBuiltIn::None:
        return "";
    }
    return "";
}

void appendInterpFlagsJson(std::string& out, uint8_t flags)
{
    out.push_back('[');
    bool first = true;
    auto push = [&](const char* name) {
        if (!first) {
            out.push_back(',');
        }
        first = false;
        out.push_back('"');
        out += name;
        out.push_back('"');
    };
    if ((flags & kShaderInterpFlat) != 0U) {
        push("flat");
    }
    if ((flags & kShaderInterpNoPerspective) != 0U) {
        push("noperspective");
    }
    if ((flags & kShaderInterpCentroid) != 0U) {
        push("centroid");
    }
    if ((flags & kShaderInterpSample) != 0U) {
        push("sample");
    }
    out.push_back(']');
}

void appendJsonSpecFloat(std::string& out, double v)
{
    if (!(v == v) || v > 1e308 || v < -1e308) {
        out += "null";
        return;
    }
    if (v == 0.0) {
        out += "0.0";
        return;
    }
    if (v < 0.0) {
        out.push_back('-');
        v = -v;
    }
    if (v >= 1000000000.0 || v < 0.0001) {
        int32_t exp10 = 0;
        while (v >= 10.0) {
            v *= 0.1;
            ++exp10;
        }
        while (v < 1.0) {
            v *= 10.0;
            --exp10;
        }
        uint64_t scaled = static_cast<uint64_t>(v * 1000000.0 + 0.5);
        if (scaled >= 10000000ULL) {
            scaled /= 10ULL;
            ++exp10;
        }
        const uint64_t whole = scaled / 1000000ULL;
        const uint64_t frac = scaled % 1000000ULL;
        out += std::to_string(whole);
        if (frac > 0ULL) {
            char digits[6];
            uint64_t f = frac;
            for (int i = 5; i >= 0; --i) {
                digits[i] = static_cast<char>('0' + (f % 10ULL));
                f /= 10ULL;
            }
            int len = 6;
            while (len > 0 && digits[len - 1] == '0') {
                --len;
            }
            out.push_back('.');
            out.append(digits, static_cast<size_t>(len));
        }
        out.push_back('e');
        out += std::to_string(exp10);
        return;
    }
    uint64_t whole = static_cast<uint64_t>(v);
    const double rem = v - static_cast<double>(whole);
    uint64_t frac = static_cast<uint64_t>(rem * 1000000.0 + 0.5);
    if (frac >= 1000000ULL) {
        ++whole;
        frac = 0ULL;
    }
    out += std::to_string(whole);
    if (frac == 0ULL) {
        out += ".0";
    } else {
        char digits[6];
        uint64_t f = frac;
        for (int i = 5; i >= 0; --i) {
            digits[i] = static_cast<char>('0' + (f % 10ULL));
            f /= 10ULL;
        }
        int len = 6;
        while (len > 0 && digits[len - 1] == '0') {
            --len;
        }
        out.push_back('.');
        out.append(digits, static_cast<size_t>(len));
    }
}

void appendSpecConstDefaultJson(std::string& out, const ConstValue& cv)
{
    switch (cv.kind) {
    case ConstValue::Kind::Bool:
        out += cv.boolVal ? "true" : "false";
        break;
    case ConstValue::Kind::Signed:
        out += std::to_string(cv.signedVal);
        break;
    case ConstValue::Kind::Unsigned:
        out += std::to_string(cv.unsignedVal);
        break;
    case ConstValue::Kind::Float:
        appendJsonSpecFloat(out, cv.floatVal);
        break;
    default:
        out += "null";
        break;
    }
}

} // namespace

QueryResult queryShader(const ShaderQueryOptions& opts)
{
    LoadedCheckedProgram lcp;
    std::string err;
    if (!loadAndCheckForQuery(opts.path, lcp, err)) {
        return makeQueryError(err);
    }

    std::vector<uint32_t> selected;
    if (!opts.shaderFilter.empty()) {
        const QualifiedQuery q = splitQualifiedName(opts.shaderFilter);
        const std::vector<uint32_t> mods =
            resolveCandidateModules(lcp.program, lcp.strings, q.modQualifier, opts.moduleFilter);
        for (uint32_t ki = 0; ki < static_cast<uint32_t>(lcp.sema.kernels.size()); ++ki) {
            const auto& fn = lcp.sema.fns[lcp.sema.kernels[ki].fnIdx];
            if (std::find(mods.begin(), mods.end(), fn.moduleId) == mods.end()) {
                continue;
            }
            if (lcp.strings.view(fn.name) == q.itemName) {
                selected.push_back(ki);
            }
        }
        if (selected.empty()) {
            return makeQueryError("shader '" + opts.shaderFilter + "' not found");
        }
    } else {
        const std::vector<uint32_t> mods = resolveCandidateModules(lcp.program, lcp.strings, {}, opts.moduleFilter);
        for (uint32_t ki = 0; ki < static_cast<uint32_t>(lcp.sema.kernels.size()); ++ki) {
            const auto& fn = lcp.sema.fns[lcp.sema.kernels[ki].fnIdx];
            if (fn.moduleId < lcp.program.modules.size() && lcp.program.modules[fn.moduleId].isStd
                && opts.moduleFilter.empty()) {
                continue;
            }
            if (std::find(mods.begin(), mods.end(), fn.moduleId) == mods.end()) {
                continue;
            }
            selected.push_back(ki);
        }
    }

    std::string json = "{\"ok\":true,\"query\":\"shader\",\"shaders\":[";
    std::ostringstream human;

    for (size_t si = 0; si < selected.size(); ++si) {
        const auto& kinfo = lcp.sema.kernels[selected[si]];
        const auto& fn = lcp.sema.fns[kinfo.fnIdx];
        const std::string fnName(lcp.strings.view(fn.name));
        const std::string modPath =
            (fn.moduleId < lcp.program.modules.size()) ? lcp.program.modules[fn.moduleId].pathStr : "";
        const char* stageStr = shaderStageName(kinfo.stage);
        const char* fpStr = (kinfo.fpMode == KernelFpMode::Exact) ? "exact" : "fast_gpu";

        if (si > 0U) {
            json.push_back(',');
        }
        json += "{\"name\":";
        appendJsonString(json, fnName);
        json += ",\"module\":";
        appendJsonString(json, modPath);
        json += ",\"stage\":";
        appendJsonString(json, stageStr);
        json += ",\"fp_mode\":";
        appendJsonString(json, fpStr);

        human << "@" << stageStr << " " << (modPath.empty() ? fnName : (modPath + "." + fnName)) << " (fp=" << fpStr
              << ")\n";

        // Resource bindings.
        json += ",\"bindings\":[";
        bool firstBind = true;
        for (const auto& b : kinfo.bindings) {
            if (!isResourceBindingKind(b.kind)) {
                continue;
            }
            const auto& param = fn.params[b.paramIdx];
            const std::string pName(lcp.strings.view(param.name));
            const std::string pTy = lcp.sema.types.format(param.type, lcp.strings);
            const char* kindStr = shaderBindingKindName(b.kind);
            const char* accessStr = shaderBindingAccessName(b);
            if (!firstBind) {
                json.push_back(',');
            }
            firstBind = false;
            json += "{\"name\":";
            appendJsonString(json, pName);
            json +=
                ",\"set\":" + std::to_string(b.setIdx) + ",\"binding\":" + std::to_string(b.bindingIdx) + ",\"kind\":";
            appendJsonString(json, kindStr);
            json += ",\"type\":";
            appendJsonString(json, pTy);
            json += ",\"access\":";
            appendJsonString(json, accessStr);
            json += ",\"format\":";
            if (b.kind == KernelParamBinding::Kind::StorageImage2D) {
                appendJsonString(json, storageImageFormatName(b.imageFormat));
            } else {
                json += "null";
            }
            json += ",\"array_len\":";
            if (b.descriptorArrayKind == kDescArrayFixed) {
                json += std::to_string(b.descriptorArrayLen);
            } else {
                json += "null";
            }
            json += ",\"runtime_array\":";
            json += (b.descriptorArrayKind == kDescArrayRuntime) ? "true" : "false";
            json.push_back('}');

            human << "  binding (set=" << b.setIdx << ", binding=" << b.bindingIdx << ") " << pName << ": " << pTy
                  << " [" << kindStr << ", " << accessStr << "]\n";
        }
        json += "]";

        // Stage inputs.
        json += ",\"inputs\":[";
        bool firstIn = true;
        for (const auto& b : kinfo.bindings) {
            if (b.kind != KernelParamBinding::Kind::StageInput) {
                continue;
            }
            const auto& param = fn.params[b.paramIdx];
            const std::string pName(lcp.strings.view(param.name));
            const std::string pTy = lcp.sema.types.format(param.type, lcp.strings);
            const bool isFlat = (b.interpFlags & kShaderInterpFlat) != 0U;
            if (!firstIn) {
                json.push_back(',');
            }
            firstIn = false;
            json += "{\"name\":";
            appendJsonString(json, pName);
            json += ",\"location\":" + std::to_string(b.location) + ",\"type\":";
            appendJsonString(json, pTy);
            json += ",\"flat\":";
            json += isFlat ? "true" : "false";
            json += ",\"interp\":";
            appendInterpFlagsJson(json, b.interpFlags);
            json.push_back('}');

            human << "  input @location(" << b.location << ") " << pName << ": " << pTy << "\n";
        }
        json += "]";

        // Stage outputs.
        json += ",\"outputs\":[";
        bool firstOut = true;
        for (const auto& o : kinfo.outputs) {
            if (o.isBuiltIn) {
                continue;
            }
            std::string oName = "return";
            if (kinfo.returnIsStruct && lcp.sema.types.kindOf(kinfo.returnType) == TypeKind::Struct) {
                const auto& st = lcp.sema.types.structInfo(kinfo.returnType);
                if (o.fieldIdx < st.fields.size()) {
                    oName = std::string(lcp.strings.view(st.fields[o.fieldIdx].name));
                }
            }
            const std::string oTy = lcp.sema.types.format(o.type, lcp.strings);
            const bool isFlat = (o.interpFlags & kShaderInterpFlat) != 0U;
            if (!firstOut) {
                json.push_back(',');
            }
            firstOut = false;
            json += "{\"name\":";
            appendJsonString(json, oName);
            json += ",\"location\":" + std::to_string(o.location) + ",\"index\":";
            if (o.hasIndex) {
                json += std::to_string(o.blendIndex);
            } else {
                json += "null";
            }
            json += ",\"type\":";
            appendJsonString(json, oTy);
            json += ",\"flat\":";
            json += isFlat ? "true" : "false";
            json += ",\"interp\":";
            appendInterpFlagsJson(json, o.interpFlags);
            json.push_back('}');

            human << "  output @location(" << o.location << ")";
            if (o.hasIndex) {
                human << " @index(" << o.blendIndex << ")";
            }
            human << " " << oName << ": " << oTy << "\n";
        }
        json += "]";

        // Builtins (inputs then outputs).
        json += ",\"builtins\":[";
        bool firstBi = true;
        for (const auto& b : kinfo.bindings) {
            const char* biName = nullptr;
            if (b.kind == KernelParamBinding::Kind::GlobalIdU32 || b.kind == KernelParamBinding::Kind::GlobalIdVec3) {
                biName = "global_invocation_id";
            } else if (b.kind == KernelParamBinding::Kind::BuiltInInput) {
                biName = shaderBuiltInName(b.builtIn);
            } else {
                continue;
            }
            const std::string pTy = lcp.sema.types.format(fn.params[b.paramIdx].type, lcp.strings);
            if (!firstBi) {
                json.push_back(',');
            }
            firstBi = false;
            json += "{\"name\":";
            appendJsonString(json, biName);
            json += ",\"direction\":\"input\",\"type\":";
            appendJsonString(json, pTy);
            json.push_back('}');
            human << "  builtin input " << biName << ": " << pTy << "\n";
        }
        for (const auto& o : kinfo.outputs) {
            if (!o.isBuiltIn) {
                continue;
            }
            const char* biName = shaderBuiltInName(o.builtIn);
            const std::string oTy = lcp.sema.types.format(o.type, lcp.strings);
            if (!firstBi) {
                json.push_back(',');
            }
            firstBi = false;
            json += "{\"name\":";
            appendJsonString(json, biName);
            json += ",\"direction\":\"output\",\"type\":";
            appendJsonString(json, oTy);
            json.push_back('}');
            human << "  builtin output " << biName << ": " << oTy << "\n";
        }
        json += "]";

        // Push constants.
        const uint64_t pushSz = kinfo.hasPushConstant ? kinfo.pushSizeBytes : 0ULL;
        json += ",\"push_size\":" + std::to_string(pushSz) + ",\"push_type\":";
        if (kinfo.hasPushConstant && kinfo.pushType != kErrorType) {
            const std::string ptStr = lcp.sema.types.format(kinfo.pushType, lcp.strings);
            appendJsonString(json, ptStr);
            human << "  push " << ptStr << " (" << pushSz << " bytes)\n";
        } else {
            json += "null";
        }

        // Workgroup size and spec-const IDs.
        if (kinfo.stage == ShaderStage::Compute) {
            json += ",\"workgroup_size\":[" + std::to_string(kinfo.wgX) + "," + std::to_string(kinfo.wgY) + ","
                + std::to_string(kinfo.wgZ) + "],\"workgroup_spec_const_ids\":[";
            const uint32_t wgCids[3] = {kinfo.wgSpecConstX, kinfo.wgSpecConstY, kinfo.wgSpecConstZ};
            for (int axis = 0; axis < 3; ++axis) {
                if (axis > 0) {
                    json.push_back(',');
                }
                if (wgCids[axis] < lcp.sema.consts.size() && lcp.sema.consts[wgCids[axis]].isSpecConst) {
                    json += std::to_string(lcp.sema.consts[wgCids[axis]].specConstId);
                } else {
                    json += "null";
                }
            }
            json.push_back(']');
            human << "  workgroup (" << kinfo.wgX << ", " << kinfo.wgY << ", " << kinfo.wgZ << ")\n";
        } else {
            json += ",\"workgroup_size\":null,\"workgroup_spec_const_ids\":null";
        }

        // Execution modes.
        json += ",\"execution_modes\":[";
        bool firstMode = true;
        auto pushMode = [&](const char* modeName) {
            if (!firstMode) {
                json.push_back(',');
            }
            firstMode = false;
            appendJsonString(json, modeName);
            human << "  execution_mode " << modeName << "\n";
        };
        if (kinfo.earlyFragmentTests) {
            pushMode("early_fragment_tests");
        }
        if (kinfo.depthMode == FragmentDepthMode::Greater) {
            pushMode("depth_greater");
        } else if (kinfo.depthMode == FragmentDepthMode::Less) {
            pushMode("depth_less");
        } else if (kinfo.depthMode == FragmentDepthMode::Unchanged) {
            pushMode("depth_unchanged");
        }
        json.push_back(']');

        // Specialization constants (sorted deterministically by specialization ID).
        json += ",\"spec_consts\":[";
        std::vector<size_t> scOrder(kinfo.specConsts.size());
        for (size_t sci = 0; sci < scOrder.size(); ++sci) {
            scOrder[sci] = sci;
        }
        std::sort(scOrder.begin(), scOrder.end(), [&](size_t a, size_t b) {
            if (kinfo.specConsts[a].specId != kinfo.specConsts[b].specId) {
                return kinfo.specConsts[a].specId < kinfo.specConsts[b].specId;
            }
            return a < b;
        });
        for (size_t oi = 0; oi < scOrder.size(); ++oi) {
            const auto& sc = kinfo.specConsts[scOrder[oi]];
            const std::string scName(lcp.strings.view(sc.name));
            const std::string scTy = lcp.sema.types.format(sc.type, lcp.strings);
            if (oi > 0U) {
                json.push_back(',');
            }
            json += "{\"id\":" + std::to_string(sc.specId) + ",\"name\":";
            appendJsonString(json, scName);
            json += ",\"type\":";
            appendJsonString(json, scTy);
            json += ",\"default\":";
            appendSpecConstDefaultJson(json, sc.defaultValue);
            json.push_back('}');
            human << "  spec_const @" << sc.specId << " " << scName << ": " << scTy << "\n";
        }
        json.push_back(']');
        if (!kinfo.spirvExts.empty()) {
            json += ",\"spirv_extensions\":[";
            for (size_t ei = 0; ei < kinfo.spirvExts.size(); ++ei) {
                if (ei > 0U) {
                    json.push_back(',');
                }
                appendJsonString(json, kinfo.spirvExts[ei]);
                human << "  spirv_extension " << kinfo.spirvExts[ei] << "\n";
            }
            json.push_back(']');
        }
        if (!kinfo.spirvCaps.empty()) {
            json += ",\"spirv_capabilities\":[";
            for (size_t ci = 0; ci < kinfo.spirvCaps.size(); ++ci) {
                if (ci > 0U) {
                    json.push_back(',');
                }
                appendJsonString(json, kinfo.spirvCaps[ci].name);
                human << "  spirv_capability " << kinfo.spirvCaps[ci].name << "\n";
            }
            json.push_back(']');
        }
        json.push_back('}');
    }

    json += "]}\n";
    return QueryResult{true, std::move(json), human.str()};
}

QueryResult queryCheck(const std::string& path)
{
    SourceManager sources;
    StringPool strings;
    DiagSink diags;
    const auto t0 = std::chrono::steady_clock::now();
    if (path.empty()) {
        diags.error("E_CLI_NO_INPUT", Span{}, "expected <file.stria | dir | stria.toml>");
    } else if (path.find('\0') != std::string::npos) {
        diags.error("E_CLI_INVALID_PATH", Span{}, "invalid input path containing embedded NUL byte");
    } else {
        AstPool ast;
        Program program;
        LoadOptions loadOpts;
        loadOpts.noCodegen = true;
        if (loadProgram(path, sources, strings, ast, diags, program, loadOpts) && !diags.hasErrors()) {
            (void)checkProgram(ast, program, strings, diags);
        }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
    QueryResult res;
    res.ok = !diags.hasErrors();
    res.json = diags.renderJson(sources, elapsedMs);
    res.human = diags.renderHuman(sources);
    return res;
}

} // namespace Stria
