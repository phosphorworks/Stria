// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitC.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace Stria {

namespace {

std::string stripNumericLiteral(std::string_view raw, bool& isBinary, bool& isHex)
{
    isBinary = false;
    isHex = false;
    std::string out;
    if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'b' || raw[1] == 'B')) {
        isBinary = true;
        uint64_t val = 0;
        for (size_t i = 2; i < raw.size(); ++i) {
            const char c = raw[i];
            if (c == '_') {
                continue;
            }
            if (c == '0' || c == '1') {
                val = (val << 1U) | static_cast<uint64_t>(c - '0');
            } else {
                break;
            }
        }
        std::ostringstream oss;
        oss << "0x" << std::hex << val;
        return oss.str();
    }
    if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
        isHex = true;
        out = "0x";
        for (size_t i = 2; i < raw.size(); ++i) {
            const char c = raw[i];
            if (c == '_') {
                continue;
            }
            const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                break;
            }
            out.push_back(c);
        }
        return out;
    }
    bool sawExp = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c == '_') {
            continue;
        }
        if ((c >= '0' && c <= '9') || c == '.') {
            out.push_back(c);
        } else if ((c == 'e' || c == 'E') && !sawExp) {
            sawExp = true;
            out.push_back(c);
            if (i + 1 < raw.size() && (raw[i + 1] == '+' || raw[i + 1] == '-')) {
                out.push_back(raw[++i]);
            }
        } else {
            break;
        }
    }
    return out;
}

bool parseUnsignedMagnitude(std::string_view raw, uint64_t& out)
{
    bool isBin = false;
    bool isHex = false;
    const std::string num = stripNumericLiteral(raw, isBin, isHex);
    if (num.empty()) {
        return false;
    }
    int base = 10;
    std::string_view digits = num;
    if (digits.starts_with("0x")) {
        base = 16;
        digits.remove_prefix(2);
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), val, base);
    if (ec != std::errc{} || ptr != digits.data() + digits.size()) {
        return false;
    }
    out = val;
    return true;
}

const char* typeShortTag(TypeKind k)
{
    switch (k) {
    case TypeKind::I8:
        return "i8";
    case TypeKind::I16:
        return "i16";
    case TypeKind::I32:
        return "i32";
    case TypeKind::I64:
        return "i64";
    case TypeKind::ISize:
        return "isize";
    case TypeKind::U8:
        return "u8";
    case TypeKind::U16:
        return "u16";
    case TypeKind::U32:
        return "u32";
    case TypeKind::U64:
        return "u64";
    case TypeKind::USize:
        return "usize";
    case TypeKind::F32:
        return "f32";
    case TypeKind::F64:
        return "f64";
    default:
        return "i32";
    }
}

class CEmitter
{
public:
    CEmitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
    {
    }

    std::string emit(NodeId fileRoot)
    {
        if (fileRoot == kInvalidNode || m_ast.kinds[fileRoot] != NodeKind::File) {
            return {};
        }
        return emitProgram();
    }

    std::string emitProgram()
    {
        emitPrelude();
        emitTypeDefs();
        emitDropHelpers();
        emitTableHelpers();
        emitConsts();
        emitFnPrototypes();
        emitFnBodies();
        emitMainWrapper();

        return m_out.str();
    }

private:
    struct CleanupItem
    {
        bool isDefer = false;
        NodeId deferExpr = kInvalidNode;
        uint32_t dropLocalId = 0;
        TypeId dropType = kErrorType;
        std::string dropTmpName;

        static CleanupItem makeDefer(NodeId expr)
        {
            return CleanupItem{true, expr, 0, kErrorType, {}};
        }
        static CleanupItem makeDropLocal(uint32_t lid, TypeId ty)
        {
            return CleanupItem{false, kInvalidNode, lid, ty, {}};
        }
        static CleanupItem makeDropTmp(std::string name, TypeId ty)
        {
            return CleanupItem{false, kInvalidNode, 0, ty, std::move(name)};
        }
    };

    struct LoopTarget
    {
        SymId label = kInvalidSym;
        std::string breakLabel;
        std::string continueLabel;
        size_t scopeDepth = 0;
        bool usedBreak = false;
        bool usedContinue = false;
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;

    std::ostringstream m_out;
    uint32_t m_tmpCounter = 0;
    uint32_t m_labelCounter = 0;
    std::vector<std::vector<CleanupItem>> m_scopes;
    std::vector<LoopTarget> m_loops;
    TypeId m_curReturnType = kUnitType;
    size_t m_cleanupFloor = 0;

    NodeId listItem(uint32_t start, uint32_t idx) const
    {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(idx);
        if (pos >= m_ast.listPool.size()) {
            return kInvalidNode;
        }
        return m_ast.listPool[static_cast<size_t>(pos)];
    }

    std::string freshTmp()
    {
        return "_t" + std::to_string(++m_tmpCounter);
    }
    std::string freshLabel(const char* prefix)
    {
        return std::string(prefix) + "_" + std::to_string(++m_labelCounter);
    }

    std::string localCName(uint32_t lid) const
    {
        return "l_" + std::to_string(lid) + "_" + std::string(m_strings.view(m_sema.locals[lid].name));
    }

    std::string fnCName(uint32_t fnIdx) const
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (fn.isGenericInst) {
            return "stria_m" + std::to_string(fn.moduleId) + "_gfn_" + std::to_string(fnIdx) + "_"
                + std::string(m_strings.view(fn.name));
        }
        return "stria_m" + std::to_string(fn.moduleId) + "_fn_" + std::string(m_strings.view(fn.name));
    }

    std::string constCName(uint32_t cid) const
    {
        const auto& ci = m_sema.consts[cid];
        return "stria_m" + std::to_string(ci.moduleId) + "_const_" + std::string(m_strings.view(ci.name));
    }

    // Value C type (Unit is represented as `stria_unit`, never `void`, so locals/fields/tuples/options work).
    std::string cType(TypeId tid) const
    {
        switch (m_sema.types.kindOf(tid)) {
        case TypeKind::Error:
        case TypeKind::Unit:
        case TypeKind::Never:
            return "stria_unit";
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
        case TypeKind::Str:
            return "stria_str";
        case TypeKind::U16Le:
            return "stria_u16_le";
        case TypeKind::U32Le:
            return "stria_u32_le";
        case TypeKind::U64Le:
            return "stria_u64_le";
        case TypeKind::U16Be:
            return "stria_u16_be";
        case TypeKind::U32Be:
            return "stria_u32_be";
        case TypeKind::U64Be:
            return "stria_u64_be";
        case TypeKind::I16Le:
            return "stria_i16_le";
        case TypeKind::I32Le:
            return "stria_i32_le";
        case TypeKind::I64Le:
            return "stria_i64_le";
        case TypeKind::I16Be:
            return "stria_i16_be";
        case TypeKind::I32Be:
            return "stria_i32_be";
        case TypeKind::I64Be:
            return "stria_i64_be";
        case TypeKind::Struct: {
            const auto& si = m_sema.types.structInfo(tid);
            if (si.isGenericInst) {
                return "stria_m" + std::to_string(si.moduleId) + "_gs_" + std::to_string(tid) + "_"
                    + std::string(m_strings.view(si.name));
            }
            return "stria_m" + std::to_string(si.moduleId) + "_s_" + std::string(m_strings.view(si.name));
        }
        case TypeKind::Table: {
            const auto& ti = m_sema.types.tableInfo(tid);
            return "stria_m" + std::to_string(ti.moduleId) + "_tbl_" + std::string(m_strings.view(ti.name));
        }
        case TypeKind::TableRow:
            return cType(m_sema.types.tableRowTarget(tid)) + "_row";
        case TypeKind::Enum: {
            const auto& ei = m_sema.types.enumInfo(tid);
            if (ei.isGenericInst) {
                return "stria_m" + std::to_string(ei.moduleId) + "_ge_" + std::to_string(tid) + "_"
                    + std::string(m_strings.view(ei.name));
            }
            return "stria_m" + std::to_string(ei.moduleId) + "_e_" + std::string(m_strings.view(ei.name));
        }
        case TypeKind::Distinct: {
            const auto& di = m_sema.types.distinctInfo(tid);
            return "stria_m" + std::to_string(di.moduleId) + "_d_" + std::to_string(tid) + "_"
                + std::string(m_strings.view(di.name));
        }
        case TypeKind::Tuple:
            return "stria_tup_" + std::to_string(tid);
        case TypeKind::Option:
            return "stria_opt_" + std::to_string(tid);
        case TypeKind::Array:
            return "stria_arr_" + std::to_string(tid);
        case TypeKind::ViewSlice:
            return "stria_slice_" + std::to_string(tid);
        }
        return "stria_unit";
    }

    std::string cFnReturnType(TypeId tid) const
    {
        if (tid == kUnitType || tid == kNeverType || tid == kErrorType) {
            return "void";
        }
        return cType(tid);
    }

    std::string dropFnName(TypeId tid) const
    {
        return "stria_drop_t" + std::to_string(tid);
    }

    void emitPrelude()
    {
        m_out << "/* Generated by Stria Stage 0 compiler (ISO C11). */\n"
              << "#include <inttypes.h>\n"
              << "#include <limits.h>\n"
              << "#include <math.h>\n"
              << "#include <stdbool.h>\n"
              << "#include <stddef.h>\n"
              << "#include <stdint.h>\n"
              << "#include <stdio.h>\n"
              << "#include <stdlib.h>\n"
              << "#include <string.h>\n\n"
              << "#if defined(__GNUC__) || defined(__clang__)\n"
              << "#define STRIA_MAYBE_UNUSED __attribute__((unused))\n"
              << "#else\n"
              << "#define STRIA_MAYBE_UNUSED\n"
              << "#endif\n\n"
              << "typedef struct { uint8_t _unit; } stria_unit;\n"
              << "typedef struct { const char* data; size_t len; } stria_str;\n\n"
              << "STRIA_MAYBE_UNUSED static inline _Noreturn void stria_trap(const char* msg) {\n"
              << "    fprintf(stderr, \"stria trap: %s\\n\", msg);\n"
              << "    abort();\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_assert(bool cond) {\n"
              << "    if (!cond) { stria_trap(\"assertion failed\"); }\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_bounds_check(size_t idx, size_t len) {\n"
              << "    if (idx >= len) { stria_trap(\"index out of bounds\"); }\n"
              << "    return idx;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_checked_mul_size(size_t a, size_t b) {\n"
              << "    size_t r;\n"
              << "    if (__builtin_mul_overflow(a, b, &r)) { stria_trap(\"out of memory\"); }\n"
              << "    return r;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_aligned_alloc64(size_t bytes) {\n"
              << "    if (bytes > SIZE_MAX - 63u) { stria_trap(\"out of memory\"); }\n"
              << "    size_t sz = (bytes == 0) ? 64u : ((bytes + 63u) & ~(size_t)63u);\n"
              << "    void* p = aligned_alloc(64u, sz);\n"
              << "    if (!p) { stria_trap(\"out of memory\"); }\n"
              << "    memset(p, 0, sz);\n"
              << "    return p;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_str_eq(stria_str a, stria_str b) {\n"
              << "    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);\n"
              << "}\n\n";

        struct EndianSpec
        {
            const char* cname;
            const char* nativeCty;
            const char* unsignedCty;
            unsigned bytes;
            bool bigEndian;
            bool isSigned;
        };
        static constexpr EndianSpec kEndians[] = {
            {"stria_u16_le", "uint16_t", "uint16_t", 2, false, false},
            {"stria_u32_le", "uint32_t", "uint32_t", 4, false, false},
            {"stria_u64_le", "uint64_t", "uint64_t", 8, false, false},
            {"stria_u16_be", "uint16_t", "uint16_t", 2, true, false},
            {"stria_u32_be", "uint32_t", "uint32_t", 4, true, false},
            {"stria_u64_be", "uint64_t", "uint64_t", 8, true, false},
            {"stria_i16_le", "int16_t", "uint16_t", 2, false, true},
            {"stria_i32_le", "int32_t", "uint32_t", 4, false, true},
            {"stria_i64_le", "int64_t", "uint64_t", 8, false, true},
            {"stria_i16_be", "int16_t", "uint16_t", 2, true, true},
            {"stria_i32_be", "int32_t", "uint32_t", 4, true, true},
            {"stria_i64_be", "int64_t", "uint64_t", 8, true, true},
        };
        for (const auto& es : kEndians) {
            m_out << "typedef struct { uint8_t bytes[" << es.bytes << "]; } " << es.cname << ";\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << es.cname << " " << es.cname << "_from(" << es.nativeCty
                  << " v) {\n"
                  << "    " << es.unsignedCty << " u = 0; memcpy(&u, &v, sizeof(u));\n"
                  << "    " << es.cname << " r;\n";
            for (unsigned b = 0; b < es.bytes; ++b) {
                const unsigned shift = (es.bigEndian ? (es.bytes - 1u - b) : b) * 8u;
                m_out << "    r.bytes[" << b << "] = (uint8_t)((u >> " << shift << "u) & 0xFFu);\n";
            }
            m_out << "    return r;\n}\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << es.nativeCty << " " << es.cname << "_to_native(" << es.cname
                  << " x) {\n"
                  << "    " << es.unsignedCty << " u = 0;\n";
            for (unsigned b = 0; b < es.bytes; ++b) {
                const unsigned shift = (es.bigEndian ? (es.bytes - 1u - b) : b) * 8u;
                m_out << "    u |= ((" << es.unsignedCty << ")x.bytes[" << b << "]) << " << shift << "u;\n";
            }
            if (es.isSigned) {
                m_out << "    " << es.nativeCty << " s = 0; memcpy(&s, &u, sizeof(s)); return s;\n}\n";
            } else {
                m_out << "    return u;\n}\n";
            }
        }
        m_out << "\n";

        struct IntSpec
        {
            const char* tag;
            const char* cty;
            const char* uty;
            const char* mulUty; // >= 32-bit unsigned type to avoid C11 int-promotion signed multiply UB
            const char* minExpr;
            const char* maxExpr;
            bool isSigned;
            unsigned bits;
        };
        static constexpr IntSpec kInts[] = {
            {"i8", "int8_t", "uint8_t", "uint32_t", "INT8_MIN", "INT8_MAX", true, 8},
            {"i16", "int16_t", "uint16_t", "uint32_t", "INT16_MIN", "INT16_MAX", true, 16},
            {"i32", "int32_t", "uint32_t", "uint32_t", "INT32_MIN", "INT32_MAX", true, 32},
            {"i64", "int64_t", "uint64_t", "uint64_t", "INT64_MIN", "INT64_MAX", true, 64},
            {"isize", "ptrdiff_t", "size_t", "size_t", "PTRDIFF_MIN", "PTRDIFF_MAX", true, 64},
            {"u8", "uint8_t", "uint8_t", "uint32_t", "0u", "UINT8_MAX", false, 8},
            {"u16", "uint16_t", "uint16_t", "uint32_t", "0u", "UINT16_MAX", false, 16},
            {"u32", "uint32_t", "uint32_t", "uint32_t", "0u", "UINT32_MAX", false, 32},
            {"u64", "uint64_t", "uint64_t", "uint64_t", "0u", "UINT64_MAX", false, 64},
            {"usize", "size_t", "size_t", "size_t", "0u", "SIZE_MAX", false, 64},
        };

        for (const auto& s : kInts) {
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_add_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty
                  << " r; if (__builtin_add_overflow(a, b, &r)) stria_trap(\"integer addition overflow\"); "
                  << "return r; }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_sub_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty
                  << " r; if (__builtin_sub_overflow(a, b, &r)) stria_trap(\"integer subtraction overflow\"); "
                  << "return r; }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_mul_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty
                  << " r; if (__builtin_mul_overflow(a, b, &r)) stria_trap(\"integer multiplication overflow\"); "
                  << "return r; }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { if (b == 0) stria_trap(\"division by zero\"); ";
            if (s.isSigned) {
                m_out << "if (a == " << s.minExpr << " && b == -1) stria_trap(\"integer division overflow\"); ";
            }
            m_out << "return (" << s.cty << ")(a / b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_mod_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { if (b == 0) stria_trap(\"modulo by zero\"); ";
            if (s.isSigned) {
                m_out << "if (a == " << s.minExpr << " && b == -1) stria_trap(\"integer modulo overflow\"); ";
            }
            m_out << "return (" << s.cty << ")(a % b); }\n";
            if (s.isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_neg_" << s.tag << "(" << s.cty
                      << " a) { if (a == " << s.minExpr << ") stria_trap(\"integer negation overflow\"); "
                      << "return (" << s.cty << ")(-a); }\n";
            }
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wadd_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a + (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wsub_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a - (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wmul_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a * (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_sadd_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty << " r; if (__builtin_add_overflow(a, b, &r)) return "
                  << (s.isSigned ? "(b < 0 ? " + std::string(s.minExpr) + " : " + std::string(s.maxExpr) + ")"
                                 : std::string(s.maxExpr))
                  << "; return r; }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_ssub_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty << " r; if (__builtin_sub_overflow(a, b, &r)) return "
                  << (s.isSigned ? "(b > 0 ? " + std::string(s.minExpr) + " : " + std::string(s.maxExpr) + ")"
                                 : std::string(s.minExpr))
                  << "; return r; }\n";
            const unsigned mask = s.bits - 1U;
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_shl_" << s.tag << "(" << s.cty
                  << " a, uint64_t sh) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a << (sh & "
                  << mask << "u)); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_shr_" << s.tag << "(" << s.cty
                  << " a, uint64_t sh) { return (" << s.cty << ")(a >> (sh & " << mask << "u)); }\n";
        }

        m_out << "\nSTRIA_MAYBE_UNUSED static inline int32_t stria_f32_to_i32_sat(float x) {\n"
              << "    if (isnan(x)) return 0;\n"
              << "    if (x >= 2147483648.0f) return INT32_MAX;\n"
              << "    if (x <= -2147483648.0f) return INT32_MIN;\n"
              << "    return (int32_t)x;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline int64_t stria_f64_to_i64_sat(double x) {\n"
              << "    if (isnan(x)) return 0;\n"
              << "    if (x >= 9223372036854775808.0) return INT64_MAX;\n"
              << "    if (x <= -9223372036854775808.0) return INT64_MIN;\n"
              << "    return (int64_t)x;\n"
              << "}\n\n";

        m_out << "STRIA_MAYBE_UNUSED static inline void stria_print_str(stria_str s, bool nl) { "
              << "if (s.len > 0) fwrite(s.data, 1, s.len, stdout); if (nl) putchar('\\n'); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_bool(bool b, bool nl) { "
              << "fputs(b ? \"true\" : \"false\", stdout); if (nl) putchar('\\n'); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_i64(int64_t v, bool nl) { "
              << "printf(\"%\" PRId64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_u64(uint64_t v, bool nl) { "
              << "printf(\"%\" PRIu64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_f64(double v, bool nl) { "
              << "printf(\"%.6g%s\", v, nl ? \"\\n\" : \"\"); }\n\n";
    }

    void emitTypeDefRecursive(TypeId tid, std::unordered_set<TypeId>& emitted)
    {
        if (tid == kErrorType || emitted.contains(tid)) {
            return;
        }
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Struct) {
            emitted.insert(tid);
            const auto& s = m_sema.types.structInfo(tid);
            for (const auto& f : s.fields) {
                emitTypeDefRecursive(f.type, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n";
            if (s.fields.empty()) {
                m_out << "    uint8_t _empty;\n";
            } else {
                for (const auto& f : s.fields) {
                    m_out << "    " << cType(f.type) << " f_" << m_strings.view(f.name) << ";\n";
                }
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::Table) {
            emitted.insert(tid);
            const auto& t = m_sema.types.tableInfo(tid);
            for (const auto& c : t.cols) {
                emitTypeDefRecursive(c.type, emitted);
            }
            m_out << "struct " << cType(tid) << "_row {\n";
            if (t.cols.empty()) {
                m_out << "    uint8_t _empty;\n";
            } else {
                for (const auto& c : t.cols) {
                    m_out << "    " << cType(c.type) << " c_" << m_strings.view(c.name) << ";\n";
                }
            }
            m_out << "};\n\n";
            m_out << "struct " << cType(tid) << " {\n"
                  << "    size_t len;\n"
                  << "    size_t cap;\n";
            for (const auto& c : t.cols) {
                m_out << "    " << cType(c.type) << "* c_" << m_strings.view(c.name) << ";\n";
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::TableRow) {
            emitted.insert(tid);
            emitTypeDefRecursive(m_sema.types.tableRowTarget(tid), emitted);
        } else if (k == TypeKind::Enum) {
            emitted.insert(tid);
            const auto& e = m_sema.types.enumInfo(tid);
            bool hasAnyPayload = false;
            for (const auto& v : e.variants) {
                for (TypeId pt : v.payloads) {
                    emitTypeDefRecursive(pt, emitted);
                    hasAnyPayload = true;
                }
            }
            m_out << "struct " << cType(tid) << " {\n"
                  << "    uint32_t tag;\n";
            if (hasAnyPayload) {
                m_out << "    union {\n";
                for (size_t i = 0; i < e.variants.size(); ++i) {
                    if (e.variants[i].payloads.empty()) {
                        continue;
                    }
                    m_out << "        struct { ";
                    for (size_t j = 0; j < e.variants[i].payloads.size(); ++j) {
                        m_out << cType(e.variants[i].payloads[j]) << " p" << j << "; ";
                    }
                    m_out << "} v" << i << ";\n";
                }
                m_out << "    } u;\n";
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::Distinct) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.distinctInfo(tid).underlying;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(inner) << " v;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Tuple) {
            emitted.insert(tid);
            const auto& t = m_sema.types.tupleInfo(tid);
            for (TypeId elem : t.elems) {
                emitTypeDefRecursive(elem, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n";
            for (size_t i = 0; i < t.elems.size(); ++i) {
                m_out << "    " << cType(t.elems[i]) << " f" << i << ";\n";
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::Option) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.optionInfo(tid).inner;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    bool has_value;\n"
                  << "    " << cType(inner) << " value;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Array) {
            emitted.insert(tid);
            const auto& a = m_sema.types.arrayInfo(tid);
            emitTypeDefRecursive(a.elem, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(a.elem) << " data[" << (a.length == 0 ? 1ULL : a.length) << "];\n"
                  << "};\n\n";
        } else if (k == TypeKind::ViewSlice) {
            emitted.insert(tid);
            const auto& v = m_sema.types.viewSliceInfo(tid);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << (v.isMut ? "" : "const ") << cType(v.elem) << "* data;\n"
                  << "    size_t len;\n"
                  << "};\n\n";
        }
    }

    void emitTypeDefs()
    {
        bool anyFwd = false;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            const TypeKind k = m_sema.types.kindOf(tid);
            if (k == TypeKind::Table) {
                m_out << "typedef struct " << cType(tid) << "_row " << cType(tid) << "_row;\n";
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::Struct || k == TypeKind::Enum || k == TypeKind::Distinct || k == TypeKind::Tuple
                       || k == TypeKind::Option || k == TypeKind::Array || k == TypeKind::ViewSlice) {
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            }
        }
        if (anyFwd) {
            m_out << "\n";
        }
        std::unordered_set<TypeId> emitted;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            emitTypeDefRecursive(tid, emitted);
        }
    }

    void emitDropHelperRecursive(TypeId tid, std::unordered_set<TypeId>& emitted)
    {
        if (tid == kErrorType || emitted.contains(tid) || !m_sema.types.needsDrop(tid)) {
            return;
        }
        emitted.insert(tid);
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Table) {
            const auto& ti = m_sema.types.tableInfo(tid);
            for (const auto& c : ti.cols) {
                emitDropHelperRecursive(c.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* t) {\n"
                  << "    if (!t) return;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                if (m_sema.types.needsDrop(c.type)) {
                    m_out << "    if (t->" << cn << ") { for (size_t i = 0; i < t->len; ++i) { " << dropFnName(c.type)
                          << "(&t->" << cn << "[i]); } }\n";
                }
                m_out << "    free(t->" << cn << "); t->" << cn << " = NULL;\n";
            }
            m_out << "    t->len = 0; t->cap = 0;\n}\n\n";
        } else if (k == TypeKind::TableRow) {
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(tid));
            for (const auto& c : ti.cols) {
                emitDropHelperRecursive(c.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* r) {\n"
                  << "    if (!r) return;\n";
            for (const auto& c : ti.cols) {
                if (m_sema.types.needsDrop(c.type)) {
                    m_out << "    " << dropFnName(c.type) << "(&r->c_" << m_strings.view(c.name) << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(tid);
            for (const auto& f : si.fields) {
                emitDropHelperRecursive(f.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* s) {\n"
                  << "    if (!s) return;\n";
            for (size_t i = si.fields.size(); i-- > 0;) {
                if (m_sema.types.needsDrop(si.fields[i].type)) {
                    m_out << "    " << dropFnName(si.fields[i].type) << "(&s->f_" << m_strings.view(si.fields[i].name)
                          << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Tuple) {
            const auto& t = m_sema.types.tupleInfo(tid);
            for (TypeId elem : t.elems) {
                emitDropHelperRecursive(elem, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* t) {\n"
                  << "    if (!t) return;\n";
            for (size_t i = t.elems.size(); i-- > 0;) {
                if (m_sema.types.needsDrop(t.elems[i])) {
                    m_out << "    " << dropFnName(t.elems[i]) << "(&t->f" << i << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Array) {
            const auto& a = m_sema.types.arrayInfo(tid);
            emitDropHelperRecursive(a.elem, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* a) {\n"
                  << "    if (!a) return;\n"
                  << "    for (size_t i = " << a.length << "u; i-- > 0;) { " << dropFnName(a.elem)
                  << "(&a->data[i]); }\n"
                  << "}\n\n";
        } else if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(tid).inner;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* o) {\n"
                  << "    if (!o || !o->has_value) return;\n"
                  << "    " << dropFnName(inner) << "(&o->value);\n"
                  << "    o->has_value = false;\n"
                  << "}\n\n";
        } else if (k == TypeKind::Enum) {
            const auto& ei = m_sema.types.enumInfo(tid);
            for (const auto& v : ei.variants) {
                for (TypeId pt : v.payloads) {
                    emitDropHelperRecursive(pt, emitted);
                }
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* e) {\n"
                  << "    if (!e) return;\n"
                  << "    switch (e->tag) {\n";
            for (size_t i = 0; i < ei.variants.size(); ++i) {
                bool anyDrop = false;
                for (TypeId pt : ei.variants[i].payloads) {
                    if (m_sema.types.needsDrop(pt)) {
                        anyDrop = true;
                        break;
                    }
                }
                if (!anyDrop) {
                    continue;
                }
                m_out << "    case " << i << "u:\n";
                for (size_t j = ei.variants[i].payloads.size(); j-- > 0;) {
                    if (m_sema.types.needsDrop(ei.variants[i].payloads[j])) {
                        m_out << "        " << dropFnName(ei.variants[i].payloads[j]) << "(&e->u.v" << i << ".p" << j
                              << ");\n";
                    }
                }
                m_out << "        break;\n";
            }
            m_out << "    default: break;\n    }\n}\n\n";
        } else if (k == TypeKind::Distinct) {
            const TypeId inner = m_sema.types.distinctInfo(tid).underlying;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* d) {\n"
                  << "    if (!d) return;\n";
            if (m_sema.types.needsDrop(inner)) {
                m_out << "    " << dropFnName(inner) << "(&d->v);\n";
            }
            m_out << "}\n\n";
        }
    }

    void emitDropHelpers()
    {
        std::unordered_set<TypeId> emitted;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            emitDropHelperRecursive(tid, emitted);
        }
    }

    void emitTableHelpers()
    {
        for (TypeId tid : m_sema.types.allTableTypes()) {
            const auto& ti = m_sema.types.tableInfo(tid);
            const std::string tn = cType(tid);
            m_out << "STRIA_MAYBE_UNUSED static inline " << tn << " " << tn << "_new(size_t cap) {\n"
                  << "    " << tn << " t;\n"
                  << "    t.len = 0;\n"
                  << "    t.cap = (cap == 0) ? 16u : cap;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    t." << cn << " = (" << cType(c.type)
                      << "*)stria_aligned_alloc64(stria_checked_mul_size(t.cap, sizeof(" << cType(c.type) << ")));\n";
            }
            m_out << "    return t;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline size_t " << tn << "_push(" << tn << "* t, " << tn
                  << "_row row) {\n"
                  << "    if (t->len == t->cap) {\n"
                  << "        if (t->cap > SIZE_MAX / 2u) { stria_trap(\"out of memory\"); }\n"
                  << "        size_t next_cap = (t->cap == 0) ? 16u : t->cap * 2u;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "        " << cType(c.type) << "* nc_" << m_strings.view(c.name) << " = (" << cType(c.type)
                      << "*)stria_aligned_alloc64(stria_checked_mul_size(next_cap, sizeof(" << cType(c.type) << ")));\n"
                      << "        if (t->len > 0) memcpy(nc_" << m_strings.view(c.name) << ", t->" << cn
                      << ", stria_checked_mul_size(t->len, sizeof(" << cType(c.type) << ")));\n"
                      << "        free(t->" << cn << ");\n"
                      << "        t->" << cn << " = nc_" << m_strings.view(c.name) << ";\n";
            }
            m_out << "        t->cap = next_cap;\n"
                  << "    }\n"
                  << "    size_t idx = t->len++;\n";
            if (ti.cols.empty()) {
                m_out << "    (void)row;\n";
            }
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    t->" << cn << "[idx] = row." << cn << ";\n";
            }
            m_out << "    return idx;\n}\n\n";
        }
    }

    void emitConsts()
    {
        for (uint32_t cid = 0; cid < m_sema.consts.size(); ++cid) {
            const auto& ci = m_sema.consts[cid];
            const NodeId init = m_ast.b[ci.declNode];
            std::unordered_set<uint32_t> visiting{cid};
            const std::string cname = constCName(cid);
            const std::string cty = cType(ci.type);
            m_out << "extern const " << cty << " " << cname << ";\n";
            m_out << "const " << cty << " " << cname << " = " << emitConstExpr(init, visiting) << ";\n";
        }
        if (!m_sema.consts.empty()) {
            m_out << '\n';
        }
    }

    bool evalConstSignedInt(NodeId id, TypeId ty, std::unordered_set<uint32_t>& visiting, int64_t& out, bool& hadError)
    {
        if (id == kInvalidNode || !m_sema.types.isSignedInt(ty)) {
            return false;
        }
        if (m_ast.kinds[id] == NodeKind::LiteralExpr && static_cast<TokenKind>(m_ast.c[id]) == TokenKind::IntLit) {
            uint64_t mag = 0;
            if (parseUnsignedMagnitude(m_strings.view(m_ast.names[id]), mag)
                && mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                out = static_cast<int64_t>(mag);
                return true;
            }
            return false;
        }
        if ((m_ast.kinds[id] == NodeKind::IdentExpr || m_ast.kinds[id] == NodeKind::FieldExpr)
            && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t targetCid = m_sema.nodeTargets[id];
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_CODEGEN_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                hadError = true;
                return false;
            }
            const bool ok = evalConstSignedInt(m_ast.b[m_sema.consts[targetCid].declNode],
                                               m_sema.consts[targetCid].type, visiting, out, hadError);
            visiting.erase(targetCid);
            return ok;
        }
        if (m_ast.kinds[id] == NodeKind::UnaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus) {
                if (inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit) {
                    uint64_t mag = 0;
                    if (!parseUnsignedMagnitude(m_strings.view(m_ast.names[inner]), mag)) {
                        return false;
                    }
                    if (mag == 9223372036854775808ULL) {
                        out = std::numeric_limits<int64_t>::min();
                        return true;
                    }
                    if (mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                        out = -static_cast<int64_t>(mag);
                        return true;
                    }
                    return false;
                }
                int64_t innerVal = 0;
                if (!evalConstSignedInt(inner, ty, visiting, innerVal, hadError)) {
                    return false;
                }
                int64_t minVal = std::numeric_limits<int64_t>::min();
                switch (m_sema.types.kindOf(ty)) {
                case TypeKind::I8:
                    minVal = -128;
                    break;
                case TypeKind::I16:
                    minVal = -32768;
                    break;
                case TypeKind::I32:
                    minVal = -2147483648LL;
                    break;
                default:
                    break;
                }
                if (innerVal <= minVal) {
                    m_diags.error("E_CODEGEN_CONST_OVERFLOW", m_ast.spans[id],
                                  "signed constant negation overflows target integer type");
                    hadError = true;
                    return false;
                }
                out = -innerVal;
                return true;
            }
        }
        return false;
    }

    std::string formatSignedConstLiteral(int64_t val, TypeId ty) const
    {
        switch (m_sema.types.kindOf(ty)) {
        case TypeKind::I8:
            return (val == -128) ? "((int8_t)INT8_MIN)" : ("((int8_t)(" + std::to_string(val) + "))");
        case TypeKind::I16:
            return (val == -32768) ? "((int16_t)INT16_MIN)" : ("((int16_t)(" + std::to_string(val) + "))");
        case TypeKind::I32:
            return (val == -2147483648LL) ? "((int32_t)INT32_MIN)" : ("((int32_t)(" + std::to_string(val) + "))");
        case TypeKind::I64:
            return (val == std::numeric_limits<int64_t>::min()) ? "((int64_t)INT64_MIN)"
                                                                : ("((int64_t)(" + std::to_string(val) + "LL))");
        case TypeKind::ISize:
            return (val == std::numeric_limits<int64_t>::min()) ? "((ptrdiff_t)PTRDIFF_MIN)"
                                                                : ("((ptrdiff_t)(" + std::to_string(val) + "LL))");
        default:
            return std::to_string(val);
        }
    }

    std::string emitConstExpr(NodeId id, std::unordered_set<uint32_t>& visiting)
    {
        if (id == kInvalidNode) {
            return "{0}";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        if (m_ast.kinds[id] == NodeKind::LiteralExpr) {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            if (tk == TokenKind::StringLit) {
                const std::string raw(m_strings.view(m_ast.names[id]));
                return "{" + raw + ", sizeof(" + raw + ") - 1u}";
            }
            return emitLiteral(id, ty);
        }
        if ((m_ast.kinds[id] == NodeKind::IdentExpr || m_ast.kinds[id] == NodeKind::FieldExpr)
            && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t targetCid = m_sema.nodeTargets[id];
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_CODEGEN_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                return "0";
            }
            const std::string val = emitConstExpr(m_ast.b[m_sema.consts[targetCid].declNode], visiting);
            visiting.erase(targetCid);
            return val;
        }
        if (m_ast.kinds[id] == NodeKind::UnaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus) {
                if (m_sema.types.isSignedInt(ty)) {
                    std::unordered_set<uint32_t> evalVisiting = visiting;
                    int64_t folded = 0;
                    bool hadError = false;
                    if (evalConstSignedInt(id, ty, evalVisiting, folded, hadError)) {
                        return formatSignedConstLiteral(folded, ty);
                    }
                    if (hadError) {
                        return "0";
                    }
                }
                return "(-" + emitConstExpr(inner, visiting) + ")";
            }
            if (op == TokenKind::Bang) {
                return "(!" + emitConstExpr(inner, visiting) + ")";
            }
            if (op == TokenKind::Tilde) {
                return "((" + cType(ty) + ")(~" + emitConstExpr(inner, visiting) + "))";
            }
        }
        m_diags.error("E_CODEGEN_UNSUPPORTED_CONST", m_ast.spans[id],
                      "constant initializer must be a literal, unary expression, or constant reference in Stage 0");
        return "0";
    }

    void emitFnSignature(uint32_t fnIdx, std::ostringstream& dst, bool isProto)
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (isProto) {
            dst << "extern ";
        }
        dst << cFnReturnType(fn.returnType) << " " << fnCName(fnIdx) << "(";
        if (fn.params.empty()) {
            dst << "void";
        } else {
            for (size_t i = 0; i < fn.params.size(); ++i) {
                if (i > 0) {
                    dst << ", ";
                }
                const auto& p = fn.params[i];
                dst << cType(p.type);
                if (p.mode == ParamMode::Inout) {
                    dst << '*';
                }
                dst << ' ' << localCName(p.localId);
            }
        }
        dst << ')';
    }

    void emitFnPrototypes()
    {
        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            if (!m_sema.fns[fnIdx].hasBody) {
                continue;
            }
            emitFnSignature(fnIdx, m_out, /*isProto=*/true);
            m_out << ";\n";
        }
        if (!m_sema.fns.empty()) {
            m_out << '\n';
        }
    }

    void emitFnBodies()
    {
        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            const auto& fn = m_sema.fns[fnIdx];
            if (!fn.hasBody) {
                continue;
            }
            m_curReturnType = fn.returnType;
            m_scopes.clear();
            m_loops.clear();
            emitFnSignature(fnIdx, m_out, /*isProto=*/false);
            m_out << " {\n";
            m_scopes.emplace_back();

            for (const auto& p : fn.params) {
                m_out << "    (void)" << localCName(p.localId) << ";\n";
                if (p.mode != ParamMode::Inout && m_sema.types.needsDrop(p.type)) {
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(p.localId, p.type));
                }
            }

            std::ostringstream bodyCode;
            const NodeId body = m_ast.d[fn.declNode];
            const bool returnsVal = (fn.returnType != kUnitType && fn.returnType != kNeverType);
            const std::string tail = emitBlock(body, returnsVal, bodyCode, 1);
            m_out << bodyCode.str();

            if (returnsVal) {
                if (m_sema.nodeTypes[body] != kNeverType) {
                    const std::string retTmp = freshTmp();
                    m_out << "    " << cType(fn.returnType) << " " << retTmp << " = " << tail << ";\n";
                    emitCleanupsRange(m_out, 0, 1);
                    m_out << "    return " << retTmp << ";\n";
                }
            } else if (m_sema.nodeTypes[body] != kNeverType) {
                emitCleanupsRange(m_out, 0, 1);
            }
            m_scopes.pop_back();
            m_out << "}\n\n";
        }
    }

    void emitMainWrapper()
    {
        if (m_sema.entryMainFnIdx == UINT32_MAX || m_sema.entryMainFnIdx >= m_sema.fns.size()) {
            return;
        }
        const auto& fn = m_sema.fns[m_sema.entryMainFnIdx];
        if (!fn.hasBody || !fn.params.empty()) {
            return;
        }
        const std::string mainCall = fnCName(m_sema.entryMainFnIdx) + "()";
        m_out << "int main(void) {\n";
        if (fn.returnType == kUnitType) {
            m_out << "    " << mainCall << ";\n    return 0;\n";
        } else {
            m_out << "    return (int)" << mainCall << ";\n";
        }
        m_out << "}\n";
    }

    static void indent(std::ostringstream& out, uint32_t level)
    {
        for (uint32_t i = 0; i < level; ++i) {
            out << "    ";
        }
    }

    void emitDropCall(std::ostringstream& out, const std::string& lval, TypeId tid, uint32_t ind)
    {
        if (m_sema.types.needsDrop(tid)) {
            indent(out, ind);
            out << dropFnName(tid) << "(&" << lval << ");\n";
        }
    }

    void emitDiscardValue(std::ostringstream& out, const std::string& val, TypeId tid, uint32_t ind)
    {
        if (val.empty() || tid == kNeverType || tid == kErrorType) {
            return;
        }
        if (m_sema.types.needsDrop(tid)) {
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(tid) << " " << tmp << " = " << val << ";\n";
            emitDropCall(out, tmp, tid, ind);
        } else if (tid != kUnitType) {
            indent(out, ind);
            out << "(void)(" << val << ");\n";
        }
    }

    void emitCleanupsRange(std::ostringstream& out, size_t stopDepth, uint32_t ind)
    {
        const size_t effectiveStop = std::max(stopDepth, m_cleanupFloor);
        if (m_scopes.empty() || effectiveStop >= m_scopes.size()) {
            return;
        }
        for (size_t d = m_scopes.size(); d-- > effectiveStop;) {
            const auto items = m_scopes[d];
            for (size_t i = items.size(); i-- > 0;) {
                const auto& item = items[i];
                if (item.isDefer) {
                    const size_t prevFloor = m_cleanupFloor;
                    m_cleanupFloor = m_scopes.size();
                    const std::string dv = emitMoveOrExpr(item.deferExpr, out, ind);
                    emitDiscardValue(out, dv, m_sema.nodeTypes[item.deferExpr], ind);
                    m_cleanupFloor = prevFloor;
                } else if (item.dropLocalId != 0) {
                    emitDropCall(out, localCName(item.dropLocalId), item.dropType, ind);
                } else if (!item.dropTmpName.empty()) {
                    emitDropCall(out, item.dropTmpName, item.dropType, ind);
                }
            }
        }
    }

    std::string emitBlock(NodeId blk, bool wantValue, std::ostringstream& out, uint32_t ind)
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return "((stria_unit){0})";
        }
        m_scopes.emplace_back();
        const size_t myDepth = m_scopes.size() - 1;
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        std::string result = "((stria_unit){0})";
        bool terminated = false;

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            const bool isLast = (i + 1 == c);
            result = emitStmt(st, isLast && wantValue, out, ind);
            if (m_sema.nodeTypes[st] == kNeverType) {
                terminated = true;
                break;
            }
        }

        if (!terminated) {
            const TypeId blkTy = m_sema.nodeTypes[blk];
            if (wantValue && !result.empty() && blkTy != kUnitType && blkTy != kNeverType) {
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(blkTy) << " " << resTmp << " = " << result << ";\n";
                emitCleanupsRange(out, myDepth, ind);
                result = resTmp;
            } else {
                emitCleanupsRange(out, myDepth, ind);
            }
        }
        m_scopes.pop_back();
        return result;
    }

    std::string emitStmt(NodeId st, bool wantValue, std::ostringstream& out, uint32_t ind)
    {
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId init = m_ast.c[st];
            const std::string val = emitMoveOrExpr(init, out, ind);
            if (m_sema.nodeTypes[init] == kNeverType || val.empty()) {
                return {};
            }
            emitBindPattern(pat, val, m_sema.nodeTypes[pat], out, ind);
            return "((stria_unit){0})";
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = m_sema.nodeTargets[st];
            const TypeId ty = m_sema.locals[lid].type;
            const NodeId init = m_ast.b[st];
            const std::string val = emitMoveOrExpr(init, out, ind);
            if (m_sema.nodeTypes[init] == kNeverType || val.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(ty) << " " << localCName(lid) << " = " << val << ";\n";
            indent(out, ind);
            out << "(void)" << localCName(lid) << ";\n";
            if (m_sema.types.needsDrop(ty)) {
                m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
            }
            return "((stria_unit){0})";
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const TypeId lhsTy = m_sema.nodeTypes[lhs];
            const TypeId rhsTy = m_sema.nodeTypes[rhs];
            const std::string lval = emitPlace(lhs, out, ind);
            if (lhsTy == kNeverType || lval.empty()) {
                return {};
            }
            const std::string pTmp = freshTmp();
            indent(out, ind);
            out << cType(lhsTy) << "* " << pTmp << " = &(" << lval << ");\n";
            const std::string rval = emitMoveOrExpr(rhs, out, ind);
            if (rhsTy == kNeverType || rval.empty()) {
                indent(out, ind);
                out << "(void)" << pTmp << ";\n";
                return {};
            }
            if (m_sema.types.needsDrop(lhsTy)) {
                emitDropCall(out, "(*" + pTmp + ")", lhsTy, ind);
            }
            indent(out, ind);
            out << "(*" << pTmp << ") = " << rval << ";\n";
            return "((stria_unit){0})";
        }
        case NodeKind::DeferStmt:
            m_scopes.back().push_back(CleanupItem::makeDefer(m_ast.a[st]));
            return "((stria_unit){0})";
        case NodeKind::ReturnStmt: {
            const NodeId valNode = m_ast.a[st];
            if (valNode != kInvalidNode && m_curReturnType != kUnitType && m_curReturnType != kNeverType) {
                const std::string v = emitMoveOrExpr(valNode, out, ind);
                if (m_sema.nodeTypes[valNode] == kNeverType) {
                    return {};
                }
                const std::string rt = freshTmp();
                indent(out, ind);
                out << cType(m_curReturnType) << " " << rt << " = " << v << ";\n";
                emitCleanupsRange(out, 0, ind);
                indent(out, ind);
                out << "return " << rt << ";\n";
            } else {
                if (valNode != kInvalidNode) {
                    const std::string v = emitMoveOrExpr(valNode, out, ind);
                    emitDiscardValue(out, v, m_sema.nodeTypes[valNode], ind);
                }
                emitCleanupsRange(out, 0, ind);
                indent(out, ind);
                out << "return;\n";
            }
            return {};
        }
        case NodeKind::BreakStmt: {
            if (LoopTarget* lt = findLoopTarget(m_ast.names[st])) {
                lt->usedBreak = true;
                emitCleanupsRange(out, lt->scopeDepth, ind);
                indent(out, ind);
                out << "goto " << lt->breakLabel << ";\n";
            }
            return {};
        }
        case NodeKind::ContinueStmt: {
            if (LoopTarget* lt = findLoopTarget(m_ast.names[st])) {
                lt->usedContinue = true;
                emitCleanupsRange(out, lt->scopeDepth, ind);
                indent(out, ind);
                out << "goto " << lt->continueLabel << ";\n";
            }
            return {};
        }
        case NodeKind::ForStmt:
            emitForStmt(st, out, ind);
            return "((stria_unit){0})";
        case NodeKind::ExprStmt: {
            const NodeId expr = m_ast.a[st];
            const TypeId ety = m_sema.nodeTypes[expr];
            const std::string e = emitMoveOrExpr(expr, out, ind);
            if (!wantValue) {
                emitDiscardValue(out, e, ety, ind);
                return "((stria_unit){0})";
            }
            return e;
        }
        default:
            return "((stria_unit){0})";
        }
    }

    LoopTarget* findLoopTarget(SymId label)
    {
        if (m_loops.empty()) {
            return nullptr;
        }
        if (label == kInvalidSym) {
            return &m_loops.back();
        }
        for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
            if (it->label == label) {
                return &(*it);
            }
        }
        return &m_loops.back();
    }

    void emitForStmt(NodeId st, std::ostringstream& out, uint32_t ind)
    {
        const NodeId pat = m_ast.a[st];
        const NodeId iter = m_ast.b[st];
        const NodeId body = m_ast.c[st];

        const std::string brk = freshLabel("brk");
        const std::string cont = freshLabel("cont");

        if (iter != kInvalidNode && m_ast.kinds[iter] == NodeKind::RangeExpr) {
            const TypeId elemTy = m_sema.nodeTypes[iter];
            const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0;
            const std::string lo = emitExpr(m_ast.a[iter], out, ind);
            if (m_sema.nodeTypes[m_ast.a[iter]] == kNeverType || lo.empty()) {
                return;
            }
            const std::string hi = emitExpr(m_ast.b[iter], out, ind);
            if (m_sema.nodeTypes[m_ast.b[iter]] == kNeverType || hi.empty() || elemTy == kNeverType) {
                indent(out, ind);
                out << "(void)(" << lo << ");\n";
                return;
            }
            const std::string iv = freshTmp();
            const std::string hiTmp = freshTmp();

            indent(out, ind);
            out << "{\n";
            indent(out, ind + 1);
            out << cType(elemTy) << " " << hiTmp << " = " << hi << ";\n";
            indent(out, ind + 1);
            out << "for (" << cType(elemTy) << " " << iv << " = " << lo << "; " << iv << (inclusive ? " <= " : " < ")
                << hiTmp << "; ) {\n";

            m_scopes.emplace_back();
            m_loops.push_back(LoopTarget{kInvalidSym, brk, cont, m_scopes.size() - 1, false, false});
            emitBindPattern(pat, iv, elemTy, out, ind + 2);
            (void)emitBlock(body, false, out, ind + 2);
            const bool usedBrk = m_loops.back().usedBreak;
            const bool usedCont = m_loops.back().usedContinue;
            m_loops.pop_back();
            emitCleanupsRange(out, m_scopes.size() - 1, ind + 2);
            m_scopes.pop_back();

            if (usedCont) {
                indent(out, ind + 1);
                out << cont << ":;\n";
            }
            if (inclusive) {
                indent(out, ind + 2);
                out << "if (" << iv << " == " << hiTmp << ") break;\n";
            }
            indent(out, ind + 2);
            out << "++" << iv << ";\n";
            indent(out, ind + 1);
            out << "}\n";
            if (usedBrk) {
                indent(out, ind + 1);
                out << brk << ":;\n";
            }
            indent(out, ind);
            out << "}\n";
            return;
        }

        const TypeId iterTy = m_sema.nodeTypes[iter];
        if (iterTy == kNeverType) {
            (void)emitExpr(iter, out, ind);
            return;
        }
        const TypeKind ik = m_sema.types.kindOf(iterTy);
        if (ik == TypeKind::Array || ik == TypeKind::ViewSlice) {
            const TypeId elemTy =
                (ik == TypeKind::Array) ? m_sema.types.arrayInfo(iterTy).elem : m_sema.types.viewSliceInfo(iterTy).elem;
            const std::string container = emitExpr(iter, out, ind);
            if (container.empty()) {
                return;
            }
            const std::string cTmp = freshTmp();
            const std::string iv = freshTmp();
            const std::string lenExpr = (ik == TypeKind::Array)
                ? (std::to_string(m_sema.types.arrayInfo(iterTy).length) + "u")
                : (cTmp + ".len");

            indent(out, ind);
            out << "{\n";
            indent(out, ind + 1);
            out << cType(iterTy) << " " << cTmp << " = " << container << ";\n";
            indent(out, ind + 1);
            out << "for (size_t " << iv << " = 0; " << iv << " < " << lenExpr << "; ) {\n";

            m_scopes.emplace_back();
            m_loops.push_back(LoopTarget{kInvalidSym, brk, cont, m_scopes.size() - 1, false, false});
            emitBindPattern(pat, cTmp + ".data[" + iv + "]", elemTy, out, ind + 2);
            (void)emitBlock(body, false, out, ind + 2);
            const bool usedBrk = m_loops.back().usedBreak;
            const bool usedCont = m_loops.back().usedContinue;
            m_loops.pop_back();
            emitCleanupsRange(out, m_scopes.size() - 1, ind + 2);
            m_scopes.pop_back();

            if (usedCont) {
                indent(out, ind + 1);
                out << cont << ":;\n";
            }
            indent(out, ind + 2);
            out << "++" << iv << ";\n";
            indent(out, ind + 1);
            out << "}\n";
            if (usedBrk) {
                indent(out, ind + 1);
                out << brk << ":;\n";
            }
            indent(out, ind);
            out << "}\n";
            return;
        }

        m_diags.error("E_CODEGEN_UNSUPPORTED", m_ast.spans[st],
                      "unsupported iterable in 'for' loop in Stage 0 Milestone 2");
    }

    void emitBindPattern(NodeId pat, const std::string& val, TypeId ty, std::ostringstream& out, uint32_t ind,
                         bool ownValues = true)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (ownValues) {
                emitDiscardValue(out, val, ty, ind);
            }
            break;
        case NodeKind::PatternPath: {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                indent(out, ind);
                out << cType(ty) << " " << localCName(lid) << " = " << val << ";\n";
                indent(out, ind);
                out << "(void)" << localCName(lid) << ";\n";
                if (ownValues && m_sema.types.needsDrop(ty)) {
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
                }
            }
            break;
        }
        case NodeKind::PatternTuple: {
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << val << ";\n";
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(ty).elems;
            for (uint32_t i = 0; i < c; ++i) {
                emitBindPattern(listItem(s, i), tmp + ".f" + std::to_string(i), elems[i], out, ind, ownValues);
            }
            break;
        }
        default:
            break;
        }
    }

    void emitCommitPatternOwnership(NodeId pat, const std::string& val, TypeId ty, std::ostringstream& out,
                                    uint32_t ind)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (m_sema.types.needsDrop(ty)) {
                emitDiscardValue(out, val, ty, ind);
            }
            break;
        case NodeKind::PatternPath: {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local && m_sema.types.needsDrop(ty)) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
            }
            break;
        }
        case NodeKind::PatternTuple: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(ty).elems;
            for (uint32_t i = 0; i < c; ++i) {
                emitCommitPatternOwnership(listItem(s, i), val + ".f" + std::to_string(i), elems[i], out, ind);
            }
            break;
        }
        default:
            break;
        }
    }

    bool isPlaceExpr(NodeId id) const
    {
        NodeId cur = id;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IdentExpr:
                return m_sema.nodeTargetKinds[cur] == TargetKind::Local;
            case NodeKind::FieldExpr:
                if (m_sema.nodeTargetKinds[cur] == TargetKind::OptionNone
                    || m_sema.nodeTargetKinds[cur] == TargetKind::EnumVariant
                    || m_sema.nodeTargetKinds[cur] == TargetKind::TableColField
                    || m_sema.nodeTargetKinds[cur] == TargetKind::Const) {
                    return false;
                }
                cur = m_ast.a[cur];
                break;
            case NodeKind::TupleIndexExpr:
                cur = m_ast.a[cur];
                break;
            case NodeKind::IndexExpr: {
                const NodeId base = m_ast.a[cur];
                if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                    // Column element is a place iff its owning table is a place.
                    cur = m_ast.a[m_ast.a[base]];
                    break;
                }
                if (m_sema.types.kindOf(m_sema.nodeTypes[base]) == TypeKind::ViewSlice) {
                    // A view slice never owns its elements; indexing it always borrows a live place.
                    return true;
                }
                cur = base;
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    std::string emitPlace(NodeId id, std::ostringstream& out, uint32_t ind, bool isReadOnly = false)
    {
        switch (m_ast.kinds[id]) {
        case NodeKind::IdentExpr: {
            const uint32_t lid = m_sema.nodeTargets[id];
            if (m_sema.locals[lid].isInoutParam) {
                return "(*" + localCName(lid) + ")";
            }
            return localCName(lid);
        }
        case NodeKind::FieldExpr: {
            const NodeId base = m_ast.a[id];
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (m_sema.nodeTypes[base] == kNeverType || b.empty()) {
                return {};
            }
            return b + ".f_" + std::string(m_strings.view(m_ast.names[id]));
        }
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (m_sema.nodeTypes[base] == kNeverType || b.empty()) {
                return {};
            }
            return b + ".f" + std::string(m_strings.view(m_ast.names[id]));
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[base];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string tbl = emitPlace(tblNode, out, ind, isReadOnly);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string tPtr = freshTmp();
                indent(out, ind);
                out << (isReadOnly ? "const " : "") << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << tPtr << ";\n";
                    return {};
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << tPtr << "->len);\n";
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[base]));
                return tPtr + "->" + colName + "[" + iTmp + "]";
            }
            const TypeId bt = m_sema.nodeTypes[base];
            if (m_sema.types.kindOf(bt) == TypeKind::ViewSlice) {
                const std::string b = emitExpr(base, out, ind);
                if (bt == kNeverType || b.empty()) {
                    return {};
                }
                const std::string sTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << sTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << sTmp << ";\n";
                    return {};
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << sTmp << ".len);\n";
                return sTmp + ".data[" + iTmp + "]";
            }
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (bt == kNeverType || b.empty()) {
                return {};
            }
            const std::string aPtr = freshTmp();
            indent(out, ind);
            out << (isReadOnly ? "const " : "") << cType(bt) << "* " << aPtr << " = &(" << b << ");\n";
            const std::string idx = emitExpr(idxNode, out, ind);
            if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                indent(out, ind);
                out << "(void)" << aPtr << ";\n";
                return {};
            }
            const uint64_t len = m_sema.types.arrayInfo(bt).length;
            const std::string iTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << len << "u);\n";
            return aPtr + "->data[" + iTmp + "]";
        }
        default:
            return emitExpr(id, out, ind);
        }
    }

    std::string emitSignedNegIntLiteral(std::string_view raw, TypeId ty) const
    {
        uint64_t mag = 0;
        if (parseUnsignedMagnitude(raw, mag)) {
            switch (m_sema.types.kindOf(ty)) {
            case TypeKind::I8:
                if (mag == 128ULL)
                    return "INT8_MIN";
                break;
            case TypeKind::I16:
                if (mag == 32768ULL)
                    return "INT16_MIN";
                break;
            case TypeKind::I32:
                if (mag == 2147483648ULL)
                    return "INT32_MIN";
                break;
            case TypeKind::I64:
                if (mag == 9223372036854775808ULL)
                    return "INT64_MIN";
                break;
            case TypeKind::ISize:
                if (mag == 9223372036854775808ULL)
                    return "PTRDIFF_MIN";
                break;
            default:
                break;
            }
            return "((" + cType(ty) + ")(-" + std::to_string(mag) + "LL))";
        }
        bool isBin = false;
        bool isHex = false;
        return "((" + cType(ty) + ")(-" + stripNumericLiteral(raw, isBin, isHex) + "LL))";
    }

    std::string emitLiteral(NodeId id, TypeId ty) const
    {
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        const std::string_view raw = m_strings.view(m_ast.names[id]);
        switch (tk) {
        case TokenKind::KwTrue:
            return "true";
        case TokenKind::KwFalse:
            return "false";
        case TokenKind::ByteLit:
            return "((uint8_t)" + std::string(raw) + ")";
        case TokenKind::StringLit:
            return "((stria_str){" + std::string(raw) + ", sizeof(" + std::string(raw) + ") - 1u})";
        case TokenKind::IntLit: {
            bool isBin = false;
            bool isHex = false;
            const std::string num = stripNumericLiteral(raw, isBin, isHex);
            const char* suf = m_sema.types.isUnsignedInt(ty) ? "ULL" : "LL";
            return "((" + cType(ty) + ")" + num + suf + ")";
        }
        case TokenKind::FloatLit: {
            bool isBin = false;
            bool isHex = false;
            std::string num = stripNumericLiteral(raw, isBin, isHex);
            if (num.find('.') == std::string::npos && num.find('e') == std::string::npos
                && num.find('E') == std::string::npos) {
                num += ".0";
            }
            if (ty == kF32Type) {
                return "((float)" + num + "f)";
            }
            return "((double)" + num + ")";
        }
        default:
            return "0";
        }
    }

    std::string emitMoveOrExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        if (id == kInvalidNode) {
            return "((stria_unit){0})";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        if (m_ast.kinds[id] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::Local
            && m_sema.types.needsDrop(ty)) {
            const uint32_t lid = m_sema.nodeTargets[id];
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << localCName(lid) << ";\n";
            indent(out, ind);
            out << "memset(&" << localCName(lid) << ", 0, sizeof(" << localCName(lid) << "));\n";
            return tmp;
        }
        return emitExpr(id, out, ind);
    }

    std::string emitExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        if (id == kInvalidNode) {
            return "((stria_unit){0})";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr:
            return emitLiteral(id, ty);
        case NodeKind::IdentExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            const uint32_t target = m_sema.nodeTargets[id];
            if (tk == TargetKind::Local) {
                if (m_sema.locals[target].isInoutParam) {
                    return "(*" + localCName(target) + ")";
                }
                return localCName(target);
            }
            if (tk == TargetKind::Const) {
                return constCName(target);
            }
            if (tk == TargetKind::ConstParam) {
                return "((size_t)" + std::to_string(m_sema.constParamValues[target]) + "ULL)";
            }
            return "((stria_unit){0})";
        }
        case NodeKind::DotVariantExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::OptionNone) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0};\n";
                return tmp;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << tag << "u;\n";
                return tmp;
            }
            return "((stria_unit){0})";
        }
        case NodeKind::MoveExpr:
            return emitMoveOrExpr(m_ast.a[id], out, ind);
        case NodeKind::UnaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            // Fold unary '-' directly onto signed integer literals so INTn_MIN never traps or overflows.
            if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && m_sema.types.isSignedInt(ty)) {
                return emitSignedNegIntLiteral(m_strings.view(m_ast.names[inner]), ty);
            }
            const std::string v = emitExpr(inner, out, ind);
            if (m_sema.nodeTypes[inner] == kNeverType) {
                return {};
            }
            if (op == TokenKind::Bang) {
                return "(!" + v + ")";
            }
            if (op == TokenKind::Tilde) {
                return "((" + cType(ty) + ")(~" + v + "))";
            }
            if (op == TokenKind::Minus) {
                if (m_sema.types.isSignedInt(ty)) {
                    return std::string("stria_neg_") + typeShortTag(m_sema.types.kindOf(ty)) + "(" + v + ")";
                }
                return "(-" + v + ")";
            }
            return v;
        }
        case NodeKind::BinaryExpr:
            return emitBinaryExpr(id, out, ind);
        case NodeKind::CoalesceExpr: {
            const std::string optVal = emitMoveOrExpr(m_ast.a[id], out, ind);
            if (m_sema.nodeTypes[m_ast.a[id]] == kNeverType) {
                return {};
            }
            const std::string optTmp = freshTmp();
            const std::string resTmp = freshTmp();
            const TypeId optTy = m_sema.nodeTypes[m_ast.a[id]];
            indent(out, ind);
            out << cType(optTy) << " " << optTmp << " = " << optVal << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << ";\n";
            indent(out, ind);
            out << "if (" << optTmp << ".has_value) {\n";
            indent(out, ind + 1);
            out << resTmp << " = " << optTmp << ".value;\n";
            indent(out, ind);
            out << "} else {\n";
            const std::string fb = emitMoveOrExpr(m_ast.b[id], out, ind + 1);
            if (m_sema.nodeTypes[m_ast.b[id]] != kNeverType) {
                indent(out, ind + 1);
                out << resTmp << " = " << fb << ";\n";
            }
            indent(out, ind);
            out << "}\n";
            return resTmp;
        }
        case NodeKind::Block:
            return emitBlock(id, ty != kUnitType && ty != kNeverType, out, ind);
        case NodeKind::IfExpr: {
            const std::string cond = emitExpr(m_ast.a[id], out, ind);
            if (m_sema.nodeTypes[m_ast.a[id]] == kNeverType) {
                return {};
            }
            const bool hasValue = (ty != kUnitType && ty != kNeverType && m_ast.c[id] != kInvalidNode);
            std::string resTmp;
            if (hasValue) {
                resTmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << resTmp << ";\n";
            }
            const std::string condTmp = freshTmp();
            indent(out, ind);
            out << "bool " << condTmp << " = " << cond << ";\n";
            indent(out, ind);
            out << "if (" << condTmp << ") {\n";
            const std::string tv = emitBlock(m_ast.b[id], hasValue, out, ind + 1);
            if (hasValue && m_sema.nodeTypes[m_ast.b[id]] != kNeverType) {
                indent(out, ind + 1);
                out << resTmp << " = " << tv << ";\n";
            }
            if (m_ast.c[id] != kInvalidNode) {
                indent(out, ind);
                out << "} else {\n";
                const NodeId en = m_ast.c[id];
                const std::string ev = (m_ast.kinds[en] == NodeKind::Block) ? emitBlock(en, hasValue, out, ind + 1)
                                                                            : emitMoveOrExpr(en, out, ind + 1);
                if (hasValue && m_sema.nodeTypes[en] != kNeverType) {
                    indent(out, ind + 1);
                    out << resTmp << " = " << ev << ";\n";
                }
            }
            indent(out, ind);
            out << "}\n";
            return hasValue ? resTmp : "((stria_unit){0})";
        }
        case NodeKind::LoopExpr: {
            const std::string brk = freshLabel("brk");
            const std::string cont = freshLabel("cont");
            std::ostringstream loopBody;
            m_loops.push_back(LoopTarget{m_ast.names[id], brk, cont, m_scopes.size(), false, false});
            (void)emitBlock(m_ast.a[id], false, loopBody, ind + 1);
            const bool usedBrk = m_loops.back().usedBreak;
            const bool usedCont = m_loops.back().usedContinue;
            m_loops.pop_back();
            indent(out, ind);
            out << "for (;;) {\n";
            if (usedCont) {
                indent(out, ind + 1);
                out << cont << ":;\n";
            }
            out << loopBody.str();
            indent(out, ind);
            out << "}\n";
            if (usedBrk) {
                indent(out, ind);
                out << brk << ":;\n";
            }
            return "((stria_unit){0})";
        }
        case NodeKind::MatchExpr:
            return emitMatchExpr(id, out, ind);
        case NodeKind::TupleExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            if (c == 0) {
                return "((stria_unit){0})";
            }
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId elem = listItem(s, i);
                const std::string ev = emitMoveOrExpr(elem, out, ind);
                const TypeId et = m_sema.nodeTypes[elem];
                if (et == kNeverType || ev.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(et)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(et) << " " << hold << " = " << ev << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, et));
                    vals.push_back(hold);
                } else {
                    vals.push_back(ev);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".f" << i << " = " << vals[i] << ";\n";
            }
            return tmp;
        }
        case NodeKind::ArrayExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId elem = listItem(s, i);
                const std::string ev = emitMoveOrExpr(elem, out, ind);
                const TypeId et = m_sema.nodeTypes[elem];
                if (et == kNeverType || ev.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(et)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(et) << " " << hold << " = " << ev << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, et));
                    vals.push_back(hold);
                } else {
                    vals.push_back(ev);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".data[" << i << "] = " << vals[i] << ";\n";
            }
            return tmp;
        }
        case NodeKind::StructLitExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(s, i);
                const NodeId valNode = m_ast.a[fi];
                const std::string fv = emitMoveOrExpr(valNode, out, ind);
                const TypeId ft = m_sema.nodeTypes[valNode];
                if (ft == kNeverType || fv.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(ft)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(ft) << " " << hold << " = " << fv << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, ft));
                    vals.push_back(hold);
                } else {
                    vals.push_back(fv);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const bool isTableRow = (m_sema.types.kindOf(ty) == TypeKind::TableRow);
            const std::string prefix = isTableRow ? "c_" : "f_";
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(s, i);
                indent(out, ind);
                out << tmp << "." << prefix << m_strings.view(m_ast.names[fi]) << " = " << vals[i] << ";\n";
            }
            return tmp;
        }
        case NodeKind::FieldExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::Const) {
                return constCName(m_sema.nodeTargets[id]);
            }
            if (tk == TargetKind::OptionNone) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0};\n";
                return tmp;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << tag << "u;\n";
                return tmp;
            }
            if (tk == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[id];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[id]));
                const std::string tmp = freshTmp();
                if (isPlaceExpr(tblNode)) {
                    const std::string tPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                    indent(out, ind);
                    out << cType(ty) << " " << tmp << " = {" << tPtr << "->" << colName << ", " << tPtr << "->len};\n";
                } else {
                    const std::string tblTmp = freshTmp();
                    indent(out, ind);
                    out << cType(tblTy) << " " << tblTmp << " = " << tbl << ";\n";
                    indent(out, ind);
                    out << cType(ty) << " " << tmp << " = {" << tblTmp << "." << colName << ", " << tblTmp
                        << ".len};\n";
                }
                return tmp;
            }
            const NodeId base = m_ast.a[id];
            const TypeId bt = m_sema.nodeTypes[base];
            const std::string b = emitExpr(base, out, ind);
            if (bt == kNeverType) {
                return {};
            }
            const std::string field = "f_" + std::string(m_strings.view(m_ast.names[id]));
            if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = " << cTmp << "." << field << ";\n";
                if (m_sema.types.needsDrop(ty)) {
                    indent(out, ind);
                    out << cTmp << "." << field << " = (" << cType(ty) << "){0};\n";
                }
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            return "(" + b + "." + field + ")";
        }
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            const TypeId bt = m_sema.nodeTypes[base];
            const std::string b = emitExpr(base, out, ind);
            if (bt == kNeverType) {
                return {};
            }
            const std::string field = "f" + std::string(m_strings.view(m_ast.names[id]));
            if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = " << cTmp << "." << field << ";\n";
                if (m_sema.types.needsDrop(ty)) {
                    indent(out, ind);
                    out << cTmp << "." << field << " = (" << cType(ty) << "){0};\n";
                }
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            return "(" + b + "." + field + ")";
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[base];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[base]));
                if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(tblTy)) {
                    const std::string tv = emitExpr(tblNode, out, ind);
                    if (tblTy == kNeverType || tv.empty()) {
                        return {};
                    }
                    const std::string cTmp = freshTmp();
                    indent(out, ind);
                    out << cType(tblTy) << " " << cTmp << " = " << tv << ";\n";
                    m_scopes.emplace_back();
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, tblTy));
                    const std::string idx = emitExpr(idxNode, out, ind);
                    m_scopes.pop_back();
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << cTmp << ";\n";
                        return {};
                    }
                    const std::string iTmp = freshTmp();
                    const std::string resTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << cTmp << ".len);\n";
                    indent(out, ind);
                    out << cType(ty) << " " << resTmp << " = " << cTmp << "." << colName << "[" << iTmp << "];\n";
                    if (m_sema.types.needsDrop(ty)) {
                        indent(out, ind);
                        out << cTmp << "." << colName << "[" << iTmp << "] = (" << cType(ty) << "){0};\n";
                    }
                    emitDropCall(out, cTmp, tblTy, ind);
                    return resTmp;
                }
                const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string tPtr = freshTmp();
                indent(out, ind);
                out << "const " << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << tPtr << ";\n";
                    return {};
                }
                return "(" + tPtr + "->" + colName + "[stria_bounds_check(" + idx + ", " + tPtr + "->len)])";
            }
            const TypeId bt = m_sema.nodeTypes[base];
            if (bt == kNeverType) {
                (void)emitExpr(base, out, ind);
                return {};
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Array) {
                const uint64_t len = m_sema.types.arrayInfo(bt).length;
                if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                    const std::string b = emitExpr(base, out, ind);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string cTmp = freshTmp();
                    indent(out, ind);
                    out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                    m_scopes.emplace_back();
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, bt));
                    const std::string idx = emitExpr(idxNode, out, ind);
                    m_scopes.pop_back();
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << cTmp << ";\n";
                        return {};
                    }
                    const std::string iTmp = freshTmp();
                    const std::string resTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << len << "u);\n";
                    indent(out, ind);
                    out << cType(ty) << " " << resTmp << " = " << cTmp << ".data[" << iTmp << "];\n";
                    if (m_sema.types.needsDrop(ty)) {
                        indent(out, ind);
                        out << cTmp << ".data[" << iTmp << "] = (" << cType(ty) << "){0};\n";
                    }
                    emitDropCall(out, cTmp, bt, ind);
                    return resTmp;
                }
                if (isPlaceExpr(base)) {
                    const std::string b = emitPlace(base, out, ind, /*isReadOnly=*/true);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string aPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(bt) << "* " << aPtr << " = &(" << b << ");\n";
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << aPtr << ";\n";
                        return {};
                    }
                    return "(" + aPtr + "->data[stria_bounds_check(" + idx + ", " + std::to_string(len) + "u)])";
                }
                const std::string b = emitExpr(base, out, ind);
                if (b.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << cTmp << ";\n";
                    return {};
                }
                return "(" + cTmp + ".data[stria_bounds_check(" + idx + ", " + std::to_string(len) + "u)])";
            }
            const std::string b = emitExpr(base, out, ind);
            if (b.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(bt) << " " << sTmp << " = " << b << ";\n";
            const std::string idx = emitExpr(idxNode, out, ind);
            if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                indent(out, ind);
                out << "(void)" << sTmp << ";\n";
                return {};
            }
            return "(" + sTmp + ".data[stria_bounds_check(" + idx + ", " + sTmp + ".len)])";
        }
        case NodeKind::CallExpr:
            return emitCallExpr(id, out, ind);
        default:
            m_diags.error("E_CODEGEN_UNSUPPORTED", m_ast.spans[id],
                          std::string("expression kind '") + nodeKindName(m_ast.kinds[id])
                              + "' is not yet supported by the Stage 0 C11 emitter");
            return "((stria_unit){0})";
        }
    }

    std::string emitBinaryExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId lt = m_sema.nodeTypes[lhs];
        const TypeId rt = m_sema.nodeTypes[rhs];
        const TypeId ty = m_sema.nodeTypes[id];

        if (op == TokenKind::KwAnd || op == TokenKind::KwOr) {
            const std::string lv = emitExpr(lhs, out, ind);
            if (lt == kNeverType) {
                return {};
            }
            const std::string res = freshTmp();
            indent(out, ind);
            out << "bool " << res << " = " << lv << ";\n";
            indent(out, ind);
            out << "if (" << (op == TokenKind::KwAnd ? res : "!" + res) << ") {\n";
            const std::string rv = emitExpr(rhs, out, ind + 1);
            if (rt != kNeverType) {
                indent(out, ind + 1);
                out << res << " = " << rv << ";\n";
            }
            indent(out, ind);
            out << "}\n";
            return res;
        }

        const std::string lv = emitExpr(lhs, out, ind);
        if (lt == kNeverType) {
            return {};
        }
        const std::string rv = emitExpr(rhs, out, ind);
        if (rt == kNeverType || rv.empty()) {
            indent(out, ind);
            out << "(void)(" << lv << ");\n";
            return {};
        }

        if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
            std::string cmpL = lv;
            std::string cmpR = rv;
            TypeId cmpTy = lt;
            while (m_sema.types.kindOf(cmpTy) == TypeKind::Distinct) {
                cmpL = "(" + cmpL + ").v";
                cmpR = "(" + cmpR + ").v";
                cmpTy = m_sema.types.distinctInfo(cmpTy).underlying;
            }
            if (cmpTy == kStrType) {
                return (op == TokenKind::EqEq ? "" : "!") + std::string("stria_str_eq(") + cmpL + ", " + cmpR + ")";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::Enum) {
                return "(" + cmpL + ".tag " + (op == TokenKind::EqEq ? "==" : "!=") + " " + cmpR + ".tag)";
            }
            if (m_sema.types.isEndianInt(cmpTy)) {
                const std::string lTmp = freshTmp();
                const std::string rTmp = freshTmp();
                indent(out, ind);
                out << cType(cmpTy) << " " << lTmp << " = " << cmpL << ";\n";
                indent(out, ind);
                out << cType(cmpTy) << " " << rTmp << " = " << cmpR << ";\n";
                return std::string("(memcmp(&") + lTmp + ", &" + rTmp + ", sizeof(" + lTmp + ")) "
                    + (op == TokenKind::EqEq ? "== 0)" : "!= 0)");
            }
            if (cmpTy != lt) {
                return "(" + cmpL + " " + (op == TokenKind::EqEq ? "==" : "!=") + " " + cmpR + ")";
            }
        }

        const char* tag = typeShortTag(m_sema.types.kindOf(lt));
        if (m_sema.types.isInt(lt)) {
            switch (op) {
            case TokenKind::Plus:
                return std::string("stria_add_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Minus:
                return std::string("stria_sub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Star:
                return std::string("stria_mul_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Slash:
                return std::string("stria_div_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Percent:
                return std::string("stria_mod_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::PlusPercent:
                return std::string("stria_wadd_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::MinusPercent:
                return std::string("stria_wsub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::StarPercent:
                return std::string("stria_wmul_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::PlusPipe:
                return std::string("stria_sadd_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::MinusPipe:
                return std::string("stria_ssub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Shl:
                return std::string("stria_shl_") + tag + "(" + lv + ", (uint64_t)(" + rv + "))";
            case TokenKind::Shr:
                return std::string("stria_shr_") + tag + "(" + lv + ", (uint64_t)(" + rv + "))";
            default:
                break;
            }
        }

        const char* cop = "+";
        switch (op) {
        case TokenKind::Plus:
            cop = "+";
            break;
        case TokenKind::Minus:
            cop = "-";
            break;
        case TokenKind::Star:
            cop = "*";
            break;
        case TokenKind::Slash:
            cop = "/";
            break;
        case TokenKind::Amp:
            cop = "&";
            break;
        case TokenKind::Pipe:
            cop = "|";
            break;
        case TokenKind::Caret:
            cop = "^";
            break;
        case TokenKind::EqEq:
            cop = "==";
            break;
        case TokenKind::BangEq:
            cop = "!=";
            break;
        case TokenKind::Lt:
            cop = "<";
            break;
        case TokenKind::LtEq:
            cop = "<=";
            break;
        case TokenKind::Gt:
            cop = ">";
            break;
        case TokenKind::GtEq:
            cop = ">=";
            break;
        default:
            break;
        }
        if (m_sema.types.isInt(ty)) {
            return "((" + cType(ty) + ")(" + lv + " " + cop + " " + rv + "))";
        }
        return "(" + lv + " " + cop + " " + rv + ")";
    }

    std::string emitCallExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        const TypeId ty = m_sema.nodeTypes[id];
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];

        if (tk == TargetKind::BuiltinAssert) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string cond = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            indent(out, ind);
            out << "stria_assert(" << cond << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinPrint) {
            const bool nl = (tk == TargetKind::BuiltinPrintln);
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId at = m_sema.nodeTypes[argExpr];
            const std::string av = emitExpr(argExpr, out, ind);
            if (at == kNeverType) {
                return {};
            }
            indent(out, ind);
            if (at == kStrType) {
                out << "stria_print_str(" << av << ", " << (nl ? "true" : "false") << ");\n";
            } else if (at == kBoolType) {
                out << "stria_print_bool(" << av << ", " << (nl ? "true" : "false") << ");\n";
            } else if (m_sema.types.isSignedInt(at)) {
                out << "stria_print_i64((int64_t)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            } else if (m_sema.types.isUnsignedInt(at)) {
                out << "stria_print_u64((uint64_t)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            } else {
                out << "stria_print_f64((double)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            return "((" + cType(ty) + ")(" + av + "))";
        }
        if (tk == TargetKind::BuiltinCastSat) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            if (ty == kI32Type) {
                return "stria_f32_to_i32_sat(" + av + ")";
            }
            return "stria_f64_to_i64_sat(" + av + ")";
        }
        if (tk == TargetKind::BuiltinSizeOf) {
            return "((size_t)sizeof(" + cType(static_cast<TypeId>(target)) + "))";
        }
        if (tk == TargetKind::BuiltinAlignOf) {
            return "((size_t)_Alignof(" + cType(static_cast<TypeId>(target)) + "))";
        }
        if (tk == TargetKind::BuiltinBitcast) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId srcTy = m_sema.nodeTypes[argExpr];
            const std::string av = emitExpr(argExpr, out, ind);
            if (srcTy == kNeverType || av.empty()) {
                return {};
            }
            const std::string srcTmp = freshTmp();
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(srcTy) << " " << srcTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << dstTmp << ";\n";
            indent(out, ind);
            out << "memcpy(&" << dstTmp << ", &" << srcTmp << ", sizeof(" << dstTmp << "));\n";
            return dstTmp;
        }
        if (tk == TargetKind::EndianFrom) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_from(" + av + ")";
        }
        if (tk == TargetKind::EndianToNative) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_to_native(" + av + ")";
        }
        if (tk == TargetKind::DistinctNew) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = { " << av << " };\n";
            return tmp;
        }
        if (tk == TargetKind::DistinctRaw) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId distTy = static_cast<TypeId>(target);
            const std::string av = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string dTmp = freshTmp();
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << cType(distTy) << " " << dTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << rTmp << " = " << dTmp << ".v;\n";
            return rTmp;
        }
        if (tk == TargetKind::OptionSome) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string val = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".has_value = true; " << tmp << ".value = " << val
                << ";\n";
            return tmp;
        }
        if (tk == TargetKind::EnumVariant) {
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                const std::string pv = emitMoveOrExpr(argExpr, out, ind);
                const TypeId pt = m_sema.nodeTypes[argExpr];
                if (pt == kNeverType || pv.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(pt)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(pt) << " " << hold << " = " << pv << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, pt));
                    vals.push_back(hold);
                } else {
                    vals.push_back(pv);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << target << "u;\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".u.v" << target << ".p" << i << " = " << vals[i] << ";\n";
            }
            return tmp;
        }
        if (tk == TargetKind::TableNew) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string cap = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || cap.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(ty) << "_new(" << cap << ");\n";
            return tmp;
        }
        if (tk == TargetKind::TableLen) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const TypeId bt = m_sema.nodeTypes[tblNode];
            if (bt == kNeverType) {
                (void)emitExpr(tblNode, out, ind);
                return {};
            }
            if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(bt)) {
                const std::string tv = emitExpr(tblNode, out, ind);
                if (tv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << tv << ";\n";
                indent(out, ind);
                out << "size_t " << resTmp << " = " << cTmp << ".len;\n";
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
            if (tbl.empty()) {
                return {};
            }
            return "(" + tbl + ".len)";
        }
        if (tk == TargetKind::TablePush) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const std::string tbl = emitPlace(tblNode, out, ind);
            if (m_sema.nodeTypes[tblNode] == kNeverType || tbl.empty()) {
                return {};
            }
            const NodeId rowNode = m_ast.a[listItem(s, 1)];
            const std::string row = emitMoveOrExpr(rowNode, out, ind);
            if (m_sema.nodeTypes[rowNode] == kNeverType || row.empty()) {
                indent(out, ind);
                out << "(void)&(" << tbl << ");\n";
                return {};
            }
            const TypeId tblTy = static_cast<TypeId>(target);
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "size_t " << tmp << " = " << cType(tblTy) << "_push(&(" << tbl << "), " << row << ");\n";
            return tmp;
        }
        if (tk == TargetKind::Fn) {
            const auto& fn = m_sema.fns[target];
            m_scopes.emplace_back();
            std::vector<std::string> args;
            args.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argNode = listItem(s, i);
                const NodeId argExpr = m_ast.a[argNode];
                if (i < fn.params.size() && fn.params[i].mode == ParamMode::Inout) {
                    const std::string pv = emitPlace(argExpr, out, ind);
                    if (m_sema.nodeTypes[argExpr] == kNeverType || pv.empty()) {
                        diverged = true;
                        break;
                    }
                    args.push_back("&(" + pv + ")");
                } else {
                    const std::string av = emitMoveOrExpr(argExpr, out, ind);
                    const TypeId at = m_sema.nodeTypes[argExpr];
                    if (at == kNeverType || av.empty()) {
                        diverged = true;
                        break;
                    }
                    if (m_sema.types.needsDrop(at)) {
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                        args.push_back(hold);
                    } else {
                        args.push_back(av);
                    }
                }
            }
            m_scopes.pop_back();
            if (diverged) {
                for (const auto& a : args) {
                    indent(out, ind);
                    out << "(void)(" << a << ");\n";
                }
                return {};
            }
            std::string call = fnCName(target) + "(";
            for (size_t i = 0; i < args.size(); ++i) {
                if (i > 0) {
                    call += ", ";
                }
                call += args[i];
            }
            call += ")";
            if (fn.returnType == kUnitType || fn.returnType == kNeverType) {
                indent(out, ind);
                out << call << ";\n";
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(fn.returnType) << " " << tmp << " = " << call << ";\n";
            return tmp;
        }
        return "((stria_unit){0})";
    }

    std::string emitMatchExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const NodeId scrut = m_ast.c[id];
        const TypeId st = m_sema.nodeTypes[scrut];
        const TypeId resTy = m_sema.nodeTypes[id];
        const bool hasValue = (resTy != kUnitType && resTy != kNeverType);

        const std::string scrutVal = emitMoveOrExpr(scrut, out, ind);
        if (st == kNeverType || scrutVal.empty()) {
            return {};
        }
        const std::string scrutTmp = freshTmp();
        indent(out, ind);
        out << cType(st) << " " << scrutTmp << " = " << scrutVal << ";\n";
        indent(out, ind);
        out << "(void)" << scrutTmp << ";\n";

        // Match-level scope owns `scrutTmp` while guards are evaluated; once an arm commits ownership
        // (or drops it for `_`), `scrutTmp` is zeroed so any subsequent cleanup is a safe no-op.
        const bool scrutNeedsDrop = m_sema.types.needsDrop(st);
        m_scopes.emplace_back();
        if (scrutNeedsDrop) {
            m_scopes.back().push_back(CleanupItem::makeDropTmp(scrutTmp, st));
        }

        std::string resTmp;
        if (hasValue) {
            resTmp = freshTmp();
            indent(out, ind);
            out << cType(resTy) << " " << resTmp << ";\n";
        }
        const std::string endLbl = freshLabel("mend");
        bool usedEnd = false;

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId arm = listItem(s, i);
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];

            const std::string cond = emitPatternCondition(pat, scrutTmp, st);
            const std::string condTmp = freshTmp();
            indent(out, ind);
            out << "bool " << condTmp << " = " << cond << ";\n";
            indent(out, ind);
            out << "if (" << condTmp << ") {\n";
            if (guard != kInvalidNode) {
                emitMatchPatternBindings(pat, scrutTmp, st, out, ind + 1, /*ownValues=*/false);
                const std::string gv = emitExpr(guard, out, ind + 1);
                if (m_sema.nodeTypes[guard] != kNeverType && !gv.empty()) {
                    const std::string guardTmp = freshTmp();
                    indent(out, ind + 1);
                    out << "bool " << guardTmp << " = " << gv << ";\n";
                    indent(out, ind + 1);
                    out << "if (" << guardTmp << ") {\n";
                    m_scopes.emplace_back();
                    emitCommitMatchPatternOwnership(pat, scrutTmp, st, out, ind + 2);
                    if (scrutNeedsDrop) {
                        indent(out, ind + 2);
                        out << scrutTmp << " = (" << cType(st) << "){0};\n";
                    }
                    const std::string bv = emitMoveOrExpr(body, out, ind + 2);
                    if (m_sema.nodeTypes[body] != kNeverType && !bv.empty()) {
                        if (hasValue) {
                            indent(out, ind + 2);
                            out << resTmp << " = " << bv << ";\n";
                        }
                        emitCleanupsRange(out, m_scopes.size() - 1, ind + 2);
                        indent(out, ind + 2);
                        out << "goto " << endLbl << ";\n";
                        usedEnd = true;
                    }
                    m_scopes.pop_back();
                    indent(out, ind + 1);
                    out << "}\n";
                }
            } else {
                m_scopes.emplace_back();
                emitMatchPatternBindings(pat, scrutTmp, st, out, ind + 1, /*ownValues=*/true);
                if (scrutNeedsDrop) {
                    indent(out, ind + 1);
                    out << scrutTmp << " = (" << cType(st) << "){0};\n";
                }
                const std::string bv = emitMoveOrExpr(body, out, ind + 1);
                if (m_sema.nodeTypes[body] != kNeverType && !bv.empty()) {
                    if (hasValue) {
                        indent(out, ind + 1);
                        out << resTmp << " = " << bv << ";\n";
                    }
                    emitCleanupsRange(out, m_scopes.size() - 1, ind + 1);
                    indent(out, ind + 1);
                    out << "goto " << endLbl << ";\n";
                    usedEnd = true;
                }
                m_scopes.pop_back();
            }
            indent(out, ind);
            out << "}\n";
        }
        m_scopes.pop_back();
        indent(out, ind);
        out << "stria_trap(\"non-exhaustive match at runtime\");\n";
        if (usedEnd) {
            indent(out, ind);
            out << endLbl << ":;\n";
        }
        return hasValue ? resTmp : "((stria_unit){0})";
    }

    std::string emitPatternCondition(NodeId pat, const std::string& scrut, TypeId st) const
    {
        if (pat == kInvalidNode) {
            return "false";
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            return "true";
        case NodeKind::PatternLit: {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const TypeId patTy = m_sema.nodeTypes[pat];
            std::string fullLit;
            if ((m_ast.flags[pat] & kFlagNeg) != 0) {
                if (tk == TokenKind::IntLit && m_sema.types.isSignedInt(patTy)) {
                    fullLit = emitSignedNegIntLiteral(m_strings.view(m_ast.names[pat]), patTy);
                } else {
                    fullLit = "(-" + emitLiteral(pat, patTy) + ")";
                }
            } else {
                fullLit = emitLiteral(pat, patTy);
            }
            if (st == kStrType) {
                return "stria_str_eq(" + scrut + ", " + fullLit + ")";
            }
            return scrut + " == " + fullLit;
        }
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternPath: {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::Local) {
                return "true";
            }
            if (tk == TargetKind::OptionSome) {
                return scrut + ".has_value";
            }
            if (tk == TargetKind::OptionNone) {
                return "!" + scrut + ".has_value";
            }
            if (tk == TargetKind::EnumVariant) {
                return scrut + ".tag == " + std::to_string(m_sema.nodeTargets[pat]) + "u";
            }
            return "false";
        }
        default:
            return "false";
        }
    }

    void emitMatchPatternBindings(NodeId pat, const std::string& scrut, TypeId st, std::ostringstream& out,
                                  uint32_t ind, bool ownValues)
    {
        if (pat == kInvalidNode) {
            return;
        }
        if (m_ast.kinds[pat] == NodeKind::PatternWild) {
            if (ownValues && m_sema.types.needsDrop(st)) {
                emitDropCall(out, scrut, st, ind);
            }
            return;
        }
        const TargetKind tk = m_sema.nodeTargetKinds[pat];
        if (tk == TargetKind::Local) {
            emitBindPattern(pat, scrut, st, out, ind, ownValues);
            return;
        }
        if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1) {
            const TypeId inner = m_sema.types.optionInfo(st).inner;
            emitBindPattern(listItem(m_ast.a[pat], 0), scrut + ".value", inner, out, ind, ownValues);
            return;
        }
        if (tk == TargetKind::EnumVariant) {
            const uint32_t vIdx = m_sema.nodeTargets[pat];
            const auto& payloads = m_sema.types.enumInfo(st).variants[vIdx].payloads;
            const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
            for (uint32_t j = 0; j < n; ++j) {
                const std::string field = scrut + ".u.v" + std::to_string(vIdx) + ".p" + std::to_string(j);
                emitBindPattern(listItem(m_ast.a[pat], j), field, payloads[j], out, ind, ownValues);
            }
        }
    }

    void emitCommitMatchPatternOwnership(NodeId pat, const std::string& scrut, TypeId st, std::ostringstream& out,
                                         uint32_t ind)
    {
        if (pat == kInvalidNode) {
            return;
        }
        if (m_ast.kinds[pat] == NodeKind::PatternWild) {
            if (m_sema.types.needsDrop(st)) {
                emitDropCall(out, scrut, st, ind);
            }
            return;
        }
        const TargetKind tk = m_sema.nodeTargetKinds[pat];
        if (tk == TargetKind::Local) {
            emitCommitPatternOwnership(pat, scrut, st, out, ind);
            return;
        }
        if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1) {
            const TypeId inner = m_sema.types.optionInfo(st).inner;
            emitCommitPatternOwnership(listItem(m_ast.a[pat], 0), scrut + ".value", inner, out, ind);
            return;
        }
        if (tk == TargetKind::EnumVariant) {
            const uint32_t vIdx = m_sema.nodeTargets[pat];
            const auto& payloads = m_sema.types.enumInfo(st).variants[vIdx].payloads;
            const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
            for (uint32_t j = 0; j < n; ++j) {
                const std::string field = scrut + ".u.v" + std::to_string(vIdx) + ".p" + std::to_string(j);
                emitCommitPatternOwnership(listItem(m_ast.a[pat], j), field, payloads[j], out, ind);
            }
        }
    }
};

} // namespace

std::string emitC11(const AstPool& ast, NodeId fileRoot, const StringPool& strings, const SemaResult& sema,
                    DiagSink& diags)
{
    CEmitter emitter(ast, strings, sema, diags);
    return emitter.emit(fileRoot);
}

std::string emitProgramC11(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags)
{
    CEmitter emitter(ast, strings, sema, diags);
    return emitter.emitProgram();
}

} // namespace Stria
