// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitWasm32.h"

#include "NativeUtil.h"

#include <algorithm>
#include <bit>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace EmitWasm32Detail {

using NativeUtil::alignUpU32;
using NativeUtil::parseF64Literal;
using NativeUtil::parseU64Literal;

constexpr uint8_t kValI32 = 0x7FU;
constexpr uint8_t kValI64 = 0x7EU;
constexpr uint8_t kValF32 = 0x7DU;
constexpr uint8_t kValF64 = 0x7CU;
constexpr uint8_t kValV128 = 0x7BU;
constexpr uint8_t kBlockVoid = 0x40U;

void writeUleb128(std::vector<uint8_t>& out, uint64_t val)
{
    do {
        uint8_t byte = static_cast<uint8_t>(val & 0x7FU);
        val >>= 7U;
        if (val != 0U) {
            byte |= 0x80U;
        }
        out.push_back(byte);
    } while (val != 0U);
}

void writeSleb128(std::vector<uint8_t>& out, int64_t val)
{
    bool more = true;
    while (more) {
        uint8_t byte = static_cast<uint8_t>(val & 0x7F);
        val >>= 7;
        const bool signBit = (byte & 0x40U) != 0U;
        if ((val == 0 && !signBit) || (val == -1 && signBit)) {
            more = false;
        } else {
            byte |= 0x80U;
        }
        out.push_back(byte);
    }
}

void writeF32Le(std::vector<uint8_t>& out, float v)
{
    const uint32_t bits = std::bit_cast<uint32_t>(v);
    out.push_back(static_cast<uint8_t>(bits & 0xFFU));
    out.push_back(static_cast<uint8_t>((bits >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((bits >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((bits >> 24U) & 0xFFU));
}

void writeF64Le(std::vector<uint8_t>& out, double v)
{
    const uint64_t bits = std::bit_cast<uint64_t>(v);
    for (unsigned i = 0U; i < 8U; ++i) {
        out.push_back(static_cast<uint8_t>((bits >> (i * 8U)) & 0xFFULL));
    }
}

void writeName(std::vector<uint8_t>& out, std::string_view name)
{
    writeUleb128(out, name.size());
    out.insert(out.end(), name.begin(), name.end());
}

void writeSection(std::vector<uint8_t>& mod, uint8_t sectionId, const std::vector<uint8_t>& payload)
{
    mod.push_back(sectionId);
    writeUleb128(mod, payload.size());
    mod.insert(mod.end(), payload.begin(), payload.end());
}

struct WasmStructLayout
{
    uint32_t size = 4;
    uint32_t align = 4;
    std::vector<uint32_t> fieldOffsets;
};

struct WasmFuncSig
{
    std::vector<uint8_t> params;
    std::vector<uint8_t> results;

    bool operator==(const WasmFuncSig& o) const
    {
        return params == o.params && results == o.results;
    }
};

class Wasm32Emitter
{
public:
    Wasm32Emitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
                  bool isMemory64 = false)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
        , m_isMemory64(isMemory64)
    {
    }

    std::expected<std::vector<uint8_t>, std::string> run()
    {
        // Map emitted functions (index in sema.fns -> Wasm function index).
        std::vector<size_t> emittedFns;
        m_wasmFnIndex.assign(m_sema.fns.size(), std::numeric_limits<uint32_t>::max());
        m_fnHasSret.assign(m_sema.fns.size(), false);

        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (!fn.hasBody) {
                continue;
            }
            if (fn.isExternC || fn.isOverlayWrapper || fn.isKernel || fn.isCppBridge) {
                fail(m_ast.spans[fn.declNode],
                     std::string(targetTag()) + " backend does not support extern/kernel/C++ bridge functions");
                return std::unexpected(m_errorMsg);
            }
            m_wasmFnIndex[fi] = static_cast<uint32_t>(emittedFns.size());
            m_fnHasSret[fi] = isAggregate(fn.returnType);
            emittedFns.push_back(fi);
        }

        if (emittedFns.empty()) {
            fail(Span{}, std::string("no functions with bodies to emit for ") + targetTag());
            return std::unexpected(m_errorMsg);
        }

        // Build signatures & type indices.
        std::vector<WasmFuncSig> types;
        std::vector<uint32_t> fnTypeIndices;
        fnTypeIndices.reserve(emittedFns.size());

        auto internSig = [&](const WasmFuncSig& sig) -> uint32_t {
            for (uint32_t i = 0; i < types.size(); ++i) {
                if (types[i] == sig) {
                    return i;
                }
            }
            const uint32_t idx = static_cast<uint32_t>(types.size());
            types.push_back(sig);
            return idx;
        };

        for (size_t fi : emittedFns) {
            const auto& fn = m_sema.fns[fi];
            WasmFuncSig sig;
            if (m_fnHasSret[fi]) {
                sig.params.push_back(ptrValType()); // hidden sret pointer
            }
            for (const auto& p : fn.params) {
                if (p.mode == ParamMode::Inout || isAggregate(p.type)) {
                    sig.params.push_back(ptrValType());
                } else {
                    const uint8_t vt = wasmValType(p.type);
                    if (vt == 0U) {
                        fail(m_ast.spans[fn.declNode],
                             std::string("unsupported parameter type in ") + targetTag() + " backend");
                        return std::unexpected(m_errorMsg);
                    }
                    sig.params.push_back(vt);
                }
            }
            if (!m_fnHasSret[fi] && !isUnitOrNever(fn.returnType)) {
                const uint8_t rt = wasmValType(fn.returnType);
                if (rt == 0U) {
                    fail(m_ast.spans[fn.declNode],
                         std::string("unsupported return type in ") + targetTag() + " backend");
                    return std::unexpected(m_errorMsg);
                }
                sig.results.push_back(rt);
            }
            fnTypeIndices.push_back(internSig(sig));
        }

        // Emit all function bodies.
        std::vector<std::vector<uint8_t>> bodies;
        bodies.reserve(emittedFns.size());
        for (size_t fi : emittedFns) {
            std::vector<uint8_t> body;
            if (!emitFunctionBody(fi, body)) {
                return std::unexpected(m_errorMsg);
            }
            bodies.push_back(std::move(body));
        }

        if (m_failed) {
            return std::unexpected(m_errorMsg);
        }

        // Assemble WebAssembly binary module (format version 1).
        std::vector<uint8_t> mod;
        // Header: \0asm + version 1
        mod.push_back(0x00U);
        mod.push_back(0x61U);
        mod.push_back(0x73U);
        mod.push_back(0x6DU);
        mod.push_back(0x01U);
        mod.push_back(0x00U);
        mod.push_back(0x00U);
        mod.push_back(0x00U);

        // Section 1: Type section.
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, types.size());
            for (const auto& sig : types) {
                sec.push_back(0x60U);
                writeUleb128(sec, sig.params.size());
                sec.insert(sec.end(), sig.params.begin(), sig.params.end());
                writeUleb128(sec, sig.results.size());
                sec.insert(sec.end(), sig.results.begin(), sig.results.end());
            }
            writeSection(mod, 1U, sec);
        }

        // Section 3: Function section.
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, fnTypeIndices.size());
            for (uint32_t ti : fnTypeIndices) {
                writeUleb128(sec, ti);
            }
            writeSection(mod, 3U, sec);
        }

        // Dynamic linear memory & shadow stack sizing:
        // [0..1024) guard page, [1024..stackFloor) static data, [stackFloor..initialSp) stack (>= 64 KiB).
        const uint32_t stackFloor = alignUpU32(1024U + static_cast<uint32_t>(m_dataSeg.size()), 16U);
        const uint32_t minBytes = stackFloor + 65536U;
        const uint32_t pages = std::max<uint32_t>(2U, (minBytes + 65535U) / 65536U);
        const uint32_t initialSp = pages * 65536U;

        // Section 5: Memory section (bit 2 = 0x04 enables Wasm 3.0 memory64).
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 1U);
            sec.push_back(m_isMemory64 ? 0x04U : 0x00U); // limits: min only (+ memory64 flag when enabled)
            writeUleb128(sec, pages);
            writeSection(mod, 5U, sec);
        }

        // Section 6: Global section (global 0: mutable ptr $sp, global 1: immutable ptr $stack_floor).
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 2U);
            sec.push_back(ptrValType());
            sec.push_back(0x01U); // mutable
            sec.push_back(m_isMemory64 ? 0x42U : 0x41U); // i64.const or i32.const
            writeSleb128(sec,
                         m_isMemory64 ? static_cast<int64_t>(initialSp)
                                      : static_cast<int64_t>(static_cast<int32_t>(initialSp)));
            sec.push_back(0x0BU); // end

            sec.push_back(ptrValType());
            sec.push_back(0x00U); // immutable
            sec.push_back(m_isMemory64 ? 0x42U : 0x41U); // i64.const or i32.const
            writeSleb128(sec,
                         m_isMemory64 ? static_cast<int64_t>(stackFloor)
                                      : static_cast<int64_t>(static_cast<int32_t>(stackFloor)));
            sec.push_back(0x0BU); // end
            writeSection(mod, 6U, sec);
        }

        // Section 7: Export section ("memory", "main", and all pub fn).
        {
            struct ExportItem
            {
                std::string name;
                uint8_t kind = 0;
                uint32_t idx = 0;
            };
            std::vector<ExportItem> exports;
            std::unordered_set<std::string> seenNames;
            exports.push_back(ExportItem{"memory", 0x02U, 0U});
            seenNames.insert("memory");

            for (size_t fi : emittedFns) {
                const auto& fn = m_sema.fns[fi];
                if (fn.isPub || fi == m_sema.entryMainFnIdx) {
                    const std::string name(m_strings.view(fn.name));
                    if (!seenNames.contains(name)) {
                        seenNames.insert(name);
                        exports.push_back(ExportItem{name, 0x00U, m_wasmFnIndex[fi]});
                    }
                }
            }

            std::vector<uint8_t> sec;
            writeUleb128(sec, exports.size());
            for (const auto& ex : exports) {
                writeName(sec, ex.name);
                sec.push_back(ex.kind);
                writeUleb128(sec, ex.idx);
            }
            writeSection(mod, 7U, sec);
        }

        // Section 10: Code section.
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, bodies.size());
            for (const auto& body : bodies) {
                writeUleb128(sec, body.size());
                sec.insert(sec.end(), body.begin(), body.end());
            }
            writeSection(mod, 10U, sec);
        }

        // Section 11: Data section (when static data is non-empty).
        if (!m_dataSeg.empty()) {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 1U); // 1 active data segment
            sec.push_back(0x00U); // memory index 0
            sec.push_back(m_isMemory64 ? 0x42U : 0x41U); // i64.const or i32.const 1024
            writeSleb128(sec, 1024);
            sec.push_back(0x0BU); // end offset expr
            writeUleb128(sec, m_dataSeg.size());
            sec.insert(sec.end(), m_dataSeg.begin(), m_dataSeg.end());
            writeSection(mod, 11U, sec);
        }

        return mod;
    }

private:
    struct LoopDepthInfo
    {
        SymId label = kInvalidSym;
        uint32_t breakDepth = 0;
        uint32_t continueDepth = 0;
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    bool m_isMemory64 = false;

    std::vector<uint32_t> m_wasmFnIndex;
    std::vector<bool> m_fnHasSret;
    std::vector<uint8_t> m_dataSeg;

    // Per-function lowering state.
    std::vector<uint8_t> m_code;
    std::vector<uint8_t> m_extraLocalTypes;
    uint32_t m_numParams = 0;
    std::unordered_map<uint32_t, uint32_t> m_localWasmIdx; // scalar or v128 localId -> Wasm local index
    std::unordered_map<uint32_t, uint32_t> m_localMemOff; // stack-allocated localId -> offset from $fp
    std::unordered_map<uint32_t, bool> m_localIsPtrParam; // localId -> true if Wasm local holds ptr
    std::unordered_set<uint32_t> m_addrTakenLocals; // locals passed by inout
    std::unordered_map<NodeId, uint32_t> m_exprMemOff; // temp aggregate expr -> offset from $fp
    uint32_t m_frameBytes = 0;
    uint32_t m_fpLocal = 0;
    uint32_t m_retTmpLocal = 0;
    bool m_hasSret = false;
    bool m_curFnIsTailCall = false;
    TypeId m_curRetTy = kUnitType;
    uint32_t m_blockDepth = 0;
    std::vector<LoopDepthInfo> m_loops;

    bool m_failed = false;
    std::string m_errorMsg;

    const char* targetTag() const
    {
        return m_isMemory64 ? "wasm64" : "wasm32";
    }

    uint8_t ptrValType() const
    {
        return m_isMemory64 ? kValI64 : kValI32;
    }

    uint32_t ptrSize() const
    {
        return m_isMemory64 ? 8U : 4U;
    }

    void fail(Span sp, std::string msg)
    {
        if (!m_failed) {
            m_failed = true;
            m_errorMsg = msg;
            m_diags.error(m_isMemory64 ? "E_EMIT_WASM64" : "E_EMIT_WASM32", sp, std::move(msg));
        }
    }

    TypeId unwrapDistinct(TypeId ty) const
    {
        TypeId cur = ty;
        for (int i = 0; i < 16; ++i) {
            if (m_sema.types.kindOf(cur) == TypeKind::Distinct) {
                cur = m_sema.types.distinctInfo(cur).underlying;
            } else {
                break;
            }
        }
        return cur;
    }

    bool isUnitOrNever(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::Unit || k == TypeKind::Never || k == TypeKind::Error;
    }

    bool isFloat(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        return k == TypeKind::F32 || k == TypeKind::F64;
    }

    bool isScalarGp(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::I64:
        case TypeKind::ISize:
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
        case TypeKind::U64:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return true;
        case TypeKind::Enum: {
            const auto& ei = m_sema.types.enumInfo(u);
            for (const auto& v : ei.variants) {
                if (!v.payloads.empty()) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
        }
    }

    bool isSimd128(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (m_sema.types.kindOf(u) != TypeKind::SimdVec) {
            return false;
        }
        const auto& sv = m_sema.types.simdVecInfo(u);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        uint32_t elemBytes = 0U;
        switch (ek) {
        case TypeKind::I8:
        case TypeKind::U8:
            elemBytes = 1U;
            break;
        case TypeKind::I16:
        case TypeKind::U16:
            elemBytes = 2U;
            break;
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
            elemBytes = 4U;
            break;
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
            elemBytes = 8U;
            break;
        default:
            return false;
        }
        return (elemBytes * sv.lanes) == 16U;
    }

    bool isAggregate(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u) || isScalarGp(u) || isFloat(u) || isSimd128(u)) {
            return false;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        return k == TypeKind::Struct || k == TypeKind::Array || k == TypeKind::Tuple;
    }

    uint8_t wasmValType(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            return kValV128;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
            return kValI32;
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return ptrValType();
        case TypeKind::Enum: {
            const auto& ei = m_sema.types.enumInfo(u);
            for (const auto& v : ei.variants) {
                if (!v.payloads.empty()) {
                    return 0U;
                }
            }
            return kValI32;
        }
        case TypeKind::I64:
        case TypeKind::U64:
            return kValI64;
        case TypeKind::F32:
            return kValF32;
        case TypeKind::F64:
            return kValF64;
        default:
            return 0U;
        }
    }

    bool isSigned(TypeId ty) const
    {
        return m_sema.types.isSignedInt(unwrapDistinct(ty));
    }

    WasmStructLayout computeStructLayout(TypeId ty) const
    {
        WasmStructLayout layout;
        const auto& si = m_sema.types.structInfo(ty);
        const size_t n = si.fields.size();
        std::vector<uint32_t> fieldAligns;
        std::vector<uint32_t> fieldSizes;
        std::vector<uint32_t> physicalOrder;
        fieldAligns.reserve(n);
        fieldSizes.reserve(n);
        physicalOrder.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            fieldAligns.push_back(memTypeAlign(si.fields[i].type));
            fieldSizes.push_back(memTypeSize(si.fields[i].type));
            physicalOrder.push_back(static_cast<uint32_t>(i));
        }
        // Reorder default structs by descending alignment, descending size, and declaration index.
        const bool reorderFields = (si.layoutKind == StructLayoutKind::Default) && !si.isExternC && !si.isCppByValue
            && !si.isUnion && !si.isOpaque && !si.isCppOpaque;
        if (reorderFields && n > 1U) {
            std::sort(physicalOrder.begin(), physicalOrder.end(), [&](uint32_t a, uint32_t b) {
                if (fieldAligns[a] != fieldAligns[b]) {
                    return fieldAligns[a] > fieldAligns[b];
                }
                if (fieldSizes[a] != fieldSizes[b]) {
                    return fieldSizes[a] > fieldSizes[b];
                }
                return a < b;
            });
        }
        uint32_t off = 0U;
        uint32_t maxAl = 1U;
        layout.fieldOffsets.resize(n, 0U);
        for (uint32_t idx : physicalOrder) {
            const uint32_t al = fieldAligns[idx];
            const uint32_t sz = fieldSizes[idx];
            maxAl = std::max(maxAl, al);
            off = alignUpU32(off, al);
            layout.fieldOffsets[idx] = off;
            off += sz;
        }
        if (si.explicitAlign > static_cast<uint64_t>(maxAl)) {
            maxAl = static_cast<uint32_t>(si.explicitAlign);
        }
        layout.align = maxAl;
        layout.size = std::max<uint32_t>(alignUpU32(off, maxAl), 1U);
        return layout;
    }

    uint32_t memTypeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            return 16U;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::U8:
            return 1U;
        case TypeKind::I16:
        case TypeKind::U16:
            return 2U;
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
        case TypeKind::Enum:
            return 4U;
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return ptrSize();
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
            return 8U;
        case TypeKind::Array: {
            const auto& ai = m_sema.types.arrayInfo(u);
            return static_cast<uint32_t>(ai.length) * memTypeSize(ai.elem);
        }
        case TypeKind::Struct:
            return computeStructLayout(u).size;
        case TypeKind::Tuple: {
            const auto& ti = m_sema.types.tupleInfo(u);
            uint32_t off = 0U;
            uint32_t maxAl = 1U;
            for (TypeId elem : ti.elems) {
                const uint32_t al = memTypeAlign(elem);
                maxAl = std::max(maxAl, al);
                off = alignUpU32(off, al) + memTypeSize(elem);
            }
            return std::max<uint32_t>(alignUpU32(off, maxAl), 1U);
        }
        default:
            return 4U;
        }
    }

    uint32_t memTypeAlign(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            return 16U;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::U8:
            return 1U;
        case TypeKind::I16:
        case TypeKind::U16:
            return 2U;
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return ptrSize();
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
            return 8U;
        case TypeKind::Array:
            return memTypeAlign(m_sema.types.arrayInfo(u).elem);
        case TypeKind::Struct:
            return computeStructLayout(u).align;
        case TypeKind::Tuple: {
            const auto& ti = m_sema.types.tupleInfo(u);
            uint32_t maxAl = 1U;
            for (TypeId elem : ti.elems) {
                maxAl = std::max(maxAl, memTypeAlign(elem));
            }
            return maxAl;
        }
        default:
            return 4U;
        }
    }

    uint32_t allocLocal(uint8_t valType)
    {
        const uint32_t idx = m_numParams + static_cast<uint32_t>(m_extraLocalTypes.size());
        m_extraLocalTypes.push_back(valType);
        return idx;
    }

    uint32_t allocFrameSlot(uint32_t size, uint32_t align)
    {
        const uint32_t al = std::max<uint32_t>(align, 4U);
        const uint32_t off = alignUpU32(m_frameBytes, al);
        m_frameBytes = off + std::max<uint32_t>(size, 4U);
        return off;
    }

    // ---- Low-level Wasm bytecode emitters ----
    void op(uint8_t b)
    {
        m_code.push_back(b);
    }

    void opUleb(uint8_t b, uint64_t v)
    {
        m_code.push_back(b);
        writeUleb128(m_code, v);
    }

    void i32Const(int32_t v)
    {
        m_code.push_back(0x41U);
        writeSleb128(m_code, v);
    }

    void i64Const(int64_t v)
    {
        m_code.push_back(0x42U);
        writeSleb128(m_code, v);
    }

    void f32Const(float v)
    {
        m_code.push_back(0x43U);
        writeF32Le(m_code, v);
    }

    void f64Const(double v)
    {
        m_code.push_back(0x44U);
        writeF64Le(m_code, v);
    }

    void localGet(uint32_t idx)
    {
        opUleb(0x20U, idx);
    }

    void localSet(uint32_t idx)
    {
        opUleb(0x21U, idx);
    }

    void localTee(uint32_t idx)
    {
        opUleb(0x22U, idx);
    }

    void globalGet(uint32_t idx)
    {
        opUleb(0x23U, idx);
    }

    void globalSet(uint32_t idx)
    {
        opUleb(0x24U, idx);
    }

    void memOp(uint8_t opcode, uint32_t alignLog2, uint32_t offset = 0U)
    {
        m_code.push_back(opcode);
        writeUleb128(m_code, alignLog2);
        writeUleb128(m_code, offset);
    }

    void ptrConst(uint64_t v)
    {
        if (m_isMemory64) {
            i64Const(static_cast<int64_t>(v));
        } else {
            i32Const(static_cast<int32_t>(static_cast<uint32_t>(v)));
        }
    }

    void ptrAdd()
    {
        op(m_isMemory64 ? 0x7CU : 0x6AU);
    }

    void ptrSub()
    {
        op(m_isMemory64 ? 0x7DU : 0x6BU);
    }

    void ptrMul()
    {
        op(m_isMemory64 ? 0x7EU : 0x6CU);
    }

    void ptrLtU()
    {
        op(m_isMemory64 ? 0x54U : 0x49U);
    }

    void ptrGeU()
    {
        op(m_isMemory64 ? 0x5AU : 0x4FU);
    }

    void ptrGtU()
    {
        op(m_isMemory64 ? 0x56U : 0x4BU);
    }

    void opSimd(uint32_t subOp)
    {
        op(0xFDU);
        writeUleb128(m_code, subOp);
    }

    void opSimdLane(uint32_t subOp, uint8_t lane)
    {
        opSimd(subOp);
        op(lane);
    }

    void opSimdMem(uint32_t subOp, uint32_t alignLog2, uint32_t offset = 0U)
    {
        opSimd(subOp);
        writeUleb128(m_code, alignLog2);
        writeUleb128(m_code, offset);
    }

    void v128ConstZero()
    {
        opSimd(12U); // v128.const
        for (uint32_t i = 0; i < 16U; ++i) {
            op(0x00U);
        }
    }

    bool emitLoadTyped(Span sp, TypeId ty, uint32_t offset = 0U)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            opSimdMem(0x00U, 4U, offset); // v128.load
            return true;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::U8:
            memOp(0x2DU, 0U, offset); // i32.load8_u
            return true;
        case TypeKind::I8:
            memOp(0x2CU, 0U, offset); // i32.load8_s
            return true;
        case TypeKind::U16:
            memOp(0x2FU, 1U, offset); // i32.load16_u
            return true;
        case TypeKind::I16:
            memOp(0x2EU, 1U, offset); // i32.load16_s
            return true;
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::Enum:
            memOp(0x28U, 2U, offset); // i32.load
            return true;
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            if (m_isMemory64) {
                memOp(0x29U, 3U, offset); // i64.load
            } else {
                memOp(0x28U, 2U, offset); // i32.load
            }
            return true;
        case TypeKind::I64:
        case TypeKind::U64:
            memOp(0x29U, 3U, offset); // i64.load
            return true;
        case TypeKind::F32:
            memOp(0x2AU, 2U, offset); // f32.load
            return true;
        case TypeKind::F64:
            memOp(0x2BU, 3U, offset); // f64.load
            return true;
        default:
            fail(sp, std::string("unsupported memory load type in ") + targetTag());
            return false;
        }
    }

    bool emitStoreTyped(Span sp, TypeId ty, uint32_t offset = 0U)
    {
        const TypeId u = unwrapDistinct(ty);
        if (isSimd128(u)) {
            opSimdMem(0x0BU, 4U, offset); // v128.store
            return true;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::U8:
        case TypeKind::I8:
            memOp(0x3AU, 0U, offset); // i32.store8
            return true;
        case TypeKind::U16:
        case TypeKind::I16:
            memOp(0x3BU, 1U, offset); // i32.store16
            return true;
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::Enum:
            memOp(0x36U, 2U, offset); // i32.store
            return true;
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            if (m_isMemory64) {
                memOp(0x37U, 3U, offset); // i64.store
            } else {
                memOp(0x36U, 2U, offset); // i32.store
            }
            return true;
        case TypeKind::I64:
        case TypeKind::U64:
            memOp(0x37U, 3U, offset); // i64.store
            return true;
        case TypeKind::F32:
            memOp(0x38U, 2U, offset); // f32.store
            return true;
        case TypeKind::F64:
            memOp(0x39U, 3U, offset); // f64.store
            return true;
        default:
            fail(sp, std::string("unsupported memory store type in ") + targetTag());
            return false;
        }
    }

    void emitNarrowScalar(TypeId ty)
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
        if (k == TypeKind::U8) {
            i32Const(0xFF);
            op(0x71U); // i32.and
        } else if (k == TypeKind::U16) {
            i32Const(0xFFFF);
            op(0x71U);
        } else if (k == TypeKind::I8) {
            op(0xC0U); // i32.extend8_s (Wasm 2.0 sign-extension)
        } else if (k == TypeKind::I16) {
            op(0xC1U); // i32.extend16_s (Wasm 2.0 sign-extension)
        } else if (k == TypeKind::Bool) {
            i32Const(0);
            op(0x47U); // i32.ne
        }
    }

    void emitMemcpyConst(uint32_t dstLocal, uint32_t srcLocal, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        // Emit Wasm 2.0 memory.copy (dst, src, len).
        localGet(dstLocal);
        localGet(srcLocal);
        ptrConst(bytes);
        op(0xFCU);
        writeUleb128(m_code, 10U);
        op(0x00U); // destination memory 0
        op(0x00U); // source memory 0
    }

    void emitMemzeroConst(uint32_t dstLocal, uint32_t bytes)
    {
        if (bytes == 0U) {
            return;
        }
        // Emit Wasm 2.0 memory.fill (dst, val, len).
        localGet(dstLocal);
        i32Const(0);
        ptrConst(bytes);
        op(0xFCU);
        writeUleb128(m_code, 11U);
        op(0x00U); // memory 0
    }

    void collectBodyDecls(NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::VarStmt) {
            const uint32_t lid = m_sema.nodeTargets[id];
            registerLocal(lid);
            collectBodyDecls(m_ast.b[id]);
            return;
        }
        if (k == NodeKind::LetStmt) {
            collectPatternDecls(m_ast.a[id]);
            collectBodyDecls(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::ForStmt) {
            collectPatternDecls(m_ast.a[id]);
            collectBodyDecls(m_ast.b[id]);
            collectBodyDecls(m_ast.c[id]);
            return;
        }
        if (k == NodeKind::StructLitExpr || k == NodeKind::ArrayExpr) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
        }
        if (k == NodeKind::CallExpr) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            if (isAggregate(ty)) {
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
            collectBodyDecls(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId argNode = m_ast.listPool[m_ast.a[id] + i];
                const NodeId argExpr = m_ast.a[argNode];
                collectBodyDecls(argExpr);
            }
            return;
        }
        switch (k) {
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                collectBodyDecls(m_ast.listPool[m_ast.a[id] + i]);
            }
            break;
        case NodeKind::StructLitExpr:
            collectBodyDecls(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId item = m_ast.listPool[m_ast.a[id] + i];
                collectBodyDecls(m_ast.a[item]);
            }
            break;
        case NodeKind::IfExpr:
            collectBodyDecls(m_ast.a[id]);
            collectBodyDecls(m_ast.b[id]);
            collectBodyDecls(m_ast.c[id]);
            break;
        case NodeKind::LoopExpr:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            collectBodyDecls(m_ast.a[id]);
            break;
        case NodeKind::AssignStmt:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::IndexExpr:
            collectBodyDecls(m_ast.a[id]);
            collectBodyDecls(m_ast.b[id]);
            break;
        default:
            break;
        }
    }

    void collectPatternDecls(NodeId pat)
    {
        if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
            return;
        }
        if (m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
            registerLocal(m_sema.nodeTargets[pat]);
        }
    }

    void scanAddrTakenLocals(NodeId id)
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::CallExpr) {
            scanAddrTakenLocals(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId argNode = m_ast.listPool[m_ast.a[id] + i];
                const NodeId argExpr = m_ast.a[argNode];
                if ((m_ast.flags[argNode] & kFlagInout) != 0U && argExpr != kInvalidNode
                    && m_ast.kinds[argExpr] == NodeKind::IdentExpr
                    && m_sema.nodeTargetKinds[argExpr] == TargetKind::Local) {
                    m_addrTakenLocals.insert(m_sema.nodeTargets[argExpr]);
                }
                scanAddrTakenLocals(argExpr);
            }
            return;
        }
        switch (k) {
        case NodeKind::Block:
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                scanAddrTakenLocals(m_ast.listPool[m_ast.a[id] + i]);
            }
            break;
        case NodeKind::StructLitExpr:
            scanAddrTakenLocals(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                scanAddrTakenLocals(m_ast.a[m_ast.listPool[m_ast.a[id] + i]]);
            }
            break;
        case NodeKind::LetStmt:
        case NodeKind::IfExpr:
        case NodeKind::ForStmt:
            scanAddrTakenLocals(m_ast.a[id]);
            scanAddrTakenLocals(m_ast.b[id]);
            scanAddrTakenLocals(m_ast.c[id]);
            break;
        case NodeKind::VarStmt:
        case NodeKind::AssignStmt:
        case NodeKind::BinaryExpr:
        case NodeKind::RangeExpr:
        case NodeKind::IndexExpr:
            scanAddrTakenLocals(m_ast.a[id]);
            scanAddrTakenLocals(m_ast.b[id]);
            break;
        case NodeKind::LoopExpr:
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
            scanAddrTakenLocals(m_ast.a[id]);
            break;
        default:
            break;
        }
    }

    void registerLocal(uint32_t lid)
    {
        if (lid == 0U || lid >= m_sema.locals.size()) {
            return;
        }
        if (m_localWasmIdx.contains(lid) || m_localMemOff.contains(lid)) {
            return;
        }
        const TypeId ty = unwrapDistinct(m_sema.locals[lid].type);
        if (isAggregate(ty) || m_addrTakenLocals.contains(lid)) {
            m_localMemOff[lid] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
        } else {
            const uint8_t vt = wasmValType(ty);
            if (vt != 0U) {
                m_localWasmIdx[lid] = allocLocal(vt);
            }
        }
    }

    void emitRestoreSp()
    {
        if (m_frameBytes > 0U) {
            localGet(m_fpLocal);
            ptrConst(m_frameBytes);
            ptrAdd();
            globalSet(0U);
        }
    }

    bool emitFunctionBody(size_t fi, std::vector<uint8_t>& outBody)
    {
        const auto& fn = m_sema.fns[fi];
        m_code.clear();
        m_extraLocalTypes.clear();
        m_localWasmIdx.clear();
        m_localMemOff.clear();
        m_localIsPtrParam.clear();
        m_addrTakenLocals.clear();
        m_exprMemOff.clear();
        m_loops.clear();
        m_frameBytes = 0U;
        m_blockDepth = 0U;
        m_hasSret = m_fnHasSret[fi];
        m_curFnIsTailCall = fn.isTailCall;
        m_curRetTy = unwrapDistinct(fn.returnType);

        uint32_t paramIdx = m_hasSret ? 1U : 0U;
        m_numParams = paramIdx + static_cast<uint32_t>(fn.params.size());

        // Map parameter locals.
        for (const auto& p : fn.params) {
            const bool isPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localWasmIdx[p.localId] = paramIdx++;
            m_localIsPtrParam[p.localId] = isPtr;
        }

        const NodeId body = m_ast.d[fn.declNode];
        scanAddrTakenLocals(body);
        collectBodyDecls(body);

        m_frameBytes = alignUpU32(m_frameBytes, 16U);
        if (m_frameBytes > 0U) {
            m_fpLocal = allocLocal(ptrValType());
        }
        if (!m_hasSret && !isUnitOrNever(m_curRetTy) && m_frameBytes > 0U) {
            m_retTmpLocal = allocLocal(wasmValType(m_curRetTy));
        }

        // Prologue: allocate shadow stack frame in linear memory with underflow & stack-floor guard.
        if (m_frameBytes > 0U) {
            globalGet(0U);
            ptrConst(m_frameBytes);
            ptrLtU(); // old_sp < frameBytes => underflow
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);

            globalGet(0U);
            ptrConst(m_frameBytes);
            ptrSub();
            localTee(m_fpLocal);
            globalGet(1U); // $stack_floor
            ptrLtU(); // new_sp < stackFloor => stack overflow
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);

            localGet(m_fpLocal);
            globalSet(0U);
        }

        const bool wantRetVal = !isUnitOrNever(m_curRetTy);
        if (!emitExpr(body, wantRetVal, /*inTailPos=*/true)) {
            return false;
        }

        // Handle fallthrough return value + shadow stack cleanup.
        const bool bodyEndsNever = (m_sema.nodeTypes[body] == kNeverType);
        if (bodyEndsNever) {
            op(0x00U); // unreachable (satisfies Wasm stack polymorphism after void if/else returns)
        } else {
            if (m_hasSret) {
                const uint32_t srcTmp = allocLocal(ptrValType());
                localSet(srcTmp);
                emitMemcpyConst(0U, srcTmp, memTypeSize(m_curRetTy));
                emitRestoreSp();
            } else if (wantRetVal) {
                if (m_frameBytes > 0U) {
                    localSet(m_retTmpLocal);
                    emitRestoreSp();
                    localGet(m_retTmpLocal);
                }
            } else {
                emitRestoreSp();
            }
        }
        op(0x0BU); // function end

        // Encode local declarations (RLE-grouped by ValType) + bytecode.
        outBody.clear();
        struct LocalGroup
        {
            uint32_t count = 0;
            uint8_t type = 0;
        };
        std::vector<LocalGroup> groups;
        for (uint8_t vt : m_extraLocalTypes) {
            if (!groups.empty() && groups.back().type == vt) {
                ++groups.back().count;
            } else {
                groups.push_back(LocalGroup{1U, vt});
            }
        }
        writeUleb128(outBody, groups.size());
        for (const auto& g : groups) {
            writeUleb128(outBody, g.count);
            outBody.push_back(g.type);
        }
        outBody.insert(outBody.end(), m_code.begin(), m_code.end());
        return !m_failed;
    }

    bool emitAddr(NodeId id)
    {
        if (id == kInvalidNode) {
            return false;
        }
        const NodeKind k = m_ast.kinds[id];
        if (k == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::Local) {
            const uint32_t lid = m_sema.nodeTargets[id];
            if (auto it = m_localMemOff.find(lid); it != m_localMemOff.end()) {
                localGet(m_fpLocal);
                if (it->second > 0U) {
                    ptrConst(it->second);
                    ptrAdd();
                }
                return true;
            }
            if (auto it = m_localWasmIdx.find(lid); it != m_localWasmIdx.end() && m_localIsPtrParam[lid]) {
                localGet(it->second);
                return true;
            }
            fail(m_ast.spans[id], std::string("cannot take linear-memory address of scalar local in ") + targetTag());
            return false;
        }
        if (k == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Struct) {
                fail(m_ast.spans[id], std::string("unsupported field address in ") + targetTag());
                return false;
            }
            if (!emitAddr(base)) {
                return false;
            }
            const auto& si = m_sema.types.structInfo(baseTy);
            const auto sl = computeStructLayout(baseTy);
            for (size_t i = 0; i < si.fields.size() && i < sl.fieldOffsets.size(); ++i) {
                if (si.fields[i].name == m_ast.names[id]) {
                    const uint32_t off = sl.fieldOffsets[i];
                    if (off > 0U) {
                        ptrConst(off);
                        ptrAdd();
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], std::string("field not found in ") + targetTag() + " struct");
            return false;
        }
        if (k == NodeKind::IndexExpr) {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Array) {
                fail(m_ast.spans[id], std::string("unsupported index base in ") + targetTag());
                return false;
            }
            const auto& ai = m_sema.types.arrayInfo(baseTy);
            if (!emitAddr(base)) {
                return false;
            }
            if (!emitExpr(idxNode, true)) {
                return false;
            }
            const TypeId idxTy = unwrapDistinct(m_sema.nodeTypes[idxNode]);
            const uint8_t idxVt = wasmValType(idxTy);
            const uint32_t idxPtr = allocLocal(ptrValType());
            if (m_isMemory64) {
                if (idxVt == kValI32) {
                    op(isSigned(idxTy) ? 0xACU : 0xADU); // i64.extend_i32_s / _u
                }
                localTee(idxPtr);
                i64Const(static_cast<int64_t>(ai.length));
                op(0x5AU); // i64.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
            } else if (idxVt == kValI64) {
                const uint32_t idx64 = allocLocal(kValI64);
                localTee(idx64);
                i64Const(static_cast<int64_t>(ai.length));
                op(0x5AU); // i64.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
                localGet(idx64);
                op(0xA7U); // i32.wrap_i64
                localSet(idxPtr);
            } else {
                localTee(idxPtr);
                i32Const(static_cast<int32_t>(static_cast<uint32_t>(ai.length)));
                op(0x4FU); // i32.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
            }
            localGet(idxPtr);
            const uint32_t elemSz = memTypeSize(ai.elem);
            if (elemSz != 1U) {
                ptrConst(elemSz);
                ptrMul();
            }
            ptrAdd();
            return true;
        }
        // Rvalue aggregate expression already returns a linear-memory address.
        if (isAggregate(m_sema.nodeTypes[id])) {
            return emitExpr(id, true);
        }
        fail(m_ast.spans[id], std::string("unsupported address expression in ") + targetTag());
        return false;
    }

    bool emitStmt(NodeId st, bool wantValue, bool inTailPos = false)
    {
        if (st == kInvalidNode) {
            return true;
        }
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId init = m_ast.c[st];
            if (m_ast.kinds[pat] == NodeKind::PatternWild) {
                return emitExpr(init, false);
            }
            if (m_ast.kinds[pat] != NodeKind::PatternPath || m_sema.nodeTargetKinds[pat] != TargetKind::Local) {
                fail(m_ast.spans[st], std::string("unsupported let pattern in ") + targetTag());
                return false;
            }
            return emitInitLocal(m_sema.nodeTargets[pat], init);
        }
        case NodeKind::VarStmt: {
            return emitInitLocal(m_sema.nodeTargets[st], m_ast.b[st]);
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const TypeId lhsTy = unwrapDistinct(m_sema.nodeTypes[lhs]);
            if (m_ast.kinds[lhs] == NodeKind::FieldExpr && m_sema.nodeTargetKinds[lhs] == TargetKind::SimdLane) {
                const NodeId base = m_ast.a[lhs];
                const TypeId vecTy = unwrapDistinct(m_sema.nodeTypes[base]);
                if (!isSimd128(vecTy)) {
                    fail(m_ast.spans[st], std::string("unsupported SIMD lane type in ") + targetTag());
                    return false;
                }
                const auto& sv = m_sema.types.simdVecInfo(vecTy);
                const uint8_t lane = static_cast<uint8_t>(m_sema.nodeTargets[lhs]);
                if (m_ast.kinds[base] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[base] == TargetKind::Local) {
                    const uint32_t lid = m_sema.nodeTargets[base];
                    if (m_localWasmIdx.contains(lid) && !m_localIsPtrParam[lid]) {
                        const uint32_t valTmp = allocLocal(wasmValType(sv.elem));
                        if (!emitExpr(rhs, true)) {
                            return false;
                        }
                        localSet(valTmp);
                        localGet(m_localWasmIdx[lid]);
                        localGet(valTmp);
                        if (!emitSimdReplaceLane(m_ast.spans[st], vecTy, lane)) {
                            return false;
                        }
                        localSet(m_localWasmIdx[lid]);
                        return true;
                    }
                }
                const uint32_t addrTmp = allocLocal(ptrValType());
                const uint32_t valTmp = allocLocal(wasmValType(sv.elem));
                if (!emitAddr(base)) {
                    return false;
                }
                localSet(addrTmp);
                if (!emitExpr(rhs, true)) {
                    return false;
                }
                localSet(valTmp);
                localGet(addrTmp);
                localGet(addrTmp);
                opSimdMem(0x00U, 4U, 0U); // v128.load
                localGet(valTmp);
                if (!emitSimdReplaceLane(m_ast.spans[st], vecTy, lane)) {
                    return false;
                }
                opSimdMem(0x0BU, 4U, 0U); // v128.store
                return true;
            }
            if (m_ast.kinds[lhs] == NodeKind::IndexExpr && isSimd128(unwrapDistinct(m_sema.nodeTypes[m_ast.a[lhs]]))) {
                const NodeId base = m_ast.a[lhs];
                const NodeId idxNode = m_ast.b[lhs];
                const TypeId vecTy = unwrapDistinct(m_sema.nodeTypes[base]);
                const auto& sv = m_sema.types.simdVecInfo(vecTy);
                if (m_ast.kinds[base] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[base] == TargetKind::Local) {
                    const uint32_t lid = m_sema.nodeTargets[base];
                    if (m_localWasmIdx.contains(lid) && !m_localIsPtrParam[lid]) {
                        uint32_t idxI32 = 0U;
                        if (!emitSimdLaneBoundsCheck(idxNode, sv.lanes, idxI32)) {
                            return false;
                        }
                        const uint32_t valTmp = allocLocal(wasmValType(sv.elem));
                        if (!emitExpr(rhs, true)) {
                            return false;
                        }
                        localSet(valTmp);
                        if (!emitSimdReplaceDynamic(m_ast.spans[st], m_localWasmIdx[lid], idxI32, valTmp, vecTy, 0U,
                                                    sv.lanes)) {
                            return false;
                        }
                        localSet(m_localWasmIdx[lid]);
                        return true;
                    }
                }
                const uint32_t addrTmp = allocLocal(ptrValType());
                const uint32_t vecTmp = allocLocal(kValV128);
                if (!emitAddr(base)) {
                    return false;
                }
                localSet(addrTmp);
                uint32_t idxI32 = 0U;
                if (!emitSimdLaneBoundsCheck(idxNode, sv.lanes, idxI32)) {
                    return false;
                }
                const uint32_t valTmp = allocLocal(wasmValType(sv.elem));
                if (!emitExpr(rhs, true)) {
                    return false;
                }
                localSet(valTmp);
                localGet(addrTmp);
                localGet(addrTmp);
                opSimdMem(0x00U, 4U, 0U);
                localSet(vecTmp);
                if (!emitSimdReplaceDynamic(m_ast.spans[st], vecTmp, idxI32, valTmp, vecTy, 0U, sv.lanes)) {
                    return false;
                }
                opSimdMem(0x0BU, 4U, 0U);
                return true;
            }
            if (m_ast.kinds[lhs] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[lhs] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[lhs];
                if (m_localWasmIdx.contains(lid) && !m_localIsPtrParam[lid]) {
                    if (!emitExpr(rhs, true)) {
                        return false;
                    }
                    localSet(m_localWasmIdx[lid]);
                    return true;
                }
            }
            if (isAggregate(lhsTy)) {
                const uint32_t dstTmp = allocLocal(ptrValType());
                const uint32_t srcTmp = allocLocal(ptrValType());
                if (!emitAddr(lhs)) {
                    return false;
                }
                localSet(dstTmp);
                if (!emitExpr(rhs, true)) {
                    return false;
                }
                localSet(srcTmp);
                emitMemcpyConst(dstTmp, srcTmp, memTypeSize(lhsTy));
                return true;
            }
            if (!emitAddr(lhs)) {
                return false;
            }
            if (!emitExpr(rhs, true)) {
                return false;
            }
            return emitStoreTyped(m_ast.spans[st], lhsTy, 0U);
        }
        case NodeKind::ReturnStmt: {
            const NodeId val = m_ast.a[st];
            if (val != kInvalidNode) {
                bool emittedTail = false;
                if (!tryEmitTailCall(val, emittedTail)) {
                    return false;
                }
                if (emittedTail) {
                    return true;
                }
            }
            if (m_hasSret) {
                if (val != kInvalidNode) {
                    const uint32_t srcTmp = allocLocal(ptrValType());
                    if (!emitExpr(val, true)) {
                        return false;
                    }
                    localSet(srcTmp);
                    emitMemcpyConst(0U, srcTmp, memTypeSize(m_curRetTy));
                }
                emitRestoreSp();
                op(0x0FU);
                return true;
            }
            if (val != kInvalidNode && !isUnitOrNever(m_curRetTy)) {
                if (!emitExpr(val, true, /*inTailPos=*/true)) {
                    return false;
                }
                if (m_frameBytes > 0U) {
                    localSet(m_retTmpLocal);
                    emitRestoreSp();
                    localGet(m_retTmpLocal);
                }
            } else {
                if (val != kInvalidNode) {
                    if (!emitExpr(val, false, /*inTailPos=*/true)) {
                        return false;
                    }
                }
                emitRestoreSp();
            }
            op(0x0FU); // return
            return true;
        }
        case NodeKind::BreakStmt: {
            if (m_loops.empty()) {
                fail(m_ast.spans[st], "break outside loop");
                return false;
            }
            const SymId lbl = m_ast.names[st];
            uint32_t targetDepth = m_loops.back().breakDepth;
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        targetDepth = it->breakDepth;
                        break;
                    }
                }
            }
            opUleb(0x0CU, m_blockDepth - targetDepth);
            return true;
        }
        case NodeKind::ContinueStmt: {
            if (m_loops.empty()) {
                fail(m_ast.spans[st], "continue outside loop");
                return false;
            }
            const SymId lbl = m_ast.names[st];
            uint32_t targetDepth = m_loops.back().continueDepth;
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        targetDepth = it->continueDepth;
                        break;
                    }
                }
            }
            opUleb(0x0CU, m_blockDepth - targetDepth);
            return true;
        }
        case NodeKind::ForStmt:
            return emitForStmt(st);
        case NodeKind::ExprStmt:
            return emitExpr(m_ast.a[st], wantValue, inTailPos);
        default:
            fail(m_ast.spans[st], std::string("unsupported statement in ") + targetTag());
            return false;
        }
    }

    bool emitInitLocal(uint32_t lid, NodeId init)
    {
        const TypeId ty = unwrapDistinct(m_sema.locals[lid].type);
        if (isAggregate(ty)) {
            const uint32_t dstTmp = allocLocal(ptrValType());
            const uint32_t srcTmp = allocLocal(ptrValType());
            localGet(m_fpLocal);
            if (m_localMemOff[lid] > 0U) {
                ptrConst(m_localMemOff[lid]);
                ptrAdd();
            }
            localSet(dstTmp);
            if (!emitExpr(init, true)) {
                return false;
            }
            localSet(srcTmp);
            emitMemcpyConst(dstTmp, srcTmp, memTypeSize(ty));
            return true;
        }
        if (auto it = m_localMemOff.find(lid); it != m_localMemOff.end()) {
            localGet(m_fpLocal);
            if (it->second > 0U) {
                ptrConst(it->second);
                ptrAdd();
            }
            if (!emitExpr(init, true)) {
                return false;
            }
            return emitStoreTyped(m_ast.spans[init], ty, 0U);
        }
        auto lit = m_localWasmIdx.find(lid);
        if (lit == m_localWasmIdx.end()) {
            fail(m_ast.spans[init], std::string("unsupported local type in ") + targetTag());
            return false;
        }
        if (!emitExpr(init, true)) {
            return false;
        }
        localSet(lit->second);
        return true;
    }

    bool emitForStmt(NodeId st)
    {
        const NodeId pat = m_ast.a[st];
        const NodeId iter = m_ast.b[st];
        const NodeId body = m_ast.c[st];
        if (iter == kInvalidNode || m_ast.kinds[iter] != NodeKind::RangeExpr) {
            fail(m_ast.spans[st], std::string(targetTag()) + " for loop requires a range expression");
            return false;
        }
        const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0U;
        const TypeId elemTy = unwrapDistinct(m_sema.nodeTypes[iter]);
        const uint8_t vt = wasmValType(elemTy);
        if (vt == 0U) {
            fail(m_ast.spans[st], std::string("unsupported for-loop range element type in ") + targetTag());
            return false;
        }
        const bool is64 = (vt == kValI64);
        const bool sgn = isSigned(elemTy);

        const uint32_t curLocal = allocLocal(vt);
        const uint32_t endLocal = allocLocal(vt);
        if (!emitExpr(m_ast.a[iter], true)) {
            return false;
        }
        localSet(curLocal);
        if (!emitExpr(m_ast.b[iter], true)) {
            return false;
        }
        localSet(endLocal);

        uint32_t loopLid = 0U;
        if (pat != kInvalidNode && m_ast.kinds[pat] != NodeKind::PatternWild) {
            if (m_ast.kinds[pat] != NodeKind::PatternPath || m_sema.nodeTargetKinds[pat] != TargetKind::Local) {
                fail(m_ast.spans[st], std::string("unsupported for-loop pattern in ") + targetTag());
                return false;
            }
            loopLid = m_sema.nodeTargets[pat];
        }

        // block $break
        op(0x02U);
        op(kBlockVoid);
        ++m_blockDepth;
        const uint32_t brkDepth = m_blockDepth;

        // loop $top
        op(0x03U);
        op(kBlockVoid);
        ++m_blockDepth;

        // Exit condition: cur >= end (or cur > end for ..=) -> br_if 1 ($break)
        localGet(curLocal);
        localGet(endLocal);
        if (is64) {
            op(inclusive ? (sgn ? 0x55U : 0x56U) : (sgn ? 0x59U : 0x5AU));
        } else {
            op(inclusive ? (sgn ? 0x4AU : 0x4BU) : (sgn ? 0x4EU : 0x4FU));
        }
        opUleb(0x0DU, 1U); // br_if $break

        if (loopLid != 0U) {
            if (auto mit = m_localMemOff.find(loopLid); mit != m_localMemOff.end()) {
                localGet(m_fpLocal);
                if (mit->second > 0U) {
                    ptrConst(mit->second);
                    ptrAdd();
                }
                localGet(curLocal);
                if (!emitStoreTyped(m_ast.spans[st], elemTy, 0U)) {
                    return false;
                }
            } else if (auto wit = m_localWasmIdx.find(loopLid); wit != m_localWasmIdx.end()) {
                localGet(curLocal);
                localSet(wit->second);
            } else {
                fail(m_ast.spans[st], std::string("unknown for-loop variable in ") + targetTag());
                return false;
            }
        }

        // block $cont (so continue still runs increment)
        op(0x02U);
        op(kBlockVoid);
        ++m_blockDepth;
        const uint32_t contDepth = m_blockDepth;

        m_loops.push_back(LoopDepthInfo{m_ast.names[st], brkDepth, contDepth});
        if (!emitExpr(body, false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();

        op(0x0BU); // end $cont
        --m_blockDepth;

        // If inclusive and cur == end, break before incrementing to avoid wraparound.
        if (inclusive) {
            localGet(curLocal);
            localGet(endLocal);
            op(is64 ? 0x51U : 0x46U);
            opUleb(0x0DU, 1U);
        }

        localGet(curLocal);
        if (is64) {
            i64Const(1);
            op(0x7CU); // i64.add
        } else {
            i32Const(1);
            op(0x6AU); // i32.add
        }
        localSet(curLocal);
        opUleb(0x0CU, 0U); // br $top

        op(0x0BU); // end $top
        --m_blockDepth;
        op(0x0BU); // end $break
        --m_blockDepth;
        return true;
    }

    bool emitBlock(NodeId id, bool wantValue, bool inTailPos = false)
    {
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (!emitStmt(st, wantValue && isLast, inTailPos && isLast)) {
                return false;
            }
        }
        return true;
    }

    bool emitExpr(NodeId id, bool wantValue, bool inTailPos = false)
    {
        if (id == kInvalidNode) {
            return true;
        }
        const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
        const bool producesValue = !isUnitOrNever(ty);

        switch (m_ast.kinds[id]) {
        case NodeKind::Block:
            return emitBlock(id, wantValue, inTailPos);
        case NodeKind::IfExpr:
            return emitIf(id, ty, wantValue, inTailPos);
        case NodeKind::LoopExpr:
            return emitLoop(id);
        case NodeKind::MoveExpr:
            return emitExpr(m_ast.a[id], wantValue, inTailPos);
        default:
            break;
        }

        if (inTailPos && m_ast.kinds[id] == NodeKind::CallExpr) {
            bool emittedTail = false;
            if (!tryEmitTailCall(id, emittedTail)) {
                return false;
            }
            if (emittedTail) {
                return true;
            }
        }

        bool ok = false;
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr:
            ok = emitLiteral(id, ty);
            break;
        case NodeKind::IdentExpr:
            ok = emitIdent(id, ty);
            break;
        case NodeKind::UnaryExpr:
            ok = emitUnary(id, ty);
            break;
        case NodeKind::BinaryExpr:
            ok = emitBinary(id, ty);
            break;
        case NodeKind::CallExpr:
            ok = emitCall(id, ty);
            if (ok && m_sema.types.kindOf(ty) == TypeKind::Never) {
                op(0x00U); // unreachable
            }
            break;
        case NodeKind::FieldExpr:
            ok = emitField(id, ty);
            break;
        case NodeKind::IndexExpr:
            ok = emitIndex(id, ty);
            break;
        case NodeKind::StructLitExpr:
            ok = emitStructLit(id, ty);
            break;
        case NodeKind::ArrayExpr:
            ok = emitArrayLit(id, ty);
            break;
        default:
            fail(m_ast.spans[id],
                 std::string("unsupported expression in ") + targetTag()
                     + " lowering: " + nodeKindName(m_ast.kinds[id]));
            return false;
        }

        if (!ok) {
            return false;
        }
        if (producesValue && !wantValue) {
            op(0x1AU); // drop
        }
        return true;
    }

    bool emitLiteral(NodeId id, TypeId ty)
    {
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        const std::string_view raw = m_strings.view(m_ast.names[id]);
        if (tk == TokenKind::KwTrue) {
            i32Const(1);
            return true;
        }
        if (tk == TokenKind::KwFalse) {
            i32Const(0);
            return true;
        }
        if (tk == TokenKind::IntLit) {
            const uint64_t val = parseU64Literal(raw);
            if (wasmValType(ty) == kValI64) {
                i64Const(static_cast<int64_t>(val));
            } else {
                i32Const(static_cast<int32_t>(static_cast<uint32_t>(val)));
            }
            return true;
        }
        if (tk == TokenKind::FloatLit) {
            const double dv = parseF64Literal(raw);
            if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                f32Const(static_cast<float>(dv));
            } else {
                f64Const(dv);
            }
            return true;
        }
        if (tk == TokenKind::StringLit) {
            fail(m_ast.spans[id], std::string("string literals are not supported in ") + targetTag());
            return false;
        }
        fail(m_ast.spans[id], std::string("unsupported literal in ") + targetTag());
        return false;
    }

    bool emitIdent(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        if (tk == TargetKind::Local) {
            if (isAggregate(ty)) {
                return emitAddr(id);
            }
            if (m_localMemOff.contains(target)) {
                if (!emitAddr(id)) {
                    return false;
                }
                return emitLoadTyped(m_ast.spans[id], ty, 0U);
            }
            if (auto it = m_localWasmIdx.find(target); it != m_localWasmIdx.end()) {
                localGet(it->second);
                if (m_localIsPtrParam[target]) {
                    return emitLoadTyped(m_ast.spans[id], ty, 0U);
                }
                return true;
            }
            fail(m_ast.spans[id], std::string("unknown local in ") + targetTag());
            return false;
        }
        if (tk == TargetKind::Const) {
            const auto& ci = m_sema.consts[target];
            if (ci.foldedValue.kind == ConstValue::Kind::Bool) {
                i32Const(ci.foldedValue.boolVal ? 1 : 0);
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Signed) {
                if (wasmValType(ty) == kValI64) {
                    i64Const(ci.foldedValue.signedVal);
                } else {
                    i32Const(static_cast<int32_t>(ci.foldedValue.signedVal));
                }
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Unsigned) {
                if (wasmValType(ty) == kValI64) {
                    i64Const(static_cast<int64_t>(ci.foldedValue.unsignedVal));
                } else {
                    i32Const(static_cast<int32_t>(static_cast<uint32_t>(ci.foldedValue.unsignedVal)));
                }
                return true;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Float) {
                if (m_sema.types.kindOf(ty) == TypeKind::F32) {
                    f32Const(static_cast<float>(ci.foldedValue.floatVal));
                } else {
                    f64Const(ci.foldedValue.floatVal);
                }
                return true;
            }
        }
        if (tk == TargetKind::ConstParam) {
            if (wasmValType(ty) == kValI64) {
                i64Const(static_cast<int64_t>(m_sema.constParamValues[target]));
            } else {
                i32Const(static_cast<int32_t>(m_sema.constParamValues[target]));
            }
            return true;
        }
        fail(m_ast.spans[id], std::string("unsupported identifier in ") + targetTag());
        return false;
    }

    bool emitUnary(NodeId id, TypeId ty)
    {
        const auto opKind = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId inner = m_ast.a[id];
        if (opKind == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
            && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && isSigned(ty)) {
            const uint64_t mag = parseU64Literal(m_strings.view(m_ast.names[inner]));
            const int64_t negVal = static_cast<int64_t>(0ULL - mag);
            if (wasmValType(ty) == kValI64) {
                i64Const(negVal);
            } else {
                i32Const(static_cast<int32_t>(negVal));
            }
            return true;
        }
        if (opKind == TokenKind::Minus) {
            if (isSimd128(ty)) {
                return emitSimdUnary(id, opKind, ty, inner);
            }
            if (isFloat(ty)) {
                if (!emitExpr(inner, true)) {
                    return false;
                }
                op(m_sema.types.kindOf(ty) == TypeKind::F32 ? 0x8CU : 0x9AU);
                return true;
            }
            if (wasmValType(ty) == kValI64) {
                if (!emitExpr(inner, true)) {
                    return false;
                }
                const uint32_t vLoc = allocLocal(kValI64);
                localTee(vLoc);
                if (isSigned(ty)) {
                    i64Const(std::numeric_limits<int64_t>::min());
                    op(0x51U); // i64.eq
                    op(0x04U); // if void
                    op(kBlockVoid);
                    op(0x00U); // unreachable
                    op(0x0BU); // end
                } else {
                    op(0x1AU); // drop
                }
                i64Const(0);
                localGet(vLoc);
                op(0x7DU); // i64.sub
            } else {
                if (!emitExpr(inner, true)) {
                    return false;
                }
                const uint32_t vLoc = allocLocal(kValI32);
                localTee(vLoc);
                if (isSigned(ty)) {
                    const TypeKind dk = m_sema.types.kindOf(unwrapDistinct(ty));
                    int32_t minVal = std::numeric_limits<int32_t>::min();
                    if (dk == TypeKind::I8) {
                        minVal = -128;
                    } else if (dk == TypeKind::I16) {
                        minVal = -32768;
                    }
                    i32Const(minVal);
                    op(0x46U); // i32.eq
                    op(0x04U); // if void
                    op(kBlockVoid);
                    op(0x00U); // unreachable
                    op(0x0BU); // end
                } else {
                    op(0x1AU); // drop
                }
                i32Const(0);
                localGet(vLoc);
                op(0x6BU); // i32.sub
                emitNarrowScalar(ty);
            }
            return true;
        }
        if (opKind == TokenKind::Bang) {
            if (!emitExpr(inner, true)) {
                return false;
            }
            op(0x45U); // i32.eqz
            return true;
        }
        if (opKind == TokenKind::Tilde) {
            if (isSimd128(ty)) {
                return emitSimdUnary(id, opKind, ty, inner);
            }
            if (!emitExpr(inner, true)) {
                return false;
            }
            if (wasmValType(ty) == kValI64) {
                i64Const(-1);
                op(0x85U); // i64.xor
            } else {
                i32Const(-1);
                op(0x73U); // i32.xor
                emitNarrowScalar(ty);
            }
            return true;
        }
        fail(m_ast.spans[id], std::string("unsupported unary operator in ") + targetTag());
        return false;
    }

    bool emitBinary(NodeId id, TypeId ty)
    {
        const auto opKind = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId lt = unwrapDistinct(m_sema.nodeTypes[lhs]);
        const TypeId rt = unwrapDistinct(m_sema.nodeTypes[rhs]);

        if (opKind == TokenKind::KwAnd || opKind == TokenKind::KwOr) {
            if (!emitExpr(lhs, true)) {
                return false;
            }
            op(0x04U); // if (result i32)
            op(kValI32);
            ++m_blockDepth;
            if (opKind == TokenKind::KwAnd) {
                if (!emitExpr(rhs, true)) {
                    return false;
                }
                op(0x05U); // else
                i32Const(0);
            } else {
                i32Const(1);
                op(0x05U); // else
                if (!emitExpr(rhs, true)) {
                    return false;
                }
            }
            op(0x0BU); // end
            --m_blockDepth;
            return true;
        }

        if (isSimd128(lt) || isSimd128(rt)) {
            return emitSimdBinary(id, opKind, lt, rt, lhs, rhs);
        }

        if (!emitExpr(lhs, true) || !emitExpr(rhs, true)) {
            return false;
        }

        const uint8_t lvt = wasmValType(lt);
        const uint8_t rvt = wasmValType(rt);
        const bool sgn = isSigned(lt);

        if (lvt == kValF32) {
            switch (opKind) {
            case TokenKind::Plus:
                op(0x92U);
                return true;
            case TokenKind::Minus:
                op(0x93U);
                return true;
            case TokenKind::Star:
                op(0x94U);
                return true;
            case TokenKind::Slash:
                op(0x95U);
                return true;
            case TokenKind::EqEq:
                op(0x5BU);
                return true;
            case TokenKind::BangEq:
                op(0x5CU);
                return true;
            case TokenKind::Lt:
                op(0x5DU);
                return true;
            case TokenKind::Gt:
                op(0x5EU);
                return true;
            case TokenKind::LtEq:
                op(0x5FU);
                return true;
            case TokenKind::GtEq:
                op(0x60U);
                return true;
            default:
                fail(m_ast.spans[id], std::string("unsupported f32 operator in ") + targetTag());
                return false;
            }
        }
        if (lvt == kValF64) {
            switch (opKind) {
            case TokenKind::Plus:
                op(0xA0U);
                return true;
            case TokenKind::Minus:
                op(0xA1U);
                return true;
            case TokenKind::Star:
                op(0xA2U);
                return true;
            case TokenKind::Slash:
                op(0xA3U);
                return true;
            case TokenKind::EqEq:
                op(0x61U);
                return true;
            case TokenKind::BangEq:
                op(0x62U);
                return true;
            case TokenKind::Lt:
                op(0x63U);
                return true;
            case TokenKind::Gt:
                op(0x64U);
                return true;
            case TokenKind::LtEq:
                op(0x65U);
                return true;
            case TokenKind::GtEq:
                op(0x66U);
                return true;
            default:
                fail(m_ast.spans[id], std::string("unsupported f64 operator in ") + targetTag());
                return false;
            }
        }
        if (lvt == kValI64) {
            if (opKind == TokenKind::Plus || opKind == TokenKind::Minus || opKind == TokenKind::Star) {
                const uint32_t bLoc = allocLocal(kValI64);
                const uint32_t aLoc = allocLocal(kValI64);
                const uint32_t rLoc = allocLocal(kValI64);
                localSet(bLoc);
                localSet(aLoc);
                if (opKind == TokenKind::Plus) {
                    localGet(aLoc);
                    localGet(bLoc);
                    op(0x7CU); // i64.add
                    localTee(rLoc);
                    if (sgn) {
                        localGet(aLoc);
                        op(0x85U); // a ^ r
                        localGet(rLoc);
                        localGet(bLoc);
                        op(0x85U); // r ^ b
                        op(0x83U); // &
                        i64Const(0);
                        op(0x53U); // i64.lt_s
                    } else {
                        localGet(aLoc);
                        op(0x54U); // i64.lt_u (r < a)
                    }
                    op(0x04U);
                    op(kBlockVoid);
                    op(0x00U); // unreachable
                    op(0x0BU);
                    localGet(rLoc);
                    return true;
                }
                if (opKind == TokenKind::Minus) {
                    if (!sgn) {
                        localGet(aLoc);
                        localGet(bLoc);
                        op(0x54U); // i64.lt_u (a < b)
                        op(0x04U);
                        op(kBlockVoid);
                        op(0x00U);
                        op(0x0BU);
                        localGet(aLoc);
                        localGet(bLoc);
                        op(0x7DU); // i64.sub
                        return true;
                    }
                    localGet(aLoc);
                    localGet(bLoc);
                    op(0x7DU); // i64.sub
                    localTee(rLoc);
                    localGet(aLoc);
                    op(0x85U); // a ^ r
                    localGet(aLoc);
                    localGet(bLoc);
                    op(0x85U); // a ^ b
                    op(0x83U); // &
                    i64Const(0);
                    op(0x53U); // i64.lt_s
                    op(0x04U);
                    op(kBlockVoid);
                    op(0x00U);
                    op(0x0BU);
                    localGet(rLoc);
                    return true;
                }
                // Checked i64/u64 multiply.
                localGet(aLoc);
                localGet(bLoc);
                op(0x7EU); // i64.mul
                localSet(rLoc);
                localGet(aLoc);
                i64Const(0);
                op(0x52U); // a != 0
                op(0x04U);
                op(kBlockVoid);
                if (sgn) {
                    // Trap if (a == -1 && b == INT64_MIN)
                    localGet(aLoc);
                    i64Const(-1);
                    op(0x51U);
                    localGet(bLoc);
                    i64Const(std::numeric_limits<int64_t>::min());
                    op(0x51U);
                    op(0x71U); // i32.and
                    op(0x04U);
                    op(kBlockVoid);
                    op(0x00U);
                    op(0x0BU);
                }
                localGet(rLoc);
                localGet(aLoc);
                op(sgn ? 0x7FU : 0x80U); // div_s / div_u
                localGet(bLoc);
                op(0x52U); // != b
                op(0x04U);
                op(kBlockVoid);
                op(0x00U);
                op(0x0BU);
                op(0x0BU); // end if (a != 0)
                localGet(rLoc);
                return true;
            }
            switch (opKind) {
            case TokenKind::PlusPercent:
                op(0x7CU);
                return true;
            case TokenKind::MinusPercent:
                op(0x7DU);
                return true;
            case TokenKind::StarPercent:
                op(0x7EU);
                return true;
            case TokenKind::Slash:
                op(sgn ? 0x7FU : 0x80U);
                return true;
            case TokenKind::Percent:
                op(sgn ? 0x81U : 0x82U);
                return true;
            case TokenKind::Amp:
                op(0x83U);
                return true;
            case TokenKind::Pipe:
                op(0x84U);
                return true;
            case TokenKind::Caret:
                op(0x85U);
                return true;
            case TokenKind::Shl:
                if (rvt == kValI32) {
                    op(0xADU); // i64.extend_i32_u
                }
                op(0x86U);
                return true;
            case TokenKind::Shr:
                if (rvt == kValI32) {
                    op(0xADU); // i64.extend_i32_u
                }
                op(sgn ? 0x87U : 0x88U);
                return true;
            case TokenKind::EqEq:
                op(0x51U);
                return true;
            case TokenKind::BangEq:
                op(0x52U);
                return true;
            case TokenKind::Lt:
                op(sgn ? 0x53U : 0x54U);
                return true;
            case TokenKind::Gt:
                op(sgn ? 0x55U : 0x56U);
                return true;
            case TokenKind::LtEq:
                op(sgn ? 0x57U : 0x58U);
                return true;
            case TokenKind::GtEq:
                op(sgn ? 0x59U : 0x5AU);
                return true;
            default:
                fail(m_ast.spans[id], std::string("unsupported i64 operator in ") + targetTag());
                return false;
            }
        }
        if (lvt == kValI32) {
            if (opKind == TokenKind::Plus || opKind == TokenKind::Minus || opKind == TokenKind::Star) {
                const uint32_t bLoc = allocLocal(kValI32);
                const uint32_t aLoc = allocLocal(kValI32);
                const uint32_t r64 = allocLocal(kValI64);
                localSet(bLoc);
                localSet(aLoc);
                localGet(aLoc);
                op(sgn ? 0xACU : 0xADU); // i64.extend_i32_s / _u
                localGet(bLoc);
                op(sgn ? 0xACU : 0xADU);
                if (opKind == TokenKind::Plus) {
                    op(0x7CU); // i64.add
                } else if (opKind == TokenKind::Minus) {
                    op(0x7DU); // i64.sub
                } else {
                    op(0x7EU); // i64.mul
                }
                localTee(r64);
                const TypeKind ltk = m_sema.types.kindOf(lt);
                if (sgn) {
                    int64_t lo = std::numeric_limits<int32_t>::min();
                    int64_t hi = std::numeric_limits<int32_t>::max();
                    if (ltk == TypeKind::I8) {
                        lo = -128;
                        hi = 127;
                    } else if (ltk == TypeKind::I16) {
                        lo = -32768;
                        hi = 32767;
                    }
                    i64Const(lo);
                    op(0x53U); // i64.lt_s
                    localGet(r64);
                    i64Const(hi);
                    op(0x55U); // i64.gt_s
                    op(0x72U); // i32.or
                } else {
                    uint64_t hi = 0xFFFFFFFFULL;
                    if (ltk == TypeKind::U8) {
                        hi = 0xFFULL;
                    } else if (ltk == TypeKind::U16) {
                        hi = 0xFFFFULL;
                    }
                    i64Const(static_cast<int64_t>(hi));
                    op(0x56U); // i64.gt_u (catches both negative underflow & overflow)
                }
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
                localGet(r64);
                op(0xA7U); // i32.wrap_i64
                return true;
            }
            bool isCmp = false;
            switch (opKind) {
            case TokenKind::PlusPercent:
                op(0x6AU);
                break;
            case TokenKind::MinusPercent:
                op(0x6BU);
                break;
            case TokenKind::StarPercent:
                op(0x6CU);
                break;
            case TokenKind::Slash:
                op(sgn ? 0x6DU : 0x6EU);
                if (sgn) {
                    const TypeKind ltk = m_sema.types.kindOf(lt);
                    if (ltk == TypeKind::I8 || ltk == TypeKind::I16) {
                        const uint32_t qLoc = allocLocal(kValI32);
                        localTee(qLoc);
                        i32Const(ltk == TypeKind::I8 ? 127 : 32767);
                        op(0x4AU); // i32.gt_s
                        op(0x04U); // if void
                        op(kBlockVoid);
                        op(0x00U); // unreachable
                        op(0x0BU); // end
                        localGet(qLoc);
                    }
                }
                break;
            case TokenKind::Percent:
                op(sgn ? 0x6FU : 0x70U);
                break;
            case TokenKind::Amp:
                op(0x71U);
                break;
            case TokenKind::Pipe:
                op(0x72U);
                break;
            case TokenKind::Caret:
                op(0x73U);
                break;
            case TokenKind::Shl:
            case TokenKind::Shr: {
                if (rvt == kValI64) {
                    op(0xA7U); // i32.wrap_i64
                }
                const TypeKind ltk = m_sema.types.kindOf(lt);
                if (ltk == TypeKind::I8 || ltk == TypeKind::U8) {
                    i32Const(7);
                    op(0x71U); // i32.and
                } else if (ltk == TypeKind::I16 || ltk == TypeKind::U16) {
                    i32Const(15);
                    op(0x71U); // i32.and
                }
                op(opKind == TokenKind::Shl ? 0x74U : (sgn ? 0x75U : 0x76U));
                break;
            }
            case TokenKind::EqEq:
                op(0x46U);
                isCmp = true;
                break;
            case TokenKind::BangEq:
                op(0x47U);
                isCmp = true;
                break;
            case TokenKind::Lt:
                op(sgn ? 0x48U : 0x49U);
                isCmp = true;
                break;
            case TokenKind::Gt:
                op(sgn ? 0x4AU : 0x4BU);
                isCmp = true;
                break;
            case TokenKind::LtEq:
                op(sgn ? 0x4CU : 0x4DU);
                isCmp = true;
                break;
            case TokenKind::GtEq:
                op(sgn ? 0x4EU : 0x4FU);
                isCmp = true;
                break;
            default:
                fail(m_ast.spans[id], std::string("unsupported i32 operator in ") + targetTag());
                return false;
            }
            if (!isCmp) {
                emitNarrowScalar(ty);
            }
            return true;
        }
        fail(m_ast.spans[id], std::string("unsupported binary operand type in ") + targetTag());
        return false;
    }

    bool emitIf(NodeId id, TypeId ty, bool wantValue, bool inTailPos = false)
    {
        if (!emitExpr(m_ast.a[id], true)) {
            return false;
        }
        const bool hasElse = (m_ast.c[id] != kInvalidNode);
        const bool hasVal = wantValue && hasElse && !isUnitOrNever(ty);
        const bool branchTail = inTailPos && (hasElse || isUnitOrNever(m_curRetTy));
        uint8_t bt = kBlockVoid;
        if (hasVal) {
            bt = isAggregate(ty) ? ptrValType() : wasmValType(ty);
        }

        op(0x04U); // if
        op(bt);
        ++m_blockDepth;
        if (!emitExpr(m_ast.b[id], hasVal, branchTail)) {
            return false;
        }
        if (hasElse) {
            op(0x05U); // else
            if (!emitExpr(m_ast.c[id], hasVal, branchTail)) {
                return false;
            }
        }
        op(0x0BU); // end
        --m_blockDepth;
        if (m_sema.types.kindOf(ty) == TypeKind::Never) {
            op(0x00U); // unreachable (satisfies value-position Never typing)
        }
        return true;
    }

    bool emitLoop(NodeId id)
    {
        op(0x02U); // block $break
        op(kBlockVoid);
        ++m_blockDepth;
        const uint32_t brkDepth = m_blockDepth;

        op(0x03U); // loop $top
        op(kBlockVoid);
        ++m_blockDepth;
        const uint32_t contDepth = m_blockDepth;

        m_loops.push_back(LoopDepthInfo{m_ast.names[id], brkDepth, contDepth});
        if (!emitExpr(m_ast.a[id], false)) {
            m_loops.pop_back();
            return false;
        }
        m_loops.pop_back();

        opUleb(0x0CU, 0U); // br $top
        op(0x0BU); // end $top
        --m_blockDepth;
        op(0x0BU); // end $break
        --m_blockDepth;
        if (m_sema.types.kindOf(unwrapDistinct(m_sema.nodeTypes[id])) == TypeKind::Never) {
            op(0x00U); // unreachable (satisfies value-position Never typing)
        }
        return true;
    }

    bool emitCall(NodeId id, TypeId ty)
    {
        if (m_curFnIsTailCall && m_sema.tailCallNodes.contains(id)) {
            fail(m_ast.spans[id],
                 std::string("'@tailcall' recursive call cannot emit Wasm return_call in ") + targetTag());
            return false;
        }
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];

        if (tk == TargetKind::BuiltinAssert) {
            if (argCount < 1U) {
                return true;
            }
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            op(0x45U); // i32.eqz
            op(0x04U); // if void
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU); // end
            return true;
        }

        if (tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc || tk == TargetKind::BuiltinCastSat
            || tk == TargetKind::BuiltinBitcast) {
            if (argCount != 1U) {
                fail(m_ast.spans[id], "cast expects 1 argument");
                return false;
            }
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[argExpr]);
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            const uint8_t svt = wasmValType(srcTy);
            const uint8_t dvt = wasmValType(ty);
            if (tk == TargetKind::BuiltinBitcast) {
                if (svt == kValF32 && dvt == kValI32) {
                    op(0xBCU);
                } else if (svt == kValF64 && dvt == kValI64) {
                    op(0xBDU);
                } else if (svt == kValI32 && dvt == kValF32) {
                    op(0xBEU);
                } else if (svt == kValI64 && dvt == kValF64) {
                    op(0xBFU);
                } else if (svt == kValI32 && dvt == kValI32) {
                    emitNarrowScalar(ty);
                }
                return true;
            }
            if (tk == TargetKind::BuiltinCastSat) {
                const TypeKind dtk = m_sema.types.kindOf(ty);
                const bool dstSigned = isSigned(ty);
                const bool srcSigned = isSigned(srcTy);
                if (svt == kValF32 || svt == kValF64) {
                    const bool isF64 = (svt == kValF64);
                    if (dvt == kValI64) {
                        op(0xFCU);
                        writeUleb128(m_code, isF64 ? (dstSigned ? 6U : 7U) : (dstSigned ? 4U : 5U));
                        return true;
                    }
                    op(0xFCU);
                    writeUleb128(m_code, isF64 ? (dstSigned ? 2U : 3U) : (dstSigned ? 0U : 1U));
                    if (dtk == TypeKind::I8 || dtk == TypeKind::I16) {
                        const int32_t lo = (dtk == TypeKind::I8) ? -128 : -32768;
                        const int32_t hi = (dtk == TypeKind::I8) ? 127 : 32767;
                        const uint32_t vLoc = allocLocal(kValI32);
                        localTee(vLoc);
                        i32Const(lo);
                        op(0x48U); // i32.lt_s
                        op(0x04U);
                        op(kValI32);
                        i32Const(lo);
                        op(0x05U);
                        localGet(vLoc);
                        i32Const(hi);
                        op(0x4AU); // i32.gt_s
                        op(0x04U);
                        op(kValI32);
                        i32Const(hi);
                        op(0x05U);
                        localGet(vLoc);
                        op(0x0BU);
                        op(0x0BU);
                    } else if (dtk == TypeKind::U8 || dtk == TypeKind::U16) {
                        const int32_t hi = (dtk == TypeKind::U8) ? 255 : 65535;
                        const uint32_t vLoc = allocLocal(kValI32);
                        localTee(vLoc);
                        i32Const(hi);
                        op(0x4BU); // i32.gt_u
                        op(0x04U);
                        op(kValI32);
                        i32Const(hi);
                        op(0x05U);
                        localGet(vLoc);
                        op(0x0BU);
                    }
                    return true;
                }
                // Integer-to-integer saturating cast.
                if (svt == kValI32) {
                    op(srcSigned ? 0xACU : 0xADU); // widen to i64
                }
                const uint32_t v64 = allocLocal(kValI64);
                localSet(v64);
                if (dvt == kValI64) {
                    if (srcSigned && !dstSigned) {
                        localGet(v64);
                        i64Const(0);
                        op(0x53U); // lt_s
                        op(0x04U);
                        op(kValI64);
                        i64Const(0);
                        op(0x05U);
                        localGet(v64);
                        op(0x0BU);
                    } else if (!srcSigned && dstSigned) {
                        localGet(v64);
                        i64Const(std::numeric_limits<int64_t>::max());
                        op(0x56U); // gt_u
                        op(0x04U);
                        op(kValI64);
                        i64Const(std::numeric_limits<int64_t>::max());
                        op(0x05U);
                        localGet(v64);
                        op(0x0BU);
                    } else {
                        localGet(v64);
                    }
                    return true;
                }
                // Destination fits in i32 (i8/u8/i16/u16/i32/u32/isize/usize).
                if (dstSigned) {
                    int64_t lo = std::numeric_limits<int32_t>::min();
                    int64_t hi = std::numeric_limits<int32_t>::max();
                    if (dtk == TypeKind::I8) {
                        lo = -128;
                        hi = 127;
                    } else if (dtk == TypeKind::I16) {
                        lo = -32768;
                        hi = 32767;
                    }
                    if (!srcSigned) {
                        localGet(v64);
                        i64Const(hi);
                        op(0x56U); // gt_u
                        op(0x04U);
                        op(kValI32);
                        i32Const(static_cast<int32_t>(hi));
                        op(0x05U);
                        localGet(v64);
                        op(0xA7U);
                        op(0x0BU);
                    } else {
                        localGet(v64);
                        i64Const(lo);
                        op(0x53U); // lt_s
                        op(0x04U);
                        op(kValI32);
                        i32Const(static_cast<int32_t>(lo));
                        op(0x05U);
                        localGet(v64);
                        i64Const(hi);
                        op(0x55U); // gt_s
                        op(0x04U);
                        op(kValI32);
                        i32Const(static_cast<int32_t>(hi));
                        op(0x05U);
                        localGet(v64);
                        op(0xA7U);
                        op(0x0BU);
                        op(0x0BU);
                    }
                    return true;
                }
                uint64_t hi = 0xFFFFFFFFULL;
                if (dtk == TypeKind::U8) {
                    hi = 0xFFULL;
                } else if (dtk == TypeKind::U16) {
                    hi = 0xFFFFULL;
                }
                if (srcSigned) {
                    localGet(v64);
                    i64Const(0);
                    op(0x53U); // lt_s
                    op(0x04U);
                    op(kValI32);
                    i32Const(0);
                    op(0x05U);
                    localGet(v64);
                    i64Const(static_cast<int64_t>(hi));
                    op(0x56U); // gt_u
                    op(0x04U);
                    op(kValI32);
                    i32Const(static_cast<int32_t>(static_cast<uint32_t>(hi)));
                    op(0x05U);
                    localGet(v64);
                    op(0xA7U);
                    op(0x0BU);
                    op(0x0BU);
                } else {
                    localGet(v64);
                    i64Const(static_cast<int64_t>(hi));
                    op(0x56U); // gt_u
                    op(0x04U);
                    op(kValI32);
                    i32Const(static_cast<int32_t>(static_cast<uint32_t>(hi)));
                    op(0x05U);
                    localGet(v64);
                    op(0xA7U);
                    op(0x0BU);
                }
                return true;
            }
            if (svt == kValI32 && dvt == kValI64) {
                const TypeKind srcKind = m_sema.types.kindOf(srcTy);
                if (srcKind == TypeKind::I8) {
                    op(0xADU); // i64.extend_i32_u
                    op(0xC2U); // i64.extend8_s (Wasm 2.0 sign-extension)
                } else if (srcKind == TypeKind::I16) {
                    op(0xADU); // i64.extend_i32_u
                    op(0xC3U); // i64.extend16_s (Wasm 2.0 sign-extension)
                } else if (isSigned(srcTy)) {
                    op(0xACU); // i64.extend_i32_s
                } else {
                    op(0xADU); // i64.extend_i32_u
                }
            } else if (svt == kValI64 && dvt == kValI32) {
                op(0xA7U);
                emitNarrowScalar(ty);
            } else if (svt == kValI32 && dvt == kValF32) {
                op(isSigned(srcTy) ? 0xB2U : 0xB3U);
            } else if (svt == kValI64 && dvt == kValF32) {
                op(isSigned(srcTy) ? 0xB4U : 0xB5U);
            } else if (svt == kValI32 && dvt == kValF64) {
                op(isSigned(srcTy) ? 0xB7U : 0xB8U);
            } else if (svt == kValI64 && dvt == kValF64) {
                op(isSigned(srcTy) ? 0xB9U : 0xBAU);
            } else if (svt == kValF32 && dvt == kValF64) {
                op(0xBBU);
            } else if (svt == kValF64 && dvt == kValF32) {
                op(0xB6U);
            } else if (svt == kValF32 && dvt == kValI32) {
                op(isSigned(ty) ? 0xA8U : 0xA9U);
                emitNarrowScalar(ty);
            } else if (svt == kValF64 && dvt == kValI32) {
                op(isSigned(ty) ? 0xAAU : 0xABU);
                emitNarrowScalar(ty);
            } else if (svt == kValF32 && dvt == kValI64) {
                op(isSigned(ty) ? 0xAEU : 0xAFU);
            } else if (svt == kValF64 && dvt == kValI64) {
                op(isSigned(ty) ? 0xB0U : 0xB1U);
            } else if (svt == kValI32 && dvt == kValI32) {
                emitNarrowScalar(ty);
            }
            return true;
        }

        if (tk == TargetKind::FloatSqrt || tk == TargetKind::FloatMin || tk == TargetKind::FloatMax
            || tk == TargetKind::FloatFma) {
            const bool isF64 = (m_sema.types.kindOf(ty) == TypeKind::F64);
            if (tk == TargetKind::FloatSqrt && argCount == 1U) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                    return false;
                }
                op(isF64 ? 0x9FU : 0x91U); // f64.sqrt / f32.sqrt
                return true;
            }
            if ((tk == TargetKind::FloatMin || tk == TargetKind::FloatMax) && argCount == 2U) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                    || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                    return false;
                }
                if (tk == TargetKind::FloatMin) {
                    op(isF64 ? 0xA4U : 0x96U);
                } else {
                    op(isF64 ? 0xA5U : 0x97U);
                }
                return true;
            }
            if (tk == TargetKind::FloatFma && argCount == 3U) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                    || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                    return false;
                }
                op(isF64 ? 0xA2U : 0x94U); // mul
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                    return false;
                }
                op(isF64 ? 0xA0U : 0x92U); // add
                return true;
            }
        }

        if (tk == TargetKind::SimdNew || tk == TargetKind::SimdSplat || tk == TargetKind::SimdLoad
            || tk == TargetKind::SimdStore || tk == TargetKind::SimdMin || tk == TargetKind::SimdMax
            || tk == TargetKind::SimdAbs || tk == TargetKind::SimdDot || tk == TargetKind::SimdFma
            || tk == TargetKind::SimdSum || tk == TargetKind::SimdBitmask || tk == TargetKind::SimdSelect) {
            return emitSimdCall(id, ty);
        }

        if (tk == TargetKind::Fn && target < m_sema.fns.size()
            && m_wasmFnIndex[target] != std::numeric_limits<uint32_t>::max()) {
            const auto& callee = m_sema.fns[target];
            const bool calleeSret = m_fnHasSret[target];
            uint32_t sretSlotOff = 0U;
            if (calleeSret) {
                sretSlotOff = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (sretSlotOff > 0U) {
                    ptrConst(sretSlotOff);
                    ptrAdd();
                }
            }
            for (uint32_t i = 0; i < argCount; ++i) {
                const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
                const bool byPtr = (i < callee.params.size())
                    && (callee.params[i].mode == ParamMode::Inout || isAggregate(callee.params[i].type));
                if (byPtr) {
                    if (!emitAddr(argExpr)) {
                        return false;
                    }
                } else {
                    if (!emitExpr(argExpr, true)) {
                        return false;
                    }
                }
            }
            opUleb(0x10U, m_wasmFnIndex[target]); // call
            if (calleeSret) {
                localGet(m_fpLocal);
                if (sretSlotOff > 0U) {
                    ptrConst(sretSlotOff);
                    ptrAdd();
                }
            }
            return true;
        }

        fail(m_ast.spans[id], std::string("unsupported call target in ") + targetTag());
        return false;
    }

    bool emitField(NodeId id, TypeId ty)
    {
        if (m_sema.nodeTargetKinds[id] == TargetKind::SimdLane) {
            const NodeId base = m_ast.a[id];
            const TypeId vecTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (!isSimd128(vecTy)) {
                fail(m_ast.spans[id], std::string("unsupported SIMD lane type in ") + targetTag());
                return false;
            }
            if (!emitExpr(base, true)) {
                return false;
            }
            return emitSimdExtractLane(m_ast.spans[id], vecTy, static_cast<uint8_t>(m_sema.nodeTargets[id]));
        }
        if (!emitAddr(id)) {
            return false;
        }
        if (!isAggregate(ty)) {
            return emitLoadTyped(m_ast.spans[id], ty, 0U);
        }
        return true;
    }

    bool emitIndex(NodeId id, TypeId ty)
    {
        const NodeId base = m_ast.a[id];
        const NodeId idxNode = m_ast.b[id];
        const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
        if (isSimd128(baseTy)) {
            const auto& sv = m_sema.types.simdVecInfo(baseTy);
            const uint32_t vecLocal = allocLocal(kValV128);
            if (!emitExpr(base, true)) {
                return false;
            }
            localSet(vecLocal);
            uint32_t idxI32 = 0U;
            if (!emitSimdLaneBoundsCheck(idxNode, sv.lanes, idxI32)) {
                return false;
            }
            return emitSimdExtractDynamic(m_ast.spans[id], vecLocal, idxI32, baseTy, 0U, sv.lanes);
        }
        if (!emitAddr(id)) {
            return false;
        }
        if (!isAggregate(ty)) {
            return emitLoadTyped(m_ast.spans[id], ty, 0U);
        }
        return true;
    }

    bool emitStructLit(NodeId id, TypeId ty)
    {
        if (m_sema.types.kindOf(ty) != TypeKind::Struct) {
            fail(m_ast.spans[id], std::string("unsupported struct literal type in ") + targetTag());
            return false;
        }
        const uint32_t slotOff = m_exprMemOff[id];
        const uint32_t baseTmp = allocLocal(ptrValType());
        localGet(m_fpLocal);
        if (slotOff > 0U) {
            ptrConst(slotOff);
            ptrAdd();
        }
        localSet(baseTmp);
        emitMemzeroConst(baseTmp, memTypeSize(ty));

        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = computeStructLayout(ty);
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = m_ast.listPool[s + i];
            const SymId fname = m_ast.names[fi];
            const NodeId fval = m_ast.a[fi];
            for (size_t k = 0; k < si.fields.size() && k < sl.fieldOffsets.size(); ++k) {
                if (si.fields[k].name == fname) {
                    const uint32_t foff = sl.fieldOffsets[k];
                    if (isAggregate(si.fields[k].type)) {
                        const uint32_t dstTmp = allocLocal(ptrValType());
                        const uint32_t srcTmp = allocLocal(ptrValType());
                        localGet(baseTmp);
                        if (foff > 0U) {
                            ptrConst(foff);
                            ptrAdd();
                        }
                        localSet(dstTmp);
                        if (!emitExpr(fval, true)) {
                            return false;
                        }
                        localSet(srcTmp);
                        emitMemcpyConst(dstTmp, srcTmp, memTypeSize(si.fields[k].type));
                    } else {
                        localGet(baseTmp);
                        if (!emitExpr(fval, true)) {
                            return false;
                        }
                        if (!emitStoreTyped(m_ast.spans[fi], si.fields[k].type, foff)) {
                            return false;
                        }
                    }
                    break;
                }
            }
        }
        localGet(baseTmp);
        return true;
    }

    bool emitArrayLit(NodeId id, TypeId ty)
    {
        const auto& ai = m_sema.types.arrayInfo(ty);
        const uint32_t elemSz = memTypeSize(ai.elem);
        const uint32_t slotOff = m_exprMemOff[id];
        const uint32_t baseTmp = allocLocal(ptrValType());
        localGet(m_fpLocal);
        if (slotOff > 0U) {
            ptrConst(slotOff);
            ptrAdd();
        }
        localSet(baseTmp);

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId elemExpr = m_ast.listPool[s + i];
            const uint32_t off = i * elemSz;
            if (isAggregate(ai.elem)) {
                const uint32_t dstTmp = allocLocal(ptrValType());
                const uint32_t srcTmp = allocLocal(ptrValType());
                localGet(baseTmp);
                if (off > 0U) {
                    ptrConst(off);
                    ptrAdd();
                }
                localSet(dstTmp);
                if (!emitExpr(elemExpr, true)) {
                    return false;
                }
                localSet(srcTmp);
                emitMemcpyConst(dstTmp, srcTmp, elemSz);
            } else {
                localGet(baseTmp);
                if (!emitExpr(elemExpr, true)) {
                    return false;
                }
                if (!emitStoreTyped(m_ast.spans[elemExpr], ai.elem, off)) {
                    return false;
                }
            }
        }
        localGet(baseTmp);
        return true;
    }

    // ---- Wasm 3.0 tail call (return_call 0x12) helpers ----
    bool canEmitTailCall(NodeId callId, size_t& outCalleeIdx) const
    {
        if (m_hasSret) {
            return false;
        }
        if (m_sema.nodeTargetKinds[callId] != TargetKind::Fn) {
            return false;
        }
        const uint32_t target = m_sema.nodeTargets[callId];
        if (target >= m_sema.fns.size() || m_wasmFnIndex[target] == std::numeric_limits<uint32_t>::max()) {
            return false;
        }
        if (m_fnHasSret[target]) {
            return false;
        }
        const auto& callee = m_sema.fns[target];
        const bool callerVoid = isUnitOrNever(m_curRetTy);
        const bool calleeVoid = isUnitOrNever(callee.returnType);
        if (callerVoid != calleeVoid) {
            return false;
        }
        if (!callerVoid && wasmValType(m_curRetTy) != wasmValType(callee.returnType)) {
            return false;
        }
        // Refuse return_call when the caller holds a shadow-stack frame and a pointer parameter may reference it.
        if (m_frameBytes > 0U) {
            for (const auto& p : callee.params) {
                if (p.mode == ParamMode::Inout || isAggregate(p.type)) {
                    return false;
                }
            }
        }
        outCalleeIdx = target;
        return true;
    }

    bool tryEmitTailCall(NodeId exprId, bool& outEmitted)
    {
        outEmitted = false;
        NodeId cur = exprId;
        while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::MoveExpr) {
            cur = m_ast.a[cur];
        }
        if (cur == kInvalidNode || m_ast.kinds[cur] != NodeKind::CallExpr) {
            return true;
        }
        size_t calleeIdx = 0U;
        if (!canEmitTailCall(cur, calleeIdx)) {
            if (m_curFnIsTailCall && m_sema.tailCallNodes.contains(cur)) {
                const uint32_t tgt = m_sema.nodeTargets[cur];
                if (m_hasSret || (tgt < m_fnHasSret.size() && m_fnHasSret[tgt])) {
                    fail(m_ast.spans[cur],
                         std::string("'@tailcall' function returning an aggregate (hidden sret) cannot emit Wasm "
                                     "return_call in ")
                             + targetTag());
                } else if (m_frameBytes > 0U) {
                    fail(m_ast.spans[cur],
                         std::string("'@tailcall' function with a shadow-stack frame and pointer or aggregate "
                                     "parameter cannot emit Wasm return_call in ")
                             + targetTag());
                } else {
                    fail(m_ast.spans[cur],
                         std::string("'@tailcall' recursive call cannot emit Wasm return_call in ") + targetTag());
                }
                return false;
            }
            return true;
        }
        const auto& callee = m_sema.fns[calleeIdx];
        const uint32_t argStart = m_ast.a[cur];
        const uint32_t argCount = m_ast.b[cur];
        for (uint32_t i = 0; i < argCount; ++i) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
            const bool byPtr = (i < callee.params.size())
                && (callee.params[i].mode == ParamMode::Inout || isAggregate(callee.params[i].type));
            if (byPtr) {
                if (!emitAddr(argExpr)) {
                    return false;
                }
            } else {
                if (!emitExpr(argExpr, true)) {
                    return false;
                }
            }
        }
        // Restore caller shadow stack before tail call so deep recursion stays O(1) in both Wasm and shadow stack.
        emitRestoreSp();
        opUleb(0x12U, m_wasmFnIndex[calleeIdx]); // return_call
        outEmitted = true;
        return true;
    }

    // ---- Wasm 2.0 v128 SIMD lowering helpers ----
    bool emitSimdSplat(Span sp, TypeId vecTy)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        if (ek == TypeKind::F32 && sv.lanes == 4U) {
            opSimd(19U); // f32x4.splat
            return true;
        }
        if (ek == TypeKind::F64 && sv.lanes == 2U) {
            opSimd(20U); // f64x2.splat
            return true;
        }
        if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
            opSimd(17U); // i32x4.splat
            return true;
        }
        if ((ek == TypeKind::I16 || ek == TypeKind::U16) && sv.lanes == 8U) {
            opSimd(16U); // i16x8.splat
            return true;
        }
        if ((ek == TypeKind::I8 || ek == TypeKind::U8) && sv.lanes == 16U) {
            opSimd(15U); // i8x16.splat
            return true;
        }
        if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
            opSimd(18U); // i64x2.splat
            return true;
        }
        fail(sp, std::string("unsupported SIMD splat type in ") + targetTag());
        return false;
    }

    bool emitSimdExtractLane(Span sp, TypeId vecTy, uint8_t lane)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        if (ek == TypeKind::F32 && sv.lanes == 4U) {
            opSimdLane(31U, lane); // f32x4.extract_lane
            return true;
        }
        if (ek == TypeKind::F64 && sv.lanes == 2U) {
            opSimdLane(33U, lane); // f64x2.extract_lane
            return true;
        }
        if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
            opSimdLane(27U, lane); // i32x4.extract_lane
            return true;
        }
        if (ek == TypeKind::I16 && sv.lanes == 8U) {
            opSimdLane(24U, lane); // i16x8.extract_lane_s
            return true;
        }
        if (ek == TypeKind::U16 && sv.lanes == 8U) {
            opSimdLane(25U, lane); // i16x8.extract_lane_u
            return true;
        }
        if (ek == TypeKind::I8 && sv.lanes == 16U) {
            opSimdLane(21U, lane); // i8x16.extract_lane_s
            return true;
        }
        if (ek == TypeKind::U8 && sv.lanes == 16U) {
            opSimdLane(22U, lane); // i8x16.extract_lane_u
            return true;
        }
        if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
            opSimdLane(29U, lane); // i64x2.extract_lane
            return true;
        }
        fail(sp, std::string("unsupported SIMD extract_lane type in ") + targetTag());
        return false;
    }

    bool emitSimdReplaceLane(Span sp, TypeId vecTy, uint8_t lane)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        if (ek == TypeKind::F32 && sv.lanes == 4U) {
            opSimdLane(32U, lane); // f32x4.replace_lane
            return true;
        }
        if (ek == TypeKind::F64 && sv.lanes == 2U) {
            opSimdLane(34U, lane); // f64x2.replace_lane
            return true;
        }
        if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
            opSimdLane(28U, lane); // i32x4.replace_lane
            return true;
        }
        if ((ek == TypeKind::I16 || ek == TypeKind::U16) && sv.lanes == 8U) {
            opSimdLane(26U, lane); // i16x8.replace_lane
            return true;
        }
        if ((ek == TypeKind::I8 || ek == TypeKind::U8) && sv.lanes == 16U) {
            opSimdLane(23U, lane); // i8x16.replace_lane
            return true;
        }
        if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
            opSimdLane(30U, lane); // i64x2.replace_lane
            return true;
        }
        fail(sp, std::string("unsupported SIMD replace_lane type in ") + targetTag());
        return false;
    }

    bool emitSimdLaneBoundsCheck(NodeId idxNode, uint32_t lanes, uint32_t& outIdxI32)
    {
        if (!emitExpr(idxNode, true)) {
            return false;
        }
        const TypeId idxTy = unwrapDistinct(m_sema.nodeTypes[idxNode]);
        outIdxI32 = allocLocal(kValI32);
        if (wasmValType(idxTy) == kValI64) {
            const uint32_t idx64 = allocLocal(kValI64);
            localTee(idx64);
            i64Const(static_cast<int64_t>(lanes));
            op(0x5AU); // i64.ge_u
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);
            localGet(idx64);
            op(0xA7U); // i32.wrap_i64
            localSet(outIdxI32);
        } else {
            localTee(outIdxI32);
            i32Const(static_cast<int32_t>(lanes));
            op(0x4FU); // i32.ge_u
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);
        }
        return true;
    }

    bool emitSimdExtractDynamic(Span sp, uint32_t vecLocal, uint32_t idxI32, TypeId vecTy, uint32_t lo, uint32_t hi)
    {
        if (lo + 1U >= hi) {
            localGet(vecLocal);
            return emitSimdExtractLane(sp, vecTy, static_cast<uint8_t>(lo));
        }
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const uint8_t elemVt = wasmValType(sv.elem);
        const uint32_t mid = lo + ((hi - lo) / 2U);
        localGet(idxI32);
        i32Const(static_cast<int32_t>(mid));
        op(0x49U); // i32.lt_u
        op(0x04U);
        op(elemVt);
        if (!emitSimdExtractDynamic(sp, vecLocal, idxI32, vecTy, lo, mid)) {
            return false;
        }
        op(0x05U);
        if (!emitSimdExtractDynamic(sp, vecLocal, idxI32, vecTy, mid, hi)) {
            return false;
        }
        op(0x0BU);
        return true;
    }

    bool emitSimdReplaceDynamic(Span sp, uint32_t vecLocal, uint32_t idxI32, uint32_t valLocal, TypeId vecTy,
                                uint32_t lo, uint32_t hi)
    {
        if (lo + 1U >= hi) {
            localGet(vecLocal);
            localGet(valLocal);
            return emitSimdReplaceLane(sp, vecTy, static_cast<uint8_t>(lo));
        }
        const uint32_t mid = lo + ((hi - lo) / 2U);
        localGet(idxI32);
        i32Const(static_cast<int32_t>(mid));
        op(0x49U); // i32.lt_u
        op(0x04U);
        op(kValV128);
        if (!emitSimdReplaceDynamic(sp, vecLocal, idxI32, valLocal, vecTy, lo, mid)) {
            return false;
        }
        op(0x05U);
        if (!emitSimdReplaceDynamic(sp, vecLocal, idxI32, valLocal, vecTy, mid, hi)) {
            return false;
        }
        op(0x0BU);
        return true;
    }

    bool emitSimdUnary(NodeId id, TokenKind opKind, TypeId vecTy, NodeId inner)
    {
        if (!emitExpr(inner, true)) {
            return false;
        }
        if (opKind == TokenKind::Tilde) {
            opSimd(0x4DU); // v128.not
            return true;
        }
        if (opKind == TokenKind::Minus) {
            const auto& sv = m_sema.types.simdVecInfo(vecTy);
            const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
            if (ek == TypeKind::F32 && sv.lanes == 4U) {
                opSimd(0xE1U); // f32x4.neg
                return true;
            }
            if (ek == TypeKind::F64 && sv.lanes == 2U) {
                opSimd(0xEDU); // f64x2.neg
                return true;
            }
            if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
                opSimd(0xA1U); // i32x4.neg
                return true;
            }
            if ((ek == TypeKind::I16 || ek == TypeKind::U16) && sv.lanes == 8U) {
                opSimd(0x81U); // i16x8.neg
                return true;
            }
            if ((ek == TypeKind::I8 || ek == TypeKind::U8) && sv.lanes == 16U) {
                opSimd(0x61U); // i8x16.neg
                return true;
            }
            if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
                opSimd(0xC1U); // i64x2.neg
                return true;
            }
        }
        fail(m_ast.spans[id], std::string("unsupported SIMD unary operator in ") + targetTag());
        return false;
    }

    bool emitSimdBinary(NodeId id, TokenKind opKind, TypeId lt, TypeId rt, NodeId lhs, NodeId rhs)
    {
        const bool lhsVec = isSimd128(lt);
        const bool rhsVec = isSimd128(rt);
        const TypeId vecTy = lhsVec ? lt : rt;
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (!emitExpr(lhs, true)) {
            return false;
        }
        if (!lhsVec && rhsVec) {
            if (!emitSimdSplat(m_ast.spans[id], vecTy)) {
                return false;
            }
        }
        if (!emitExpr(rhs, true)) {
            return false;
        }
        if (lhsVec && !rhsVec) {
            if (!emitSimdSplat(m_ast.spans[id], vecTy)) {
                return false;
            }
        }

        if (opKind == TokenKind::Amp) {
            opSimd(0x4EU); // v128.and
            return true;
        }
        if (opKind == TokenKind::Pipe) {
            opSimd(0x50U); // v128.or
            return true;
        }
        if (opKind == TokenKind::Caret) {
            opSimd(0x51U); // v128.xor
            return true;
        }
        if (opKind == TokenKind::EqEq || opKind == TokenKind::BangEq) {
            if (ek == TypeKind::F32 && sv.lanes == 4U) {
                opSimd(0x41U); // f32x4.eq
                opSimd(0xA3U); // i32x4.all_true
            } else if (ek == TypeKind::F64 && sv.lanes == 2U) {
                opSimd(0x47U); // f64x2.eq
                opSimd(0xC3U); // i64x2.all_true
            } else if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
                opSimd(0x37U); // i32x4.eq
                opSimd(0xA3U); // i32x4.all_true
            } else if ((ek == TypeKind::I16 || ek == TypeKind::U16) && sv.lanes == 8U) {
                opSimd(0x2DU); // i16x8.eq
                opSimd(0x83U); // i16x8.all_true
            } else if ((ek == TypeKind::I8 || ek == TypeKind::U8) && sv.lanes == 16U) {
                opSimd(0x23U); // i8x16.eq
                opSimd(0x63U); // i8x16.all_true
            } else if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
                opSimd(0xD6U); // i64x2.eq
                opSimd(0xC3U); // i64x2.all_true
            } else {
                fail(m_ast.spans[id], std::string("unsupported SIMD equality type in ") + targetTag());
                return false;
            }
            if (opKind == TokenKind::BangEq) {
                op(0x45U); // i32.eqz
            }
            return true;
        }

        if (ek == TypeKind::F32 && sv.lanes == 4U) {
            if (opKind == TokenKind::Plus) {
                opSimd(0xE4U); // f32x4.add
                return true;
            }
            if (opKind == TokenKind::Minus) {
                opSimd(0xE5U); // f32x4.sub
                return true;
            }
            if (opKind == TokenKind::Star) {
                opSimd(0xE6U); // f32x4.mul
                return true;
            }
            if (opKind == TokenKind::Slash) {
                opSimd(0xE7U); // f32x4.div
                return true;
            }
        } else if (ek == TypeKind::F64 && sv.lanes == 2U) {
            if (opKind == TokenKind::Plus) {
                opSimd(0xF0U); // f64x2.add
                return true;
            }
            if (opKind == TokenKind::Minus) {
                opSimd(0xF1U); // f64x2.sub
                return true;
            }
            if (opKind == TokenKind::Star) {
                opSimd(0xF2U); // f64x2.mul
                return true;
            }
            if (opKind == TokenKind::Slash) {
                opSimd(0xF3U); // f64x2.div
                return true;
            }
        } else if ((ek == TypeKind::I32 || ek == TypeKind::U32) && sv.lanes == 4U) {
            const bool isSignedElem = (ek == TypeKind::I32);
            if (opKind == TokenKind::Plus || opKind == TokenKind::PlusPercent) {
                opSimd(0xAEU); // i32x4.add
                return true;
            }
            if (opKind == TokenKind::Minus || opKind == TokenKind::MinusPercent) {
                opSimd(0xB1U); // i32x4.sub
                return true;
            }
            if (opKind == TokenKind::Star || opKind == TokenKind::StarPercent) {
                opSimd(0xB5U); // i32x4.mul
                return true;
            }
            if (opKind == TokenKind::PlusPipe || opKind == TokenKind::MinusPipe) {
                const bool isAdd = (opKind == TokenKind::PlusPipe);
                const uint32_t aLoc = allocLocal(kValV128);
                const uint32_t bLoc = allocLocal(kValV128);
                const uint32_t resLoc = allocLocal(kValV128);
                localSet(bLoc);
                localSet(aLoc);
                if (!isSignedElem) {
                    if (isAdd) {
                        localGet(aLoc);
                        localGet(bLoc);
                        opSimd(0xAEU); // i32x4.add
                        localTee(resLoc);
                        localGet(resLoc);
                        localGet(aLoc);
                        opSimd(0x3AU); // i32x4.lt_u
                        opSimd(0x50U); // v128.or
                    } else {
                        localGet(aLoc);
                        localGet(bLoc);
                        opSimd(0xB1U); // i32x4.sub
                        localGet(aLoc);
                        localGet(bLoc);
                        opSimd(0x40U); // i32x4.ge_u
                        opSimd(0x4EU); // v128.and
                    }
                    return true;
                }
                localGet(aLoc);
                localGet(bLoc);
                opSimd(isAdd ? 0xAEU : 0xB1U);
                localSet(resLoc);
                // Signed saturation value is INT32_MAX for non-negative a and INT32_MIN for negative a.
                localGet(aLoc);
                i32Const(31);
                opSimd(0xACU); // i32x4.shr_s
                i32Const(std::numeric_limits<int32_t>::max());
                opSimd(17U); // i32x4.splat
                opSimd(0x51U); // v128.xor
                localGet(resLoc);
                if (isAdd) {
                    localGet(aLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                    localGet(bLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                } else {
                    localGet(aLoc);
                    localGet(bLoc);
                    opSimd(0x51U);
                    localGet(aLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                }
                opSimd(0x4EU); // v128.and
                v128ConstZero();
                opSimd(0x39U); // i32x4.lt_s
                opSimd(0x52U); // v128.bitselect
                return true;
            }
        } else if ((ek == TypeKind::I16 || ek == TypeKind::U16) && sv.lanes == 8U) {
            const bool isSignedElem = (ek == TypeKind::I16);
            if (opKind == TokenKind::Plus || opKind == TokenKind::PlusPercent) {
                opSimd(0x8EU); // i16x8.add
                return true;
            }
            if (opKind == TokenKind::Minus || opKind == TokenKind::MinusPercent) {
                opSimd(0x91U); // i16x8.sub
                return true;
            }
            if (opKind == TokenKind::Star || opKind == TokenKind::StarPercent) {
                opSimd(0x95U); // i16x8.mul
                return true;
            }
            if (opKind == TokenKind::PlusPipe) {
                opSimd(isSignedElem ? 0x8FU : 0x90U); // i16x8.add_sat_s / _u
                return true;
            }
            if (opKind == TokenKind::MinusPipe) {
                opSimd(isSignedElem ? 0x92U : 0x93U); // i16x8.sub_sat_s / _u
                return true;
            }
        } else if ((ek == TypeKind::I8 || ek == TypeKind::U8) && sv.lanes == 16U) {
            const bool isSignedElem = (ek == TypeKind::I8);
            if (opKind == TokenKind::Plus || opKind == TokenKind::PlusPercent) {
                opSimd(0x6EU); // i8x16.add
                return true;
            }
            if (opKind == TokenKind::Minus || opKind == TokenKind::MinusPercent) {
                opSimd(0x71U); // i8x16.sub
                return true;
            }
            if (opKind == TokenKind::Star || opKind == TokenKind::StarPercent) {
                const uint32_t aLoc = allocLocal(kValV128);
                const uint32_t bLoc = allocLocal(kValV128);
                localSet(bLoc);
                localSet(aLoc);
                localGet(aLoc);
                localGet(bLoc);
                opSimd(0x9DU); // i16x8.extmul_low_i8x16_u
                localGet(aLoc);
                localGet(bLoc);
                opSimd(0x9FU); // i16x8.extmul_high_i8x16_u
                opSimd(0x0DU); // i8x16.shuffle
                for (uint8_t lane = 0U; lane < 16U; ++lane) {
                    op(static_cast<uint8_t>(lane * 2U));
                }
                return true;
            }
            if (opKind == TokenKind::PlusPipe) {
                opSimd(isSignedElem ? 0x6FU : 0x70U); // i8x16.add_sat_s / _u
                return true;
            }
            if (opKind == TokenKind::MinusPipe) {
                opSimd(isSignedElem ? 0x72U : 0x73U); // i8x16.sub_sat_s / _u
                return true;
            }
        } else if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
            const bool isSignedElem = (ek == TypeKind::I64);
            if (opKind == TokenKind::Plus || opKind == TokenKind::PlusPercent) {
                opSimd(0xCEU); // i64x2.add
                return true;
            }
            if (opKind == TokenKind::Minus || opKind == TokenKind::MinusPercent) {
                opSimd(0xD1U); // i64x2.sub
                return true;
            }
            if (opKind == TokenKind::Star || opKind == TokenKind::StarPercent) {
                opSimd(0xD5U); // i64x2.mul
                return true;
            }
            if (opKind == TokenKind::PlusPipe || opKind == TokenKind::MinusPipe) {
                const bool isAdd = (opKind == TokenKind::PlusPipe);
                const uint32_t aLoc = allocLocal(kValV128);
                const uint32_t bLoc = allocLocal(kValV128);
                const uint32_t resLoc = allocLocal(kValV128);
                localSet(bLoc);
                localSet(aLoc);
                if (!isSignedElem) {
                    const uint32_t signLoc = allocLocal(kValV128);
                    i64Const(std::numeric_limits<int64_t>::min());
                    opSimd(18U); // i64x2.splat
                    localSet(signLoc);
                    if (isAdd) {
                        localGet(aLoc);
                        localGet(bLoc);
                        opSimd(0xCEU); // i64x2.add
                        localTee(resLoc);
                        localGet(resLoc);
                        localGet(signLoc);
                        opSimd(0x51U);
                        localGet(aLoc);
                        localGet(signLoc);
                        opSimd(0x51U);
                        opSimd(0xD8U); // i64x2.lt_s
                        opSimd(0x50U); // v128.or
                    } else {
                        localGet(aLoc);
                        localGet(bLoc);
                        opSimd(0xD1U); // i64x2.sub
                        localGet(aLoc);
                        localGet(signLoc);
                        opSimd(0x51U);
                        localGet(bLoc);
                        localGet(signLoc);
                        opSimd(0x51U);
                        opSimd(0xDBU); // i64x2.ge_s
                        opSimd(0x4EU); // v128.and
                    }
                    return true;
                }
                localGet(aLoc);
                localGet(bLoc);
                opSimd(isAdd ? 0xCEU : 0xD1U);
                localSet(resLoc);
                localGet(aLoc);
                i32Const(63);
                opSimd(0xCCU); // i64x2.shr_s
                i64Const(std::numeric_limits<int64_t>::max());
                opSimd(18U); // i64x2.splat
                opSimd(0x51U); // v128.xor
                localGet(resLoc);
                if (isAdd) {
                    localGet(aLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                    localGet(bLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                } else {
                    localGet(aLoc);
                    localGet(bLoc);
                    opSimd(0x51U);
                    localGet(aLoc);
                    localGet(resLoc);
                    opSimd(0x51U);
                }
                opSimd(0x4EU); // v128.and
                v128ConstZero();
                opSimd(0xD8U); // i64x2.lt_s
                opSimd(0x52U); // v128.bitselect
                return true;
            }
        }
        fail(m_ast.spans[id], std::string("unsupported SIMD binary operator in ") + targetTag());
        return false;
    }

    bool emitSimdHorizontalSum(Span sp, TypeId vecTy, uint32_t vecLocal)
    {
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));
        localGet(vecLocal);
        if (!emitSimdExtractLane(sp, vecTy, 0U)) {
            return false;
        }
        for (uint32_t lane = 1U; lane < sv.lanes; ++lane) {
            localGet(vecLocal);
            if (!emitSimdExtractLane(sp, vecTy, static_cast<uint8_t>(lane))) {
                return false;
            }
            if (ek == TypeKind::F32) {
                op(0x92U); // f32.add
            } else if (ek == TypeKind::F64) {
                op(0xA0U); // f64.add
            } else if (ek == TypeKind::I64 || ek == TypeKind::U64) {
                op(0x7CU); // i64.add
            } else {
                op(0x6AU); // i32.add
            }
        }
        if (ek == TypeKind::I8 || ek == TypeKind::U8 || ek == TypeKind::I16 || ek == TypeKind::U16) {
            emitNarrowScalar(sv.elem);
        }
        return true;
    }

    bool emitSimdArrayOffsetChecked(Span sp, NodeId offExpr, TypeId arrTy, uint32_t lanes, uint32_t& outOffPtr)
    {
        if (m_sema.types.kindOf(arrTy) != TypeKind::Array) {
            fail(sp, std::string("SIMD load/store requires a fixed-size array in ") + targetTag());
            return false;
        }
        if (!emitExpr(offExpr, true)) {
            return false;
        }
        const TypeId offTy = unwrapDistinct(m_sema.nodeTypes[offExpr]);
        const uint8_t offVt = wasmValType(offTy);
        outOffPtr = allocLocal(ptrValType());
        const uint64_t arrLen = m_sema.types.arrayInfo(arrTy).length;

        if (m_isMemory64) {
            if (offVt == kValI32) {
                op(isSigned(offTy) ? 0xACU : 0xADU);
            }
            localTee(outOffPtr);
            if (lanes > arrLen) {
                op(0x1AU); // drop
                op(0x00U); // unreachable
            } else {
                i64Const(static_cast<int64_t>(arrLen - lanes));
                op(0x56U); // i64.gt_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U);
                op(0x0BU);
            }
        } else if (offVt == kValI64) {
            const uint32_t off64 = allocLocal(kValI64);
            localTee(off64);
            if (lanes > arrLen) {
                op(0x1AU);
                op(0x00U);
            } else {
                i64Const(static_cast<int64_t>(arrLen - lanes));
                op(0x56U); // i64.gt_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U);
                op(0x0BU);
            }
            localGet(off64);
            op(0xA7U); // i32.wrap_i64
            localSet(outOffPtr);
        } else {
            localTee(outOffPtr);
            if (lanes > arrLen) {
                op(0x1AU);
                op(0x00U);
            } else {
                i32Const(static_cast<int32_t>(static_cast<uint32_t>(arrLen - lanes)));
                op(0x4BU); // i32.gt_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U);
                op(0x0BU);
            }
        }
        return true;
    }

    bool emitSimdCall(NodeId id, TypeId ty)
    {
        (void)ty;
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const TypeId vecTy = unwrapDistinct(static_cast<TypeId>(m_sema.nodeTargets[id]));
        const uint32_t argStart = m_ast.a[id];
        const uint32_t argCount = m_ast.b[id];

        if (!isSimd128(vecTy)) {
            fail(m_ast.spans[id], std::string("unsupported SIMD width in ") + targetTag());
            return false;
        }
        const auto& sv = m_sema.types.simdVecInfo(vecTy);
        const TypeKind ek = m_sema.types.kindOf(unwrapDistinct(sv.elem));

        if (tk == TargetKind::SimdSplat && argCount == 1U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            return emitSimdSplat(m_ast.spans[id], vecTy);
        }

        if (tk == TargetKind::SimdNew && argCount == sv.lanes) {
            v128ConstZero();
            for (uint32_t i = 0; i < argCount; ++i) {
                if (!emitExpr(m_ast.a[m_ast.listPool[argStart + i]], true)) {
                    return false;
                }
                if (!emitSimdReplaceLane(m_ast.spans[id], vecTy, static_cast<uint8_t>(i))) {
                    return false;
                }
            }
            return true;
        }

        if (tk == TargetKind::SimdLoad && argCount == 2U) {
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t elemSz = memTypeSize(sv.elem);
            const TypeId srcTy = unwrapDistinct(m_sema.nodeTypes[srcExpr]);
            const uint32_t baseLocal = allocLocal(ptrValType());
            if (!emitAddr(srcExpr)) {
                return false;
            }
            localSet(baseLocal);
            uint32_t offPtr = 0U;
            if (!emitSimdArrayOffsetChecked(m_ast.spans[id], offExpr, srcTy, sv.lanes, offPtr)) {
                return false;
            }
            localGet(baseLocal);
            localGet(offPtr);
            if (elemSz != 1U) {
                ptrConst(elemSz);
                ptrMul();
            }
            ptrAdd();
            opSimdMem(0x00U, 0U, 0U); // v128.load (align=0 for arbitrary array element offset)
            return true;
        }

        if (tk == TargetKind::SimdStore && argCount == 3U) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const uint32_t elemSz = memTypeSize(sv.elem);
            const TypeId dstTy = unwrapDistinct(m_sema.nodeTypes[dstExpr]);
            const uint32_t baseLocal = allocLocal(ptrValType());
            if (!emitAddr(dstExpr)) {
                return false;
            }
            localSet(baseLocal);
            uint32_t offPtr = 0U;
            if (!emitSimdArrayOffsetChecked(m_ast.spans[id], offExpr, dstTy, sv.lanes, offPtr)) {
                return false;
            }
            localGet(baseLocal);
            localGet(offPtr);
            if (elemSz != 1U) {
                ptrConst(elemSz);
                ptrMul();
            }
            ptrAdd();
            if (!emitExpr(valExpr, true)) {
                return false;
            }
            opSimdMem(0x0BU, 0U, 0U); // v128.store (align=0)
            return true;
        }

        if ((tk == TargetKind::SimdMin || tk == TargetKind::SimdMax) && argCount == 2U) {
            const bool isMin = (tk == TargetKind::SimdMin);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            if (ek == TypeKind::F32 && sv.lanes == 4U) {
                opSimd(isMin ? 0xE8U : 0xE9U);
                return true;
            }
            if (ek == TypeKind::F64 && sv.lanes == 2U) {
                opSimd(isMin ? 0xF4U : 0xF5U);
                return true;
            }
            if (ek == TypeKind::I32 && sv.lanes == 4U) {
                opSimd(isMin ? 0xB6U : 0xB8U);
                return true;
            }
            if (ek == TypeKind::U32 && sv.lanes == 4U) {
                opSimd(isMin ? 0xB7U : 0xB9U);
                return true;
            }
            if (ek == TypeKind::I16 && sv.lanes == 8U) {
                opSimd(isMin ? 0x96U : 0x98U);
                return true;
            }
            if (ek == TypeKind::U16 && sv.lanes == 8U) {
                opSimd(isMin ? 0x97U : 0x99U);
                return true;
            }
            if (ek == TypeKind::I8 && sv.lanes == 16U) {
                opSimd(isMin ? 0x76U : 0x78U);
                return true;
            }
            if (ek == TypeKind::U8 && sv.lanes == 16U) {
                opSimd(isMin ? 0x77U : 0x79U);
                return true;
            }
            if ((ek == TypeKind::I64 || ek == TypeKind::U64) && sv.lanes == 2U) {
                const uint32_t aLoc = allocLocal(kValV128);
                const uint32_t bLoc = allocLocal(kValV128);
                localSet(bLoc);
                localSet(aLoc);
                uint32_t signLoc = 0U;
                if (ek == TypeKind::U64) {
                    signLoc = allocLocal(kValV128);
                    i64Const(std::numeric_limits<int64_t>::min());
                    opSimd(18U); // i64x2.splat
                    localSet(signLoc);
                }
                localGet(aLoc);
                localGet(bLoc);
                localGet(aLoc);
                if (ek == TypeKind::U64) {
                    localGet(signLoc);
                    opSimd(0x51U);
                }
                localGet(bLoc);
                if (ek == TypeKind::U64) {
                    localGet(signLoc);
                    opSimd(0x51U);
                }
                opSimd(isMin ? 0xD8U : 0xD9U); // i64x2.lt_s / i64x2.gt_s
                opSimd(0x52U); // v128.bitselect
                return true;
            }
        }

        if (tk == TargetKind::SimdAbs && argCount == 1U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            if (ek == TypeKind::F32 && sv.lanes == 4U) {
                opSimd(0xE0U);
                return true;
            }
            if (ek == TypeKind::F64 && sv.lanes == 2U) {
                opSimd(0xECU);
                return true;
            }
            if (ek == TypeKind::I32 && sv.lanes == 4U) {
                const uint32_t vLoc = allocLocal(kValV128);
                localSet(vLoc);
                i32Const(std::numeric_limits<int32_t>::max());
                opSimd(17U); // i32x4.splat
                localGet(vLoc);
                opSimd(0xA0U); // i32x4.abs
                localGet(vLoc);
                i32Const(std::numeric_limits<int32_t>::min());
                opSimd(17U); // i32x4.splat
                opSimd(0x37U); // i32x4.eq
                opSimd(0x52U); // v128.bitselect
                return true;
            }
            if (ek == TypeKind::I16 && sv.lanes == 8U) {
                const uint32_t vLoc = allocLocal(kValV128);
                localSet(vLoc);
                i32Const(32767);
                opSimd(16U); // i16x8.splat
                localGet(vLoc);
                opSimd(0x80U); // i16x8.abs
                localGet(vLoc);
                i32Const(-32768);
                opSimd(16U); // i16x8.splat
                opSimd(0x2DU); // i16x8.eq
                opSimd(0x52U); // v128.bitselect
                return true;
            }
            if (ek == TypeKind::I8 && sv.lanes == 16U) {
                const uint32_t vLoc = allocLocal(kValV128);
                localSet(vLoc);
                i32Const(127);
                opSimd(15U); // i8x16.splat
                localGet(vLoc);
                opSimd(0x60U); // i8x16.abs
                localGet(vLoc);
                i32Const(-128);
                opSimd(15U); // i8x16.splat
                opSimd(0x23U); // i8x16.eq
                opSimd(0x52U); // v128.bitselect
                return true;
            }
            if (ek == TypeKind::I64 && sv.lanes == 2U) {
                const uint32_t vLoc = allocLocal(kValV128);
                localSet(vLoc);
                i64Const(std::numeric_limits<int64_t>::max());
                opSimd(18U); // i64x2.splat
                localGet(vLoc);
                opSimd(0xC0U); // i64x2.abs
                localGet(vLoc);
                i64Const(std::numeric_limits<int64_t>::min());
                opSimd(18U); // i64x2.splat
                opSimd(0xD6U); // i64x2.eq
                opSimd(0x52U); // v128.bitselect
                return true;
            }
        }

        if (tk == TargetKind::SimdFma && argCount == 3U && (ek == TypeKind::F32 || ek == TypeKind::F64)) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            opSimd(ek == TypeKind::F64 ? 0xF2U : 0xE6U); // mul
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            opSimd(ek == TypeKind::F64 ? 0xF0U : 0xE4U); // add
            return true;
        }

        if (tk == TargetKind::SimdSum && argCount == 1U) {
            const uint32_t vLoc = allocLocal(kValV128);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            localSet(vLoc);
            return emitSimdHorizontalSum(m_ast.spans[id], vecTy, vLoc);
        }

        if (tk == TargetKind::SimdDot && argCount == 2U && (ek == TypeKind::F32 || ek == TypeKind::F64)) {
            const uint32_t vLoc = allocLocal(kValV128);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            opSimd(ek == TypeKind::F64 ? 0xF2U : 0xE6U); // mul
            localSet(vLoc);
            return emitSimdHorizontalSum(m_ast.spans[id], vecTy, vLoc);
        }

        if (tk == TargetKind::SimdBitmask && argCount == 1U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)) {
                return false;
            }
            if (sv.lanes == 16U) {
                opSimd(0x64U); // i8x16.bitmask
                return true;
            }
            if (sv.lanes == 8U) {
                opSimd(0x84U); // i16x8.bitmask
                return true;
            }
            if (sv.lanes == 4U) {
                opSimd(0xA4U); // i32x4.bitmask
                return true;
            }
            if (sv.lanes == 2U) {
                opSimd(0xC4U); // i64x2.bitmask
                return true;
            }
        }

        if (tk == TargetKind::SimdSelect && argCount == 3U) {
            const NodeId maskExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId maskTy = unwrapDistinct(m_sema.nodeTypes[maskExpr]);
            if (!isSimd128(maskTy) || m_sema.types.simdVecInfo(maskTy).lanes != sv.lanes) {
                fail(m_ast.spans[id], std::string("unsupported SIMD select mask type in ") + targetTag());
                return false;
            }
            const uint32_t mLoc = allocLocal(kValV128);
            if (!emitExpr(maskExpr, true)) {
                return false;
            }
            v128ConstZero();
            if (sv.lanes == 16U) {
                opSimd(0x24U); // i8x16.ne
            } else if (sv.lanes == 8U) {
                opSimd(0x2EU); // i16x8.ne
            } else if (sv.lanes == 4U) {
                opSimd(0x38U); // i32x4.ne
            } else {
                opSimd(0xD7U); // i64x2.ne
            }
            localSet(mLoc);
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 2U]], true)) {
                return false;
            }
            localGet(mLoc);
            opSimd(0x52U); // v128.bitselect(a, b, mask)
            return true;
        }

        fail(m_ast.spans[id], std::string("unsupported SIMD call in ") + targetTag());
        return false;
    }
};

} // namespace EmitWasm32Detail

std::expected<std::vector<uint8_t>, std::string> emitProgramWasm32(const AstPool& ast, const StringPool& strings,
                                                                   const SemaResult& sema, DiagSink& diags,
                                                                   bool isMemory64)
{
    EmitWasm32Detail::Wasm32Emitter emitter(ast, strings, sema, diags, isMemory64);
    return emitter.run();
}

} // namespace Stria
