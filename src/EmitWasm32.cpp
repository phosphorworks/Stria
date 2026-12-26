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
    Wasm32Emitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags)
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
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
                fail(m_ast.spans[fn.declNode], "wasm32 backend does not support extern/kernel/C++ bridge functions");
                return std::unexpected(m_errorMsg);
            }
            m_wasmFnIndex[fi] = static_cast<uint32_t>(emittedFns.size());
            m_fnHasSret[fi] = isAggregate(fn.returnType);
            emittedFns.push_back(fi);
        }

        if (emittedFns.empty()) {
            fail(Span{}, "no functions with bodies to emit for wasm32");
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
                sig.params.push_back(kValI32); // hidden sret pointer
            }
            for (const auto& p : fn.params) {
                if (p.mode == ParamMode::Inout || isAggregate(p.type)) {
                    sig.params.push_back(kValI32);
                } else {
                    const uint8_t vt = wasmValType(p.type);
                    if (vt == 0U) {
                        fail(m_ast.spans[fn.declNode], "unsupported parameter type in wasm32 backend");
                        return std::unexpected(m_errorMsg);
                    }
                    sig.params.push_back(vt);
                }
            }
            if (!m_fnHasSret[fi] && !isUnitOrNever(fn.returnType)) {
                const uint8_t rt = wasmValType(fn.returnType);
                if (rt == 0U) {
                    fail(m_ast.spans[fn.declNode], "unsupported return type in wasm32 backend");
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

        // Assemble WebAssembly 1.0 binary module.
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

        // Section 5: Memory section.
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 1U);
            sec.push_back(0x00U); // limits: min only
            writeUleb128(sec, pages);
            writeSection(mod, 5U, sec);
        }

        // Section 6: Global section (global 0: mutable i32 $sp, global 1: immutable i32 $stack_floor).
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 2U);
            sec.push_back(kValI32);
            sec.push_back(0x01U); // mutable
            sec.push_back(0x41U); // i32.const
            writeSleb128(sec, static_cast<int32_t>(initialSp));
            sec.push_back(0x0BU); // end

            sec.push_back(kValI32);
            sec.push_back(0x00U); // immutable
            sec.push_back(0x41U); // i32.const
            writeSleb128(sec, static_cast<int32_t>(stackFloor));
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
            sec.push_back(0x41U); // i32.const 1024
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

    std::vector<uint32_t> m_wasmFnIndex;
    std::vector<bool> m_fnHasSret;
    std::vector<uint8_t> m_dataSeg;

    // Per-function lowering state.
    std::vector<uint8_t> m_code;
    std::vector<uint8_t> m_extraLocalTypes;
    uint32_t m_numParams = 0;
    std::unordered_map<uint32_t, uint32_t> m_localWasmIdx; // scalar localId -> Wasm local index
    std::unordered_map<uint32_t, uint32_t> m_localMemOff; // stack-allocated localId -> offset from $fp
    std::unordered_map<uint32_t, bool> m_localIsPtrParam; // localId -> true if Wasm local holds i32 ptr
    std::unordered_set<uint32_t> m_addrTakenLocals; // scalar locals passed by inout
    std::unordered_map<NodeId, uint32_t> m_exprMemOff; // temp aggregate expr -> offset from $fp
    uint32_t m_frameBytes = 0;
    uint32_t m_fpLocal = 0;
    uint32_t m_retTmpLocal = 0;
    bool m_hasSret = false;
    TypeId m_curRetTy = kUnitType;
    uint32_t m_blockDepth = 0;
    std::vector<LoopDepthInfo> m_loops;

    bool m_failed = false;
    std::string m_errorMsg;

    void fail(Span sp, std::string msg)
    {
        if (!m_failed) {
            m_failed = true;
            m_errorMsg = msg;
            m_diags.error("E_EMIT_WASM32", sp, std::move(msg));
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

    bool isAggregate(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        if (isUnitOrNever(u) || isScalarGp(u) || isFloat(u)) {
            return false;
        }
        const TypeKind k = m_sema.types.kindOf(u);
        return k == TypeKind::Struct || k == TypeKind::Array || k == TypeKind::Tuple;
    }

    uint8_t wasmValType(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::ISize:
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
        case TypeKind::USize:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return kValI32;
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
        uint32_t off = 0U;
        uint32_t maxAl = 1U;
        layout.fieldOffsets.reserve(si.fields.size());
        for (const auto& f : si.fields) {
            const uint32_t al = memTypeAlign(f.type);
            const uint32_t sz = memTypeSize(f.type);
            maxAl = std::max(maxAl, al);
            off = alignUpU32(off, al);
            layout.fieldOffsets.push_back(off);
            off += sz;
        }
        layout.align = maxAl;
        layout.size = std::max<uint32_t>(alignUpU32(off, maxAl), 1U);
        return layout;
    }

    uint32_t memTypeSize(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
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
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::F32:
        case TypeKind::Enum:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            return 4U;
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
        const TypeKind k = m_sema.types.kindOf(u);
        switch (k) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::U8:
            return 1U;
        case TypeKind::I16:
        case TypeKind::U16:
            return 2U;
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

    bool emitLoadTyped(Span sp, TypeId ty, uint32_t offset = 0U)
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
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
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::Enum:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            memOp(0x28U, 2U, offset); // i32.load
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
            fail(sp, "unsupported memory load type in wasm32");
            return false;
        }
    }

    bool emitStoreTyped(Span sp, TypeId ty, uint32_t offset = 0U)
    {
        const TypeKind k = m_sema.types.kindOf(unwrapDistinct(ty));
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
        case TypeKind::ISize:
        case TypeKind::USize:
        case TypeKind::Enum:
        case TypeKind::CPtr:
        case TypeKind::CStr:
            memOp(0x36U, 2U, offset); // i32.store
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
            fail(sp, "unsupported memory store type in wasm32");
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
            i32Const(24);
            op(0x74U); // i32.shl
            i32Const(24);
            op(0x75U); // i32.shr_s
        } else if (k == TypeKind::I16) {
            i32Const(16);
            op(0x74U);
            i32Const(16);
            op(0x75U);
        } else if (k == TypeKind::Bool) {
            i32Const(0);
            op(0x47U); // i32.ne
        }
    }

    void emitMemcpyConst(uint32_t dstLocal, uint32_t srcLocal, uint32_t bytes)
    {
        uint32_t off = 0U;
        while (off + 8U <= bytes) {
            localGet(dstLocal);
            localGet(srcLocal);
            memOp(0x29U, 0U, off);
            memOp(0x37U, 0U, off);
            off += 8U;
        }
        while (off + 4U <= bytes) {
            localGet(dstLocal);
            localGet(srcLocal);
            memOp(0x28U, 0U, off);
            memOp(0x36U, 0U, off);
            off += 4U;
        }
        while (off < bytes) {
            localGet(dstLocal);
            localGet(srcLocal);
            memOp(0x2DU, 0U, off);
            memOp(0x3AU, 0U, off);
            off += 1U;
        }
    }

    void emitMemzeroConst(uint32_t dstLocal, uint32_t bytes)
    {
        uint32_t off = 0U;
        while (off + 4U <= bytes) {
            localGet(dstLocal);
            i32Const(0);
            memOp(0x36U, 0U, off);
            off += 4U;
        }
        while (off < bytes) {
            localGet(dstLocal);
            i32Const(0);
            memOp(0x3AU, 0U, off);
            off += 1U;
        }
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
            i32Const(static_cast<int32_t>(m_frameBytes));
            op(0x6AU); // i32.add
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
            m_fpLocal = allocLocal(kValI32);
        }
        if (!m_hasSret && !isUnitOrNever(m_curRetTy) && m_frameBytes > 0U) {
            m_retTmpLocal = allocLocal(wasmValType(m_curRetTy));
        }

        // Prologue: allocate shadow stack frame in linear memory with underflow & stack-floor guard.
        if (m_frameBytes > 0U) {
            globalGet(0U);
            i32Const(static_cast<int32_t>(m_frameBytes));
            op(0x49U); // i32.lt_u (old_sp < frameBytes => underflow)
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);

            globalGet(0U);
            i32Const(static_cast<int32_t>(m_frameBytes));
            op(0x6BU); // i32.sub
            localTee(m_fpLocal);
            globalGet(1U); // $stack_floor
            op(0x49U); // i32.lt_u (new_sp < stackFloor => stack overflow)
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);

            localGet(m_fpLocal);
            globalSet(0U);
        }

        const bool wantRetVal = !isUnitOrNever(m_curRetTy);
        if (!emitExpr(body, wantRetVal)) {
            return false;
        }

        // Handle fallthrough return value + shadow stack cleanup.
        const bool bodyEndsNever = (m_sema.nodeTypes[body] == kNeverType);
        if (bodyEndsNever) {
            op(0x00U); // unreachable (satisfies Wasm stack polymorphism after void if/else returns)
        } else {
            if (m_hasSret) {
                const uint32_t srcTmp = allocLocal(kValI32);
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
                    i32Const(static_cast<int32_t>(it->second));
                    op(0x6AU);
                }
                return true;
            }
            if (auto it = m_localWasmIdx.find(lid); it != m_localWasmIdx.end() && m_localIsPtrParam[lid]) {
                localGet(it->second);
                return true;
            }
            fail(m_ast.spans[id], "cannot take linear-memory address of scalar local in wasm32");
            return false;
        }
        if (k == NodeKind::FieldExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Struct) {
                fail(m_ast.spans[id], "unsupported field address in wasm32");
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
                        i32Const(static_cast<int32_t>(off));
                        op(0x6AU);
                    }
                    return true;
                }
            }
            fail(m_ast.spans[id], "field not found in wasm32 struct");
            return false;
        }
        if (k == NodeKind::IndexExpr) {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Array) {
                fail(m_ast.spans[id], "unsupported index base in wasm32");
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
            const uint32_t idxLocal = allocLocal(kValI32);
            if (wasmValType(idxTy) == kValI64) {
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
                localSet(idxLocal);
            } else {
                localTee(idxLocal);
                i32Const(static_cast<int32_t>(static_cast<uint32_t>(ai.length)));
                op(0x4FU); // i32.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
            }
            localGet(idxLocal);
            const uint32_t elemSz = memTypeSize(ai.elem);
            if (elemSz != 1U) {
                i32Const(static_cast<int32_t>(elemSz));
                op(0x6CU); // i32.mul
            }
            op(0x6AU); // i32.add
            return true;
        }
        // Rvalue aggregate expression already returns an i32 address.
        if (isAggregate(m_sema.nodeTypes[id])) {
            return emitExpr(id, true);
        }
        fail(m_ast.spans[id], "unsupported address expression in wasm32");
        return false;
    }

    bool emitStmt(NodeId st, bool wantValue)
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
                fail(m_ast.spans[st], "unsupported let pattern in wasm32");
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
                const uint32_t dstTmp = allocLocal(kValI32);
                const uint32_t srcTmp = allocLocal(kValI32);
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
            if (m_hasSret) {
                if (val != kInvalidNode) {
                    const uint32_t srcTmp = allocLocal(kValI32);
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
                if (!emitExpr(val, true)) {
                    return false;
                }
                if (m_frameBytes > 0U) {
                    localSet(m_retTmpLocal);
                    emitRestoreSp();
                    localGet(m_retTmpLocal);
                }
            } else {
                if (val != kInvalidNode) {
                    if (!emitExpr(val, false)) {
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
            return emitExpr(m_ast.a[st], wantValue);
        default:
            fail(m_ast.spans[st], "unsupported statement in wasm32");
            return false;
        }
    }

    bool emitInitLocal(uint32_t lid, NodeId init)
    {
        const TypeId ty = unwrapDistinct(m_sema.locals[lid].type);
        if (isAggregate(ty)) {
            const uint32_t dstTmp = allocLocal(kValI32);
            const uint32_t srcTmp = allocLocal(kValI32);
            localGet(m_fpLocal);
            if (m_localMemOff[lid] > 0U) {
                i32Const(static_cast<int32_t>(m_localMemOff[lid]));
                op(0x6AU);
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
                i32Const(static_cast<int32_t>(it->second));
                op(0x6AU);
            }
            if (!emitExpr(init, true)) {
                return false;
            }
            return emitStoreTyped(m_ast.spans[init], ty, 0U);
        }
        auto lit = m_localWasmIdx.find(lid);
        if (lit == m_localWasmIdx.end()) {
            fail(m_ast.spans[init], "unsupported local type in wasm32");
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
            fail(m_ast.spans[st], "wasm32 for loop requires a range expression");
            return false;
        }
        const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0U;
        const TypeId elemTy = unwrapDistinct(m_sema.nodeTypes[iter]);
        const uint8_t vt = wasmValType(elemTy);
        if (vt == 0U) {
            fail(m_ast.spans[st], "unsupported for-loop range element type in wasm32");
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
                fail(m_ast.spans[st], "unsupported for-loop pattern in wasm32");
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
                    i32Const(static_cast<int32_t>(mit->second));
                    op(0x6AU);
                }
                localGet(curLocal);
                if (!emitStoreTyped(m_ast.spans[st], elemTy, 0U)) {
                    return false;
                }
            } else if (auto wit = m_localWasmIdx.find(loopLid); wit != m_localWasmIdx.end()) {
                localGet(curLocal);
                localSet(wit->second);
            } else {
                fail(m_ast.spans[st], "unknown for-loop variable in wasm32");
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

    bool emitBlock(NodeId id, bool wantValue)
    {
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (!emitStmt(st, wantValue && isLast)) {
                return false;
            }
        }
        return true;
    }

    bool emitExpr(NodeId id, bool wantValue)
    {
        if (id == kInvalidNode) {
            return true;
        }
        const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
        const bool producesValue = !isUnitOrNever(ty);

        switch (m_ast.kinds[id]) {
        case NodeKind::Block:
            return emitBlock(id, wantValue);
        case NodeKind::IfExpr:
            return emitIf(id, ty, wantValue);
        case NodeKind::LoopExpr:
            return emitLoop(id);
        case NodeKind::MoveExpr:
            return emitExpr(m_ast.a[id], wantValue);
        default:
            break;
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
                 std::string("unsupported expression in wasm32 lowering: ") + nodeKindName(m_ast.kinds[id]));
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
            fail(m_ast.spans[id], "string literals are not supported in wasm32");
            return false;
        }
        fail(m_ast.spans[id], "unsupported literal in wasm32");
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
            fail(m_ast.spans[id], "unknown local in wasm32");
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
            i32Const(static_cast<int32_t>(m_sema.constParamValues[target]));
            return true;
        }
        fail(m_ast.spans[id], "unsupported identifier in wasm32");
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
        fail(m_ast.spans[id], "unsupported unary operator in wasm32");
        return false;
    }

    bool emitBinary(NodeId id, TypeId ty)
    {
        const auto opKind = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId lt = unwrapDistinct(m_sema.nodeTypes[lhs]);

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

        if (!emitExpr(lhs, true) || !emitExpr(rhs, true)) {
            return false;
        }

        const uint8_t lvt = wasmValType(lt);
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
                fail(m_ast.spans[id], "unsupported f32 operator in wasm32");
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
                fail(m_ast.spans[id], "unsupported f64 operator in wasm32");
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
                op(0x86U);
                return true;
            case TokenKind::Shr:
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
                fail(m_ast.spans[id], "unsupported i64 operator in wasm32");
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
                op(0x74U);
                break;
            case TokenKind::Shr:
                op(sgn ? 0x75U : 0x76U);
                break;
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
                fail(m_ast.spans[id], "unsupported i32 operator in wasm32");
                return false;
            }
            if (!isCmp) {
                emitNarrowScalar(ty);
            }
            return true;
        }
        fail(m_ast.spans[id], "unsupported binary operand type in wasm32");
        return false;
    }

    bool emitIf(NodeId id, TypeId ty, bool wantValue)
    {
        if (!emitExpr(m_ast.a[id], true)) {
            return false;
        }
        const bool hasElse = (m_ast.c[id] != kInvalidNode);
        const bool hasVal = wantValue && hasElse && !isUnitOrNever(ty);
        uint8_t bt = kBlockVoid;
        if (hasVal) {
            bt = isAggregate(ty) ? kValI32 : wasmValType(ty);
        }

        op(0x04U); // if
        op(bt);
        ++m_blockDepth;
        if (!emitExpr(m_ast.b[id], hasVal)) {
            return false;
        }
        if (hasElse) {
            op(0x05U); // else
            if (!emitExpr(m_ast.c[id], hasVal)) {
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
                op(isSigned(srcTy) ? 0xACU : 0xADU);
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

        if (tk == TargetKind::Fn && target < m_sema.fns.size()
            && m_wasmFnIndex[target] != std::numeric_limits<uint32_t>::max()) {
            const auto& callee = m_sema.fns[target];
            const bool calleeSret = m_fnHasSret[target];
            uint32_t sretSlotOff = 0U;
            if (calleeSret) {
                sretSlotOff = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (sretSlotOff > 0U) {
                    i32Const(static_cast<int32_t>(sretSlotOff));
                    op(0x6AU);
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
                    i32Const(static_cast<int32_t>(sretSlotOff));
                    op(0x6AU);
                }
            }
            return true;
        }

        fail(m_ast.spans[id], "unsupported call target in wasm32");
        return false;
    }

    bool emitField(NodeId id, TypeId ty)
    {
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
            fail(m_ast.spans[id], "unsupported struct literal type in wasm32");
            return false;
        }
        const uint32_t slotOff = m_exprMemOff[id];
        const uint32_t baseTmp = allocLocal(kValI32);
        localGet(m_fpLocal);
        if (slotOff > 0U) {
            i32Const(static_cast<int32_t>(slotOff));
            op(0x6AU);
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
                        const uint32_t dstTmp = allocLocal(kValI32);
                        const uint32_t srcTmp = allocLocal(kValI32);
                        localGet(baseTmp);
                        if (foff > 0U) {
                            i32Const(static_cast<int32_t>(foff));
                            op(0x6AU);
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
        const uint32_t baseTmp = allocLocal(kValI32);
        localGet(m_fpLocal);
        if (slotOff > 0U) {
            i32Const(static_cast<int32_t>(slotOff));
            op(0x6AU);
        }
        localSet(baseTmp);

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId elemExpr = m_ast.listPool[s + i];
            const uint32_t off = i * elemSz;
            if (isAggregate(ai.elem)) {
                const uint32_t dstTmp = allocLocal(kValI32);
                const uint32_t srcTmp = allocLocal(kValI32);
                localGet(baseTmp);
                if (off > 0U) {
                    i32Const(static_cast<int32_t>(off));
                    op(0x6AU);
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
};

} // namespace EmitWasm32Detail

std::expected<std::vector<uint8_t>, std::string> emitProgramWasm32(const AstPool& ast, const StringPool& strings,
                                                                   const SemaResult& sema, DiagSink& diags)
{
    EmitWasm32Detail::Wasm32Emitter emitter(ast, strings, sema, diags);
    return emitter.run();
}

} // namespace Stria
