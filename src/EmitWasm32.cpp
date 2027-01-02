// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitWasm32.h"

#include "NativeUtil.h"
#include "Rvsdg.h"
#include "SpirvEmit.h"

#include <algorithm>
#include <bit>
#include <limits>
#include <memory>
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
        // Compute host-only reachability from main and entry-module pub functions, excluding shader bodies.
        std::vector<uint8_t> reachableFn(m_sema.fns.size(), 0U);
        std::vector<size_t> worklist;
        auto markHostFn = [&](size_t fidx) {
            if (fidx >= m_sema.fns.size() || reachableFn[fidx] != 0U) {
                return;
            }
            const auto& f = m_sema.fns[fidx];
            if (!f.hasBody || f.isKernel || f.hasShaderHandleParam) {
                return;
            }
            reachableFn[fidx] = 1U;
            worklist.push_back(fidx);
        };
        if (m_sema.entryMainFnIdx < m_sema.fns.size()) {
            markHostFn(m_sema.entryMainFnIdx);
        }
        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (fn.moduleId == m_sema.entryModuleId && fn.isPub && !fn.isGenericInst && !fn.isImplMethod) {
                markHostFn(fi);
            }
        }
        if (worklist.empty()) {
            for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
                markHostFn(fi);
            }
        }
        auto walkAst = [&](auto&& self, NodeId nid) -> void {
            if (nid == kInvalidNode || nid >= m_ast.kinds.size()) {
                return;
            }
            if (nid < m_sema.nodeTargetKinds.size() && nid < m_sema.nodeTargets.size()) {
                const auto tk = m_sema.nodeTargetKinds[nid];
                if (tk == TargetKind::Fn || tk == TargetKind::FnValue) {
                    markHostFn(m_sema.nodeTargets[nid]);
                }
            }
            const NodeKind nk = m_ast.kinds[nid];
            switch (nk) {
            case NodeKind::Block:
            case NodeKind::TupleExpr:
            case NodeKind::ArrayExpr: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    self(self, m_ast.listPool[s + i]);
                }
                break;
            }
            case NodeKind::LetStmt:
                self(self, m_ast.c[nid]);
                break;
            case NodeKind::VarStmt:
                self(self, m_ast.b[nid]);
                break;
            case NodeKind::AssignStmt:
            case NodeKind::BinaryExpr:
            case NodeKind::CoalesceExpr:
            case NodeKind::RangeExpr:
            case NodeKind::IndexExpr:
            case NodeKind::CatchExpr:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                break;
            case NodeKind::ForStmt:
                self(self, m_ast.b[nid]);
                self(self, m_ast.c[nid]);
                break;
            case NodeKind::IfExpr:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                self(self, m_ast.c[nid]);
                break;
            case NodeKind::MatchExpr: {
                self(self, m_ast.c[nid]);
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId arm = m_ast.listPool[s + i];
                    if (arm != kInvalidNode && arm < m_ast.kinds.size()) {
                        self(self, m_ast.b[arm]);
                        self(self, m_ast.c[arm]);
                    }
                }
                break;
            }
            case NodeKind::StructLitExpr: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fi = m_ast.listPool[s + i];
                    if (fi != kInvalidNode && fi < m_ast.kinds.size()) {
                        self(self, m_ast.a[fi]);
                    }
                }
                const NodeId baseExpr = m_ast.d[nid];
                if (baseExpr != kInvalidNode) {
                    self(self, baseExpr);
                } else if ((m_ast.flags[nid] & kFlagZeroed) == 0U) {
                    const TypeId ty = unwrapDistinct(m_sema.nodeTypes[nid]);
                    if (m_sema.types.kindOf(ty) == TypeKind::Struct) {
                        const auto& si = m_sema.types.structInfo(ty);
                        for (size_t fk = 0; fk < si.fields.size(); ++fk) {
                            bool seen = false;
                            for (uint32_t i = 0; i < c; ++i) {
                                const NodeId fi = m_ast.listPool[s + i];
                                if (fi != kInvalidNode && fi < m_ast.kinds.size()
                                    && m_ast.names[fi] == si.fields[fk].name) {
                                    seen = true;
                                    break;
                                }
                            }
                            if (!seen && si.fields[fk].defaultExpr != kInvalidNode) {
                                self(self, si.fields[fk].defaultExpr);
                            }
                        }
                    }
                }
                break;
            }
            case NodeKind::CallExpr: {
                self(self, m_ast.c[nid]);
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId arg = m_ast.listPool[s + i];
                    if (arg != kInvalidNode && arg < m_ast.kinds.size()) {
                        self(self, m_ast.a[arg]);
                    }
                }
                break;
            }
            case NodeKind::WithStmt: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId b = m_ast.listPool[s + i];
                    if (b != kInvalidNode && b < m_ast.kinds.size()) {
                        self(self, m_ast.d[b]);
                        self(self, m_ast.a[b]);
                    }
                }
                self(self, m_ast.c[nid]);
                break;
            }
            case NodeKind::GenericApplyExpr:
                self(self, m_ast.c[nid]);
                break;
            case NodeKind::LambdaExpr:
                self(self, m_ast.d[nid]);
                break;
            case NodeKind::UnaryExpr:
            case NodeKind::MoveExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::TryExpr:
            case NodeKind::FailExpr:
            case NodeKind::ReturnStmt:
            case NodeKind::BreakStmt:
            case NodeKind::ExprStmt:
            case NodeKind::DeferStmt:
            case NodeKind::ErrDeferStmt:
            case NodeKind::TrustExpr:
            case NodeKind::LoopExpr:
            case NodeKind::ScopeStmt:
                self(self, m_ast.a[nid]);
                break;
            case NodeKind::WeakStmt:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                self(self, m_ast.c[nid]);
                break;
            default:
                break;
            }
        };
        for (size_t wi = 0; wi < worklist.size(); ++wi) {
            const auto& f = m_sema.fns[worklist[wi]];
            if (f.declNode < m_ast.d.size()) {
                walkAst(walkAst, m_ast.d[f.declNode]);
            }
            for (NodeId r : f.requiresExprs) {
                walkAst(walkAst, r);
            }
            for (NodeId e : f.ensuresExprs) {
                walkAst(walkAst, e);
            }
        }

        // Map emitted functions (index in sema.fns -> Wasm function index).
        std::vector<size_t> emittedFns;
        m_wasmFnIndex.assign(m_sema.fns.size(), std::numeric_limits<uint32_t>::max());
        m_fnHasSret.assign(m_sema.fns.size(), false);

        for (size_t fi = 0; fi < m_sema.fns.size(); ++fi) {
            const auto& fn = m_sema.fns[fi];
            if (!fn.hasBody || fn.isKernel || fn.hasShaderHandleParam || reachableFn[fi] == 0U) {
                continue;
            }
            if (fn.isExternC || fn.isOverlayWrapper || fn.isCppBridge) {
                fail(m_ast.spans[fn.declNode],
                     std::string(targetTag()) + " backend does not support extern/C++ bridge functions");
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

        // Runtime helper function indices placed after all user functions so user function indices remain unchanged.
        m_allocFnIdx = static_cast<uint32_t>(emittedFns.size()) + 0U;
        m_freeFnIdx = static_cast<uint32_t>(emittedFns.size()) + 1U;
        m_reallocFnIdx = static_cast<uint32_t>(emittedFns.size()) + 2U;
        m_vecReserveFnIdx = static_cast<uint32_t>(emittedFns.size()) + 3U;

        // Build signatures & type indices.
        std::vector<WasmFuncSig> types;
        std::vector<uint32_t> fnTypeIndices;
        fnTypeIndices.reserve(emittedFns.size() + 4U);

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

        // Register runtime helper signatures:
        // __stria_alloc(size: ptr, align: ptr) -> ptr
        fnTypeIndices.push_back(internSig(WasmFuncSig{{ptrValType(), ptrValType()}, {ptrValType()}}));
        // __stria_free(ptr: ptr) -> ()
        fnTypeIndices.push_back(internSig(WasmFuncSig{{ptrValType()}, {}}));
        // __stria_realloc(oldPtr: ptr, newSize: ptr, align: ptr) -> ptr
        fnTypeIndices.push_back(internSig(WasmFuncSig{{ptrValType(), ptrValType(), ptrValType()}, {ptrValType()}}));
        // __stria_vec_reserve(vecPtr: ptr, needCap: ptr, elemSize: ptr, elemAlign: ptr) -> ()
        fnTypeIndices.push_back(internSig(WasmFuncSig{{ptrValType(), ptrValType(), ptrValType(), ptrValType()}, {}}));

        // Emit all function bodies.
        std::vector<std::vector<uint8_t>> bodies;
        bodies.reserve(emittedFns.size() + 4U);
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

        // Dynamic linear memory & shadow stack sizing:
        // [0..1024) guard page, [1024..stackFloor) static data, [stackFloor..initialSp) stack (>= 64 KiB),
        // [initialSp..memory.size*65536) upward-growing persistent heap (zero collision with downward stack).
        const uint32_t stackFloor = alignUpU32(1024U + static_cast<uint32_t>(m_dataSeg.size()), 16U);
        const uint32_t minBytes = stackFloor + 65536U;
        const uint32_t pages = std::max<uint32_t>(2U, (minBytes + 65535U) / 65536U);
        const uint32_t initialSp = pages * 65536U;

        // Emit persistent linear-memory heap allocator and Vec reserve helpers.
        bodies.push_back(emitAllocHelperBody());
        bodies.push_back(emitFreeHelperBody(initialSp));
        bodies.push_back(emitReallocHelperBody());
        bodies.push_back(emitVecReserveHelperBody());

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

        // Section 5: Memory section (bit 2 = 0x04 enables Wasm 3.0 memory64).
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 1U);
            sec.push_back(m_isMemory64 ? 0x04U : 0x00U); // limits: min only (+ memory64 flag when enabled)
            writeUleb128(sec, pages);
            writeSection(mod, 5U, sec);
        }

        // Section 6: Global section:
        // global 0: mutable ptr $sp = initialSp
        // global 1: immutable ptr $stack_floor = stackFloor
        // global 2: mutable ptr $heap_ptr = initialSp
        // global 3: mutable ptr $free_head = 0
        {
            std::vector<uint8_t> sec;
            writeUleb128(sec, 4U);
            auto writePtrGlobal = [&](bool isMut, uint64_t initVal) {
                sec.push_back(ptrValType());
                sec.push_back(isMut ? 0x01U : 0x00U);
                sec.push_back(m_isMemory64 ? 0x42U : 0x41U); // i64.const or i32.const
                writeSleb128(sec,
                             m_isMemory64 ? static_cast<int64_t>(initVal)
                                          : static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(initVal))));
                sec.push_back(0x0BU); // end
            };
            writePtrGlobal(true, initialSp);
            writePtrGlobal(false, stackFloor);
            writePtrGlobal(true, initialSp);
            writePtrGlobal(true, 0ULL);
            writeSection(mod, 6U, sec);
        }

        // Section 7: Export section ("memory", "main", all pub fn, and persistent heap allocator exports).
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
            if (!seenNames.contains("__stria_alloc")) {
                seenNames.insert("__stria_alloc");
                exports.push_back(ExportItem{"__stria_alloc", 0x00U, m_allocFnIdx});
            }
            if (!seenNames.contains("__stria_free")) {
                seenNames.insert("__stria_free");
                exports.push_back(ExportItem{"__stria_free", 0x00U, m_freeFnIdx});
            }
            if (!seenNames.contains("__stria_realloc")) {
                seenNames.insert("__stria_realloc");
                exports.push_back(ExportItem{"__stria_realloc", 0x00U, m_reallocFnIdx});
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
        size_t cleanupDepth = 0;
        size_t tempDepth = 0;
    };

    struct CleanupItem
    {
        uint32_t localId = 0;
        TypeId type = kUnitType;
    };

    struct TempDropItem
    {
        uint32_t ptrLocal = 0;
        TypeId type = kUnitType;
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    bool m_isMemory64 = false;

    std::vector<uint32_t> m_wasmFnIndex;
    std::vector<bool> m_fnHasSret;
    std::vector<uint8_t> m_dataSeg;
    std::unordered_map<uint32_t, uint32_t> m_embedHeaderAddr;
    std::unique_ptr<RvsdgModule> m_rvsdg;
    std::unordered_map<uint32_t, uint32_t> m_kernelSpirvHeaderAddr;
    uint32_t m_allocFnIdx = 0;
    uint32_t m_freeFnIdx = 0;
    uint32_t m_reallocFnIdx = 0;
    uint32_t m_vecReserveFnIdx = 0;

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
    uint32_t m_maxFrameAlign = 16;
    uint32_t m_fpLocal = 0;
    uint32_t m_savedSpLocal = 0;
    uint32_t m_retTmpLocal = 0;
    bool m_hasSret = false;
    bool m_curFnIsTailCall = false;
    TypeId m_curRetTy = kUnitType;
    uint32_t m_blockDepth = 0;
    std::vector<LoopDepthInfo> m_loops;
    std::vector<CleanupItem> m_cleanups;
    std::vector<TempDropItem> m_tempDrops;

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
        case TypeKind::CFn:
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
        return k == TypeKind::Struct || k == TypeKind::Array || k == TypeKind::Tuple || k == TypeKind::Vec
            || k == TypeKind::Table || k == TypeKind::TableRow || k == TypeKind::ViewSlice || k == TypeKind::Str
            || k == TypeKind::Option || k == TypeKind::Id;
    }

    bool needsDrop(TypeId ty) const
    {
        return m_sema.types.needsDrop(ty);
    }

    uint32_t tableRowColOffset(TypeId rowTy, size_t colIdx) const
    {
        const TypeId u = unwrapDistinct(rowTy);
        const TypeId tblTy = m_sema.types.tableRowTarget(u);
        const auto& ti = m_sema.types.tableInfo(tblTy);
        uint32_t off = 0U;
        for (size_t i = 0; i < colIdx && i < ti.cols.size(); ++i) {
            const uint32_t al = memTypeAlign(ti.cols[i].type);
            off = alignUpU32(off, al) + memTypeSize(ti.cols[i].type);
        }
        if (colIdx < ti.cols.size()) {
            off = alignUpU32(off, memTypeAlign(ti.cols[colIdx].type));
        }
        return off;
    }

    uint32_t optionPayloadOffset(TypeId optTy) const
    {
        const TypeId u = unwrapDistinct(optTy);
        const TypeId inner = m_sema.types.optionInfo(u).inner;
        return alignUpU32(1U, memTypeAlign(inner));
    }

    TypeId sliceElemType(TypeId ty) const
    {
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        if (k == TypeKind::Str) {
            return kU8Type;
        }
        if (k == TypeKind::ViewSlice) {
            return m_sema.types.viewSliceInfo(u).elem;
        }
        if (k == TypeKind::Array) {
            return m_sema.types.arrayInfo(u).elem;
        }
        if (k == TypeKind::Vec) {
            return m_sema.types.vecInfo(u).elem;
        }
        return kErrorType;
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
        case TypeKind::CFn:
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
        case TypeKind::CFn:
        case TypeKind::CStr:
            return ptrSize();
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
        case TypeKind::Id:
            return 8U;
        case TypeKind::ViewSlice:
        case TypeKind::Str:
            return 2U * ptrSize();
        case TypeKind::Vec:
            return 3U * ptrSize();
        case TypeKind::Table: {
            const auto& ti = m_sema.types.tableInfo(u);
            return (9U + static_cast<uint32_t>(ti.cols.size())) * ptrSize();
        }
        case TypeKind::TableRow: {
            const TypeId tblTy = m_sema.types.tableRowTarget(u);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            uint32_t off = 0U;
            uint32_t maxAl = 1U;
            for (const auto& col : ti.cols) {
                const uint32_t al = memTypeAlign(col.type);
                maxAl = std::max(maxAl, al);
                off = alignUpU32(off, al) + memTypeSize(col.type);
            }
            return std::max<uint32_t>(alignUpU32(off, maxAl), 1U);
        }
        case TypeKind::Option: {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            const uint32_t al = std::max<uint32_t>(1U, memTypeAlign(inner));
            const uint32_t poff = alignUpU32(1U, al);
            return alignUpU32(poff + memTypeSize(inner), al);
        }
        case TypeKind::Array: {
            const auto& ai = m_sema.types.arrayInfo(u);
            return std::max<uint32_t>(static_cast<uint32_t>(ai.length) * memTypeSize(ai.elem), 1U);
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
        case TypeKind::CFn:
        case TypeKind::CStr:
        case TypeKind::ViewSlice:
        case TypeKind::Str:
        case TypeKind::Vec:
        case TypeKind::Table:
            return ptrSize();
        case TypeKind::Id:
            return 4U;
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
            return 8U;
        case TypeKind::TableRow: {
            const TypeId tblTy = m_sema.types.tableRowTarget(u);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            uint32_t maxAl = 1U;
            for (const auto& col : ti.cols) {
                maxAl = std::max(maxAl, memTypeAlign(col.type));
            }
            return maxAl;
        }
        case TypeKind::Option: {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            return std::max<uint32_t>(1U, memTypeAlign(inner));
        }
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
        if (al > m_maxFrameAlign) {
            m_maxFrameAlign = al;
        }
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

    uint64_t ptrMaxVal() const
    {
        return m_isMemory64 ? 0xFFFFFFFFFFFFFFFFULL : 0xFFFFFFFFULL;
    }

    uint64_t ptrHalfMaxVal() const
    {
        return m_isMemory64 ? 0x7FFFFFFFFFFFFFFFULL : 0x7FFFFFFFULL;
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

    void ptrDivU()
    {
        op(m_isMemory64 ? 0x80U : 0x6EU);
    }

    void ptrAnd()
    {
        op(m_isMemory64 ? 0x83U : 0x71U);
    }

    void ptrXor()
    {
        op(m_isMemory64 ? 0x85U : 0x73U);
    }

    void ptrShl()
    {
        op(m_isMemory64 ? 0x86U : 0x74U);
    }

    void ptrShrU()
    {
        op(m_isMemory64 ? 0x88U : 0x76U);
    }

    void ptrEqz()
    {
        op(m_isMemory64 ? 0x50U : 0x45U);
    }

    void ptrEq()
    {
        op(m_isMemory64 ? 0x51U : 0x46U);
    }

    void ptrNe()
    {
        op(m_isMemory64 ? 0x52U : 0x47U);
    }

    void ptrLtU()
    {
        op(m_isMemory64 ? 0x54U : 0x49U);
    }

    void ptrLeU()
    {
        op(m_isMemory64 ? 0x58U : 0x4DU);
    }

    void ptrGeU()
    {
        op(m_isMemory64 ? 0x5AU : 0x4FU);
    }

    void ptrGtU()
    {
        op(m_isMemory64 ? 0x56U : 0x4BU);
    }

    void ptrLoad(uint32_t offset = 0U)
    {
        if (m_isMemory64) {
            memOp(0x29U, 3U, offset);
        } else {
            memOp(0x28U, 2U, offset);
        }
    }

    void ptrStore(uint32_t offset = 0U)
    {
        if (m_isMemory64) {
            memOp(0x37U, 3U, offset);
        } else {
            memOp(0x36U, 2U, offset);
        }
    }

    void emitMemSize()
    {
        op(0x3FU);
        op(0x00U);
    }

    void emitMemGrow()
    {
        op(0x40U);
        op(0x00U);
    }

    void emitMemCopyOp()
    {
        op(0xFCU);
        writeUleb128(m_code, 10U);
        op(0x00U);
        op(0x00U);
    }

    void emitMemFillOp()
    {
        op(0xFCU);
        writeUleb128(m_code, 11U);
        op(0x00U);
    }

    void emitCheckedMulPtrConst(uint32_t valLocal, uint32_t scale)
    {
        if (scale == 0U) {
            ptrConst(0U);
            return;
        }
        if (scale == 1U) {
            localGet(valLocal);
            return;
        }
        localGet(valLocal);
        ptrConst(ptrMaxVal() / static_cast<uint64_t>(scale));
        ptrGtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);
        localGet(valLocal);
        ptrConst(scale);
        ptrMul();
    }

    std::vector<uint8_t> encodeCurrentBody() const
    {
        std::vector<uint8_t> outBody;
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
        return outBody;
    }

    // ---- Persistent linear-memory heap allocator & Vec reserve helper emitters ----
    // Header at [userPtr - 16]: size (ptr at -16), nextFree (ptr at -8).
    // Globals: 2 = $heap_ptr, 3 = $free_head.
    std::vector<uint8_t> emitAllocHelperBody()
    {
        m_code.clear();
        m_extraLocalTypes.clear();
        m_numParams = 2U;
        const uint8_t pvt = ptrValType();
        const uint32_t pSize = 0U;
        const uint32_t pAlign = 1U;
        const uint32_t lReqSize = allocLocal(pvt);
        const uint32_t lEffAlign = allocLocal(pvt);
        const uint32_t lMask = allocLocal(pvt);
        const uint32_t lPrev = allocLocal(pvt);
        const uint32_t lCurr = allocLocal(pvt);
        const uint32_t lBlkSize = allocLocal(pvt);
        const uint32_t lRemPtr = allocLocal(pvt);
        const uint32_t lUserPtr = allocLocal(pvt);
        const uint32_t lEndPtr = allocLocal(pvt);
        const uint32_t lNeedPages = allocLocal(pvt);
        const uint32_t lCurPages = allocLocal(pvt);

        // reqSize = alignUp(max(size, 16), 16) with overflow trap.
        localGet(pSize);
        ptrConst(16U);
        ptrLtU();
        op(0x04U);
        op(pvt);
        ptrConst(16U);
        op(0x05U);
        localGet(pSize);
        ptrConst(15U);
        ptrAdd();
        localTee(lReqSize);
        localGet(pSize);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);
        localGet(lReqSize);
        ptrConst(~15ULL);
        ptrAnd();
        op(0x0BU);
        localSet(lReqSize);

        // effAlign = next power of 2 >= max(align, 16).
        ptrConst(16U);
        localSet(lEffAlign);
        op(0x02U);
        op(kBlockVoid);
        op(0x03U);
        op(kBlockVoid);
        localGet(lEffAlign);
        localGet(pAlign);
        ptrGeU();
        opUleb(0x0DU, 1U);
        localGet(lEffAlign);
        ptrConst(ptrHalfMaxVal());
        ptrGtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        localGet(lEffAlign);
        ptrConst(1U);
        ptrShl();
        localSet(lEffAlign);
        opUleb(0x0CU, 0U);
        op(0x0BU);
        op(0x0BU);

        localGet(lEffAlign);
        ptrConst(1U);
        ptrSub();
        localSet(lMask);

        // First-fit search in address-sorted coalescing free list ($free_head).
        ptrConst(0U);
        localSet(lPrev);
        globalGet(3U);
        localSet(lCurr);
        op(0x02U);
        op(kBlockVoid);
        op(0x03U);
        op(kBlockVoid);
        localGet(lCurr);
        ptrEqz();
        opUleb(0x0DU, 1U);

        localGet(lCurr);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        localTee(lBlkSize);
        localGet(lReqSize);
        ptrGeU();
        localGet(lCurr);
        localGet(lMask);
        ptrAnd();
        ptrEqz();
        op(0x71U); // i32.and
        op(0x04U);
        op(kBlockVoid);
        // Fit found: split if blkSize - reqSize >= 32.
        localGet(lBlkSize);
        localGet(lReqSize);
        ptrSub();
        ptrConst(32U);
        ptrGeU();
        op(0x04U);
        op(kBlockVoid);
        // remPtr = curr + reqSize + 16
        localGet(lCurr);
        localGet(lReqSize);
        ptrAdd();
        ptrConst(16U);
        ptrAdd();
        localSet(lRemPtr);
        // store(remPtr - 16, blkSize - reqSize - 16)
        localGet(lRemPtr);
        ptrConst(16U);
        ptrSub();
        localGet(lBlkSize);
        localGet(lReqSize);
        ptrSub();
        ptrConst(16U);
        ptrSub();
        ptrStore(0U);
        // store(remPtr - 8, load(curr - 8))
        localGet(lRemPtr);
        ptrConst(8U);
        ptrSub();
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        ptrStore(0U);
        // store(curr - 16, reqSize)
        localGet(lCurr);
        ptrConst(16U);
        ptrSub();
        localGet(lReqSize);
        ptrStore(0U);
        // Replace curr with remPtr in free list.
        localGet(lPrev);
        ptrEqz();
        op(0x04U);
        op(kBlockVoid);
        localGet(lRemPtr);
        globalSet(3U);
        op(0x05U);
        localGet(lPrev);
        ptrConst(8U);
        ptrSub();
        localGet(lRemPtr);
        ptrStore(0U);
        op(0x0BU);
        op(0x05U);
        // Unlink curr cleanly without splitting.
        localGet(lPrev);
        ptrEqz();
        op(0x04U);
        op(kBlockVoid);
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        globalSet(3U);
        op(0x05U);
        localGet(lPrev);
        ptrConst(8U);
        ptrSub();
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        ptrStore(0U);
        op(0x0BU);
        op(0x0BU);
        // Clear next link on allocated block and return curr.
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrConst(0U);
        ptrStore(0U);
        localGet(lCurr);
        op(0x0FU); // return
        op(0x0BU);

        localGet(lCurr);
        localSet(lPrev);
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        localSet(lCurr);
        opUleb(0x0CU, 0U);
        op(0x0BU);
        op(0x0BU);

        // Bump allocate from $heap_ptr (global 2) and grow linear memory on demand.
        globalGet(2U);
        ptrConst(16U);
        ptrAdd();
        localTee(lUserPtr); // holds hdrPlus
        globalGet(2U);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);

        localGet(lUserPtr);
        localGet(lMask);
        ptrAdd();
        localTee(lEndPtr); // holds alignedPre
        localGet(lUserPtr);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);

        localGet(lEndPtr);
        localGet(lMask);
        ptrConst(ptrMaxVal());
        ptrXor();
        ptrAnd();
        localSet(lUserPtr);

        localGet(lUserPtr);
        localGet(lReqSize);
        ptrAdd();
        localTee(lEndPtr);
        localGet(lUserPtr);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);

        // needPages = ((endPtr - 1) >> 16) + 1
        localGet(lEndPtr);
        ptrConst(1U);
        ptrSub();
        ptrConst(16U);
        ptrShrU();
        ptrConst(1U);
        ptrAdd();
        localSet(lNeedPages);

        emitMemSize();
        localTee(lCurPages);
        localGet(lNeedPages);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        localGet(lNeedPages);
        localGet(lCurPages);
        ptrSub();
        emitMemGrow();
        ptrConst(ptrMaxVal());
        ptrEq();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // OOM trap
        op(0x0BU);
        op(0x0BU);

        localGet(lUserPtr);
        ptrConst(16U);
        ptrSub();
        localGet(lReqSize);
        ptrStore(0U);
        localGet(lUserPtr);
        ptrConst(8U);
        ptrSub();
        ptrConst(0U);
        ptrStore(0U);
        localGet(lEndPtr);
        globalSet(2U);
        localGet(lUserPtr);
        op(0x0BU);
        return encodeCurrentBody();
    }

    std::vector<uint8_t> emitFreeHelperBody(uint32_t initialSp)
    {
        m_code.clear();
        m_extraLocalTypes.clear();
        m_numParams = 1U;
        const uint8_t pvt = ptrValType();
        const uint32_t pPtr = 0U;
        const uint32_t lPrev = allocLocal(pvt);
        const uint32_t lCurr = allocLocal(pvt);
        const uint32_t lPSize = allocLocal(pvt);
        const uint32_t lPrevSize = allocLocal(pvt);

        localGet(pPtr);
        ptrEqz();
        op(0x04U);
        op(kBlockVoid);
        op(0x0FU); // return on null
        op(0x0BU);

        // Validate pPtr >= initialSp + 16, 16-byte aligned, and pPtr < $heap_ptr.
        localGet(pPtr);
        ptrConst(static_cast<uint64_t>(initialSp) + 16ULL);
        ptrLtU();
        localGet(pPtr);
        ptrConst(15U);
        ptrAnd();
        ptrEqz();
        op(0x45U); // (pPtr & 15) != 0
        op(0x72U); // i32.or
        localGet(pPtr);
        globalGet(2U); // $heap_ptr
        ptrGeU();
        op(0x72U); // i32.or
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);

        // Validate header block size: pSize >= 16, 16-byte aligned, and pSize <= ($heap_ptr - pPtr).
        localGet(pPtr);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        localTee(lPSize);
        ptrConst(16U);
        ptrLtU();
        localGet(lPSize);
        ptrConst(15U);
        ptrAnd();
        ptrEqz();
        op(0x45U); // (lPSize & 15) != 0
        op(0x72U); // i32.or
        localGet(lPSize);
        globalGet(2U);
        localGet(pPtr);
        ptrSub();
        ptrGtU();
        op(0x72U);
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);

        ptrConst(0U);
        localSet(lPrev);
        globalGet(3U);
        localSet(lCurr);
        op(0x02U);
        op(kBlockVoid);
        op(0x03U);
        op(kBlockVoid);
        localGet(lCurr);
        ptrEqz();
        opUleb(0x0DU, 1U);
        localGet(lCurr);
        localGet(pPtr);
        ptrGeU();
        opUleb(0x0DU, 1U);
        localGet(lCurr);
        localSet(lPrev);
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        localSet(lCurr);
        opUleb(0x0CU, 0U);
        op(0x0BU);
        op(0x0BU);

        // Trap on exact duplicate free (curr == pPtr).
        localGet(lCurr);
        localGet(pPtr);
        ptrEq();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);

        // Trap on overlap with prev (catches double-free after backward coalescing):
        // overlap iff (pPtr - prev) < 16 || ((pPtr - prev) - 16) < load(prev - 16).
        localGet(lPrev);
        ptrEqz();
        op(0x45U);
        op(0x04U);
        op(kBlockVoid);
        localGet(pPtr);
        localGet(lPrev);
        ptrSub();
        localTee(lPrevSize); // temporarily holds delta = pPtr - prev
        ptrConst(16U);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        localGet(lPrevSize);
        ptrConst(16U);
        ptrSub();
        localGet(lPrev);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        op(0x0BU);

        // Trap on overlap with curr:
        // overlap iff (curr - pPtr) < 16 || ((curr - pPtr) - 16) < pSize.
        localGet(lCurr);
        ptrEqz();
        op(0x45U);
        op(0x04U);
        op(kBlockVoid);
        localGet(lCurr);
        localGet(pPtr);
        ptrSub();
        localTee(lPrevSize); // temporarily holds delta = curr - pPtr
        ptrConst(16U);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        localGet(lPrevSize);
        ptrConst(16U);
        ptrSub();
        localGet(lPSize);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        op(0x0BU);

        // Insert p between prev and curr.
        localGet(pPtr);
        ptrConst(8U);
        ptrSub();
        localGet(lCurr);
        ptrStore(0U);

        localGet(lPrev);
        ptrEqz();
        op(0x04U);
        op(kBlockVoid);
        localGet(pPtr);
        globalSet(3U);
        op(0x05U);
        localGet(lPrev);
        ptrConst(8U);
        ptrSub();
        localGet(pPtr);
        ptrStore(0U);
        op(0x0BU);

        // Forward coalesce with curr if adjacent.

        localGet(lCurr);
        ptrEqz();
        op(0x45U); // i32.eqz
        op(0x04U);
        op(kBlockVoid);
        localGet(pPtr);
        localGet(lPSize);
        ptrAdd();
        ptrConst(16U);
        ptrAdd();
        localGet(lCurr);
        ptrEq();
        op(0x04U);
        op(kBlockVoid);
        localGet(lPSize);
        ptrConst(16U);
        ptrAdd();
        localGet(lCurr);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        ptrAdd();
        localSet(lPSize);
        localGet(pPtr);
        ptrConst(16U);
        ptrSub();
        localGet(lPSize);
        ptrStore(0U);
        localGet(pPtr);
        ptrConst(8U);
        ptrSub();
        localGet(lCurr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        ptrStore(0U);
        op(0x0BU);
        op(0x0BU);

        // Backward coalesce with prev if adjacent.
        localGet(lPrev);
        ptrEqz();
        op(0x45U);
        op(0x04U);
        op(kBlockVoid);
        localGet(lPrev);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        localSet(lPrevSize);
        localGet(lPrev);
        localGet(lPrevSize);
        ptrAdd();
        ptrConst(16U);
        ptrAdd();
        localGet(pPtr);
        ptrEq();
        op(0x04U);
        op(kBlockVoid);
        localGet(lPrev);
        ptrConst(16U);
        ptrSub();
        localGet(lPrevSize);
        ptrConst(16U);
        ptrAdd();
        localGet(lPSize);
        ptrAdd();
        ptrStore(0U);
        localGet(lPrev);
        ptrConst(8U);
        ptrSub();
        localGet(pPtr);
        ptrConst(8U);
        ptrSub();
        ptrLoad(0U);
        ptrStore(0U);
        op(0x0BU);
        op(0x0BU);

        op(0x0BU);
        return encodeCurrentBody();
    }

    std::vector<uint8_t> emitReallocHelperBody()
    {
        m_code.clear();
        m_extraLocalTypes.clear();
        m_numParams = 3U;
        const uint8_t pvt = ptrValType();
        const uint32_t pOld = 0U;
        const uint32_t pNewSize = 1U;
        const uint32_t pAlign = 2U;
        const uint32_t lOldSize = allocLocal(pvt);
        const uint32_t lEffAlign = allocLocal(pvt);
        const uint32_t lNewPtr = allocLocal(pvt);
        const uint32_t lCopyLen = allocLocal(pvt);

        localGet(pOld);
        ptrEqz();
        op(0x04U);
        op(kBlockVoid);
        localGet(pNewSize);
        localGet(pAlign);
        opUleb(0x10U, m_allocFnIdx);
        op(0x0FU);
        op(0x0BU);

        localGet(pOld);
        ptrConst(16U);
        ptrSub();
        ptrLoad(0U);
        localSet(lOldSize);

        ptrConst(16U);
        localSet(lEffAlign);
        op(0x02U);
        op(kBlockVoid);
        op(0x03U);
        op(kBlockVoid);
        localGet(lEffAlign);
        localGet(pAlign);
        ptrGeU();
        opUleb(0x0DU, 1U);
        localGet(lEffAlign);
        ptrConst(ptrHalfMaxVal());
        ptrGtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        localGet(lEffAlign);
        ptrConst(1U);
        ptrShl();
        localSet(lEffAlign);
        opUleb(0x0CU, 0U);
        op(0x0BU);
        op(0x0BU);

        localGet(pNewSize);
        localGet(lOldSize);
        ptrLeU();
        localGet(pOld);
        localGet(lEffAlign);
        ptrConst(1U);
        ptrSub();
        ptrAnd();
        ptrEqz();
        op(0x71U); // i32.and
        op(0x04U);
        op(kBlockVoid);
        localGet(pOld);
        op(0x0FU);
        op(0x0BU);

        localGet(pNewSize);
        localGet(pAlign);
        opUleb(0x10U, m_allocFnIdx);
        localSet(lNewPtr);

        localGet(lOldSize);
        localGet(pNewSize);
        ptrLtU();
        op(0x04U);
        op(pvt);
        localGet(lOldSize);
        op(0x05U);
        localGet(pNewSize);
        op(0x0BU);
        localTee(lCopyLen);
        ptrEqz();
        op(0x45U);
        op(0x04U);
        op(kBlockVoid);
        localGet(lNewPtr);
        localGet(pOld);
        localGet(lCopyLen);
        emitMemCopyOp();
        op(0x0BU);

        localGet(pOld);
        opUleb(0x10U, m_freeFnIdx);
        localGet(lNewPtr);
        op(0x0BU);
        return encodeCurrentBody();
    }

    std::vector<uint8_t> emitVecReserveHelperBody()
    {
        m_code.clear();
        m_extraLocalTypes.clear();
        m_numParams = 4U;
        const uint8_t pvt = ptrValType();
        const uint32_t pVec = 0U;
        const uint32_t pNeed = 1U;
        const uint32_t pElemSz = 2U;
        const uint32_t pElemAl = 3U;
        const uint32_t lCap = allocLocal(pvt);
        const uint32_t lNewCap = allocLocal(pvt);
        const uint32_t lBytes = allocLocal(pvt);
        const uint32_t lNewData = allocLocal(pvt);

        localGet(pVec);
        ptrLoad(2U * ptrSize());
        localTee(lCap);
        localGet(pNeed);
        ptrGeU();
        op(0x04U);
        op(kBlockVoid);
        op(0x0FU);
        op(0x0BU);

        localGet(lCap);
        ptrConst(ptrHalfMaxVal());
        ptrGtU();
        op(0x04U);
        op(pvt);
        localGet(pNeed);
        op(0x05U);
        localGet(lCap);
        ptrConst(1U);
        ptrShl();
        op(0x0BU);
        localSet(lNewCap);

        localGet(lNewCap);
        localGet(pNeed);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        localGet(pNeed);
        localSet(lNewCap);
        op(0x0BU);

        localGet(lNewCap);
        ptrConst(4U);
        ptrLtU();
        op(0x04U);
        op(kBlockVoid);
        ptrConst(4U);
        localSet(lNewCap);
        op(0x0BU);

        // Checked bytes = newCap * elemSz
        localGet(pElemSz);
        ptrEqz();
        op(0x04U);
        op(pvt);
        ptrConst(0U);
        op(0x05U);
        localGet(lNewCap);
        ptrConst(ptrMaxVal());
        localGet(pElemSz);
        ptrDivU();
        ptrGtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U);
        op(0x0BU);
        localGet(lNewCap);
        localGet(pElemSz);
        ptrMul();
        op(0x0BU);
        localSet(lBytes);

        localGet(pVec);
        ptrLoad(0U);
        localGet(lBytes);
        localGet(pElemAl);
        opUleb(0x10U, m_reallocFnIdx);
        localSet(lNewData);

        localGet(pVec);
        localGet(lNewData);
        ptrStore(0U);
        localGet(pVec);
        localGet(lNewCap);
        ptrStore(2U * ptrSize());
        op(0x0BU);
        return encodeCurrentBody();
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
        case TypeKind::CFn:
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
        case TypeKind::CFn:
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

    bool isOwnedParam(const FnParamInfo& p) const
    {
        return needsDrop(p.type) && p.mode != ParamMode::Inout && p.mode != ParamMode::InBorrow;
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
            const uint32_t sz = memTypeSize(ty);
            const uint32_t al = memTypeAlign(ty);
            uint32_t total = sz;
            if (k == NodeKind::StructLitExpr && m_ast.d[id] != kInvalidNode) {
                const uint32_t stride = alignUpU32(std::max(sz, 4U), std::max(al, 4U));
                total = stride * 2U;
            }
            m_exprMemOff[id] = allocFrameSlot(total, al);
        }
        if (k == NodeKind::Block) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            if (isAggregate(ty) && needsDrop(ty)) {
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
        }
        if (k == NodeKind::MoveExpr) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            if (isAggregate(ty) && needsDrop(ty)) {
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
        }
        if (k == NodeKind::CoalesceExpr) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            if (isAggregate(ty)) {
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
            collectBodyDecls(m_ast.a[id]);
            collectBodyDecls(m_ast.b[id]);
            return;
        }
        if (k == NodeKind::AssignStmt) {
            const NodeId lhs = m_ast.a[id];
            if (lhs != kInvalidNode) {
                const TypeId lhsTy = unwrapDistinct(m_sema.nodeTypes[lhs]);
                if (isAggregate(lhsTy) && needsDrop(lhsTy)) {
                    m_exprMemOff[id] = allocFrameSlot(memTypeSize(lhsTy), memTypeAlign(lhsTy));
                }
            }
        }
        if (k == NodeKind::FieldExpr) {
            const TargetKind ftk = m_sema.nodeTargetKinds[id];
            if (ftk == TargetKind::TableColField || ftk == TargetKind::OptionNone || ftk == TargetKind::IdNull) {
                const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
        }
        if (k == NodeKind::DotVariantExpr) {
            const TargetKind dtk = m_sema.nodeTargetKinds[id];
            if (dtk == TargetKind::OptionNone || dtk == TargetKind::IdNull) {
                const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
        }
        if (k == NodeKind::CallExpr) {
            const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
            if (isAggregate(ty)) {
                m_exprMemOff[id] = allocFrameSlot(memTypeSize(ty), memTypeAlign(ty));
            }
            const TargetKind ctk = m_sema.nodeTargetKinds[id];
            const uint32_t ctgt = m_sema.nodeTargets[id];
            collectBodyDecls(m_ast.c[id]);
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId argNode = m_ast.listPool[m_ast.a[id] + i];
                const NodeId argExpr = m_ast.a[argNode];
                if (ctk == TargetKind::Fn && ctgt < m_sema.fns.size() && i < m_sema.fns[ctgt].params.size()
                    && isOwnedParam(m_sema.fns[ctgt].params[i])) {
                    const TypeId pty = unwrapDistinct(m_sema.fns[ctgt].params[i].type);
                    m_exprMemOff[argNode] = allocFrameSlot(memTypeSize(pty), memTypeAlign(pty));
                } else if ((ctk == TargetKind::TableInsert || ctk == TargetKind::TablePush) && i == 1U
                           && argExpr != kInvalidNode) {
                    const TypeId rty = unwrapDistinct(m_sema.nodeTypes[argExpr]);
                    if (isAggregate(rty) && needsDrop(rty)) {
                        m_exprMemOff[argNode] = allocFrameSlot(memTypeSize(rty), memTypeAlign(rty));
                    }
                }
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
        case NodeKind::StructLitExpr: {
            collectBodyDecls(m_ast.c[id]);
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId item = m_ast.listPool[s + i];
                collectBodyDecls(m_ast.a[item]);
            }
            const NodeId baseExpr = m_ast.d[id];
            if (baseExpr != kInvalidNode) {
                collectBodyDecls(baseExpr);
            } else if ((m_ast.flags[id] & kFlagZeroed) == 0U) {
                const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
                if (m_sema.types.kindOf(ty) == TypeKind::Struct) {
                    const auto& si = m_sema.types.structInfo(ty);
                    for (size_t fk = 0; fk < si.fields.size(); ++fk) {
                        bool seen = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId fi = m_ast.listPool[s + i];
                            if (fi != kInvalidNode && m_ast.names[fi] == si.fields[fk].name) {
                                seen = true;
                                break;
                            }
                        }
                        if (!seen && si.fields[fk].defaultExpr != kInvalidNode) {
                            collectBodyDecls(si.fields[fk].defaultExpr);
                        }
                    }
                }
            }
            break;
        }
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
        case NodeKind::StructLitExpr: {
            scanAddrTakenLocals(m_ast.c[id]);
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                scanAddrTakenLocals(m_ast.a[m_ast.listPool[s + i]]);
            }
            const NodeId baseExpr = m_ast.d[id];
            if (baseExpr != kInvalidNode) {
                scanAddrTakenLocals(baseExpr);
            } else if ((m_ast.flags[id] & kFlagZeroed) == 0U) {
                const TypeId ty = unwrapDistinct(m_sema.nodeTypes[id]);
                if (m_sema.types.kindOf(ty) == TypeKind::Struct) {
                    const auto& si = m_sema.types.structInfo(ty);
                    for (size_t fk = 0; fk < si.fields.size(); ++fk) {
                        bool seen = false;
                        for (uint32_t i = 0; i < c; ++i) {
                            const NodeId fi = m_ast.listPool[s + i];
                            if (fi != kInvalidNode && m_ast.names[fi] == si.fields[fk].name) {
                                seen = true;
                                break;
                            }
                        }
                        if (!seen && si.fields[fk].defaultExpr != kInvalidNode) {
                            scanAddrTakenLocals(si.fields[fk].defaultExpr);
                        }
                    }
                }
            }
            break;
        }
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
        case NodeKind::CoalesceExpr:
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

    bool isPlaceExpr(NodeId id, bool allowConst = false) const
    {
        NodeId cur = id;
        while (cur != kInvalidNode && cur < m_ast.kinds.size()) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IdentExpr:
                return m_sema.nodeTargetKinds[cur] == TargetKind::Local
                    || (allowConst && m_sema.nodeTargetKinds[cur] == TargetKind::Const);
            case NodeKind::FieldExpr: {
                const TargetKind ftk = m_sema.nodeTargetKinds[cur];
                if (ftk == TargetKind::Const) {
                    return allowConst;
                }
                if (ftk == TargetKind::OptionNone || ftk == TargetKind::EnumVariant || ftk == TargetKind::TableColField
                    || ftk == TargetKind::IdNull) {
                    return false;
                }
                cur = m_ast.a[cur];
                break;
            }
            case NodeKind::TupleIndexExpr:
                cur = m_ast.a[cur];
                break;
            case NodeKind::IndexExpr: {
                const NodeId base = m_ast.a[cur];
                if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                    cur = m_ast.a[m_ast.a[base]];
                    break;
                }
                if (m_sema.types.kindOf(unwrapDistinct(m_sema.nodeTypes[base])) == TypeKind::ViewSlice) {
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

    void emitRestoreSp()
    {
        if (m_frameBytes > 0U) {
            if (m_maxFrameAlign > 16U) {
                localGet(m_savedSpLocal);
                globalSet(0U);
            } else {
                localGet(m_fpLocal);
                ptrConst(m_frameBytes);
                ptrAdd();
                globalSet(0U);
            }
        }
    }

    void emitDropPtr(uint32_t ptrLocal, TypeId ty)
    {
        if (!needsDrop(ty)) {
            return;
        }
        const TypeId u = unwrapDistinct(ty);
        const TypeKind k = m_sema.types.kindOf(u);
        const uint32_t ps = ptrSize();
        if (k == TypeKind::Vec) {
            const TypeId elemTy = m_sema.types.vecInfo(u).elem;
            if (needsDrop(elemTy)) {
                const uint32_t esz = memTypeSize(elemTy);
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t lenLoc = allocLocal(ptrValType());
                const uint32_t dataLoc = allocLocal(ptrValType());
                const uint32_t elemPtrLoc = allocLocal(ptrValType());
                localGet(ptrLocal);
                ptrLoad(0U);
                localSet(dataLoc);
                localGet(ptrLocal);
                ptrLoad(ps);
                localSet(lenLoc);
                localGet(dataLoc);
                ptrEqz();
                op(0x45U);
                op(0x04U);
                op(kBlockVoid);
                ptrConst(0U);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(lenLoc);
                ptrGeU();
                opUleb(0x0DU, 1U);
                localGet(dataLoc);
                localGet(idxLoc);
                if (esz != 1U) {
                    ptrConst(esz);
                    ptrMul();
                }
                ptrAdd();
                localSet(elemPtrLoc);
                emitDropPtr(elemPtrLoc, elemTy);
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
                op(0x0BU);
            }
            localGet(ptrLocal);
            ptrLoad(0U);
            opUleb(0x10U, m_freeFnIdx);
            emitMemzeroConst(ptrLocal, 3U * ps);
            return;
        }
        if (k == TypeKind::Table) {
            const auto& ti = m_sema.types.tableInfo(u);
            const size_t cn = ti.cols.size();
            bool anyColDrop = false;
            for (const auto& col : ti.cols) {
                if (needsDrop(col.type)) {
                    anyColDrop = true;
                    break;
                }
            }
            if (anyColDrop) {
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t lenLoc = allocLocal(ptrValType());
                const uint32_t aliveLoc = allocLocal(ptrValType());
                const uint32_t elemPtrLoc = allocLocal(ptrValType());
                localGet(ptrLocal);
                ptrLoad(0U);
                localSet(lenLoc);
                localGet(ptrLocal);
                ptrLoad(5U * ps);
                localSet(aliveLoc);
                localGet(aliveLoc);
                ptrEqz();
                op(0x45U);
                op(0x04U);
                op(kBlockVoid);
                ptrConst(0U);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(lenLoc);
                ptrGeU();
                opUleb(0x0DU, 1U);
                localGet(aliveLoc);
                localGet(idxLoc);
                ptrAdd();
                memOp(0x2DU, 0U, 0U); // i32.load8_u
                op(0x04U);
                op(kBlockVoid);
                for (size_t ci = 0; ci < cn; ++ci) {
                    const TypeId cty = ti.cols[ci].type;
                    if (needsDrop(cty)) {
                        const uint32_t csz = memTypeSize(cty);
                        localGet(ptrLocal);
                        ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                        localGet(idxLoc);
                        if (csz != 1U) {
                            ptrConst(csz);
                            ptrMul();
                        }
                        ptrAdd();
                        localSet(elemPtrLoc);
                        emitDropPtr(elemPtrLoc, cty);
                    }
                }
                op(0x0BU);
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
                op(0x0BU);
            }
            // Free _gen, _alive, _free_list, and all column buffers.
            localGet(ptrLocal);
            ptrLoad(4U * ps);
            opUleb(0x10U, m_freeFnIdx);
            localGet(ptrLocal);
            ptrLoad(5U * ps);
            opUleb(0x10U, m_freeFnIdx);
            localGet(ptrLocal);
            ptrLoad(6U * ps);
            opUleb(0x10U, m_freeFnIdx);
            for (size_t ci = 0; ci < cn; ++ci) {
                localGet(ptrLocal);
                ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                opUleb(0x10U, m_freeFnIdx);
            }
            emitMemzeroConst(ptrLocal, (9U + static_cast<uint32_t>(cn)) * ps);
            return;
        }
        if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(u);
            const auto sl = computeStructLayout(u);
            const uint32_t fieldPtrLoc = allocLocal(ptrValType());
            for (size_t i = si.fields.size(); i-- > 0;) {
                if (needsDrop(si.fields[i].type)) {
                    localGet(ptrLocal);
                    if (sl.fieldOffsets[i] > 0U) {
                        ptrConst(sl.fieldOffsets[i]);
                        ptrAdd();
                    }
                    localSet(fieldPtrLoc);
                    emitDropPtr(fieldPtrLoc, si.fields[i].type);
                }
            }
            return;
        }
        if (k == TypeKind::Tuple) {
            const auto& ti = m_sema.types.tupleInfo(u);
            std::vector<uint32_t> offs(ti.elems.size(), 0U);
            uint32_t off = 0U;
            for (size_t i = 0; i < ti.elems.size(); ++i) {
                off = alignUpU32(off, memTypeAlign(ti.elems[i]));
                offs[i] = off;
                off += memTypeSize(ti.elems[i]);
            }
            const uint32_t elemPtrLoc = allocLocal(ptrValType());
            for (size_t i = ti.elems.size(); i-- > 0;) {
                if (needsDrop(ti.elems[i])) {
                    localGet(ptrLocal);
                    if (offs[i] > 0U) {
                        ptrConst(offs[i]);
                        ptrAdd();
                    }
                    localSet(elemPtrLoc);
                    emitDropPtr(elemPtrLoc, ti.elems[i]);
                }
            }
            return;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(u);
            if (needsDrop(ai.elem) && ai.length > 0U) {
                const uint32_t esz = memTypeSize(ai.elem);
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t elemPtrLoc = allocLocal(ptrValType());
                ptrConst(ai.length);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                ptrEqz();
                opUleb(0x0DU, 1U);
                localGet(idxLoc);
                ptrConst(1U);
                ptrSub();
                localTee(idxLoc);
                if (esz != 1U) {
                    ptrConst(esz);
                    ptrMul();
                }
                localGet(ptrLocal);
                ptrAdd();
                localSet(elemPtrLoc);
                emitDropPtr(elemPtrLoc, ai.elem);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
            }
            return;
        }
        if (k == TypeKind::TableRow) {
            const TypeId tblTy = m_sema.types.tableRowTarget(u);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            const uint32_t colPtrLoc = allocLocal(ptrValType());
            for (size_t ci = ti.cols.size(); ci-- > 0;) {
                if (needsDrop(ti.cols[ci].type)) {
                    const uint32_t off = tableRowColOffset(u, ci);
                    localGet(ptrLocal);
                    if (off > 0U) {
                        ptrConst(off);
                        ptrAdd();
                    }
                    localSet(colPtrLoc);
                    emitDropPtr(colPtrLoc, ti.cols[ci].type);
                }
            }
            return;
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(u).inner;
            if (needsDrop(inner)) {
                const uint32_t poff = optionPayloadOffset(u);
                const uint32_t payPtrLoc = allocLocal(ptrValType());
                localGet(ptrLocal);
                memOp(0x2DU, 0U, 0U); // i32.load8_u
                op(0x04U);
                op(kBlockVoid);
                localGet(ptrLocal);
                if (poff > 0U) {
                    ptrConst(poff);
                    ptrAdd();
                }
                localSet(payPtrLoc);
                emitDropPtr(payPtrLoc, inner);
                localGet(ptrLocal);
                i32Const(0);
                memOp(0x3AU, 0U, 0U); // i32.store8
                op(0x0BU);
            }
        }
    }

    void emitDropLocal(uint32_t lid, TypeId ty)
    {
        if (!needsDrop(ty)) {
            return;
        }
        const uint32_t pLoc = allocLocal(ptrValType());
        if (auto it = m_localMemOff.find(lid); it != m_localMemOff.end()) {
            localGet(m_fpLocal);
            if (it->second > 0U) {
                ptrConst(it->second);
                ptrAdd();
            }
            localSet(pLoc);
            emitDropPtr(pLoc, ty);
        } else if (auto wit = m_localWasmIdx.find(lid); wit != m_localWasmIdx.end() && m_localIsPtrParam[lid]) {
            localGet(wit->second);
            localSet(pLoc);
            emitDropPtr(pLoc, ty);
        }
    }

    void emitCleanupsDownTo(size_t targetDepth)
    {
        for (size_t i = m_cleanups.size(); i > targetDepth;) {
            --i;
            emitDropLocal(m_cleanups[i].localId, m_cleanups[i].type);
        }
    }

    void emitDrainTempDrops(size_t targetDepth, bool popEntries = true)
    {
        for (size_t i = m_tempDrops.size(); i > targetDepth;) {
            --i;
            const auto item = m_tempDrops[i];
            localGet(item.ptrLocal);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            emitDropPtr(item.ptrLocal, item.type);
            ptrConst(0U);
            localSet(item.ptrLocal);
            op(0x0BU);
        }
        if (popEntries && m_tempDrops.size() > targetDepth) {
            m_tempDrops.resize(targetDepth);
        }
    }

    bool isProjectedPlace(NodeId cur) const
    {
        if (cur == kInvalidNode || cur >= m_ast.kinds.size()) {
            return false;
        }
        const NodeKind ck = m_ast.kinds[cur];
        if (ck == NodeKind::IndexExpr || ck == NodeKind::TupleIndexExpr) {
            return true;
        }
        if (ck == NodeKind::FieldExpr) {
            const TargetKind ftk = m_sema.nodeTargetKinds[cur];
            return ftk != TargetKind::OptionNone && ftk != TargetKind::EnumVariant && ftk != TargetKind::TableColField
                && ftk != TargetKind::IdNull && ftk != TargetKind::Const && ftk != TargetKind::SimdLane;
        }
        return false;
    }

    bool emitMoveToDest(NodeId expr, uint32_t dstPtrLocal, TypeId expectedTy)
    {
        NodeId cur = expr;
        while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::MoveExpr) {
            cur = m_ast.a[cur];
        }
        const TypeId ty = unwrapDistinct(expectedTy);
        const uint32_t sz = memTypeSize(ty);
        if (cur != kInvalidNode && needsDrop(ty)) {
            if (isPlaceExpr(cur) || isProjectedPlace(cur)) {
                const uint32_t srcTmp = allocLocal(ptrValType());
                if (!emitAddr(cur)) {
                    return false;
                }
                localSet(srcTmp);
                emitMemcpyConst(dstPtrLocal, srcTmp, sz);
                emitMemzeroConst(srcTmp, sz);
                return true;
            }
        }
        const uint32_t srcTmp = allocLocal(ptrValType());
        if (!emitExpr(cur, true)) {
            return false;
        }
        localSet(srcTmp);
        emitMemcpyConst(dstPtrLocal, srcTmp, sz);
        return true;
    }

    bool emitPtrFromExpr(NodeId expr, uint32_t& outPtrLocal)
    {
        if (!emitExpr(expr, true)) {
            return false;
        }
        const TypeId ety = unwrapDistinct(m_sema.nodeTypes[expr]);
        const uint8_t vt = wasmValType(ety);
        outPtrLocal = allocLocal(ptrValType());
        if (m_isMemory64) {
            if (vt == kValI32) {
                op(isSigned(ety) ? 0xACU : 0xADU);
            }
            localSet(outPtrLocal);
        } else {
            if (vt == kValI64) {
                const uint32_t tmp64 = allocLocal(kValI64);
                localTee(tmp64);
                i64Const(0xFFFFFFFFLL);
                op(0x56U); // i64.gt_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
                localGet(tmp64);
                op(0xA7U); // i32.wrap_i64
            }
            localSet(outPtrLocal);
        }
        return true;
    }

    bool emitSliceOrVecDataLen(Span sp, NodeId expr, uint32_t& outDataLoc, uint32_t& outLenLoc)
    {
        const TypeId ty = unwrapDistinct(m_sema.nodeTypes[expr]);
        const TypeKind k = m_sema.types.kindOf(ty);
        outDataLoc = allocLocal(ptrValType());
        outLenLoc = allocLocal(ptrValType());
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(ty);
            if (!emitAddr(expr)) {
                return false;
            }
            localSet(outDataLoc);
            ptrConst(ai.length);
            localSet(outLenLoc);
            return true;
        }
        if (k == TypeKind::ViewSlice || k == TypeKind::Str) {
            const uint32_t sPtr = allocLocal(ptrValType());
            if (!emitExpr(expr, true)) {
                return false;
            }
            localSet(sPtr);
            localGet(sPtr);
            ptrLoad(0U);
            localSet(outDataLoc);
            localGet(sPtr);
            ptrLoad(ptrSize());
            localSet(outLenLoc);
            return true;
        }
        if (k == TypeKind::Vec) {
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(expr)) {
                return false;
            }
            localSet(vPtr);
            localGet(vPtr);
            ptrLoad(0U);
            localSet(outDataLoc);
            localGet(vPtr);
            ptrLoad(ptrSize());
            localSet(outLenLoc);
            return true;
        }
        fail(sp, std::string("expected array, slice, or Vec in ") + targetTag());
        return false;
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
        m_cleanups.clear();
        m_tempDrops.clear();
        m_frameBytes = 0U;
        m_maxFrameAlign = 16U;
        m_savedSpLocal = 0U;
        m_blockDepth = 0U;
        m_hasSret = m_fnHasSret[fi];
        m_curFnIsTailCall = fn.isTailCall;
        m_curRetTy = unwrapDistinct(fn.returnType);

        uint32_t paramIdx = m_hasSret ? 1U : 0U;
        m_numParams = paramIdx + static_cast<uint32_t>(fn.params.size());

        // Map parameter locals and register owned parameters for RAII drop on exit.
        bool hasOwnedParams = false;
        for (const auto& p : fn.params) {
            const bool isPtr = (p.mode == ParamMode::Inout) || isAggregate(p.type);
            m_localWasmIdx[p.localId] = paramIdx++;
            m_localIsPtrParam[p.localId] = isPtr;
            if (isOwnedParam(p)) {
                m_cleanups.push_back(CleanupItem{p.localId, unwrapDistinct(p.type)});
                hasOwnedParams = true;
            }
        }

        const NodeId body = m_ast.d[fn.declNode];
        scanAddrTakenLocals(body);
        collectBodyDecls(body);

        m_frameBytes = alignUpU32(m_frameBytes, m_maxFrameAlign);
        if (m_frameBytes > 0U) {
            m_fpLocal = allocLocal(ptrValType());
            if (m_maxFrameAlign > 16U) {
                m_savedSpLocal = allocLocal(ptrValType());
            }
        }
        if (!m_hasSret && !isUnitOrNever(m_curRetTy) && (m_frameBytes > 0U || hasOwnedParams)) {
            m_retTmpLocal = allocLocal(wasmValType(m_curRetTy));
        }

        // Prologue: allocate shadow stack frame in linear memory with underflow & stack-floor guard.
        if (m_frameBytes > 0U) {
            if (m_maxFrameAlign > 16U) {
                globalGet(0U);
                localTee(m_savedSpLocal);
                ptrConst(m_frameBytes);
                ptrLtU(); // old_sp < frameBytes => underflow
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);

                localGet(m_savedSpLocal);
                ptrConst(m_frameBytes);
                ptrSub();
                ptrConst(~static_cast<uint64_t>(m_maxFrameAlign - 1U));
                ptrAnd();
                localTee(m_fpLocal);
                globalGet(1U); // $stack_floor
                ptrLtU(); // new_sp < stackFloor => stack overflow
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);

                localGet(m_fpLocal);
                globalSet(0U);
            } else {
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
        }

        const bool wantRetVal = !isUnitOrNever(m_curRetTy);
        if (!emitExpr(body, wantRetVal, /*inTailPos=*/true)) {
            return false;
        }

        // Handle fallthrough return value + function-level cleanups + shadow stack cleanup.
        const bool bodyEndsNever = (m_sema.nodeTypes[body] == kNeverType);
        if (bodyEndsNever) {
            op(0x00U); // unreachable (satisfies Wasm stack polymorphism after void if/else returns)
        } else {
            if (m_hasSret) {
                const uint32_t srcTmp = allocLocal(ptrValType());
                localSet(srcTmp);
                emitMemcpyConst(0U, srcTmp, memTypeSize(m_curRetTy));
                emitDrainTempDrops(0U);
                emitCleanupsDownTo(0U);
                emitRestoreSp();
            } else if (wantRetVal) {
                if (m_frameBytes > 0U || !m_cleanups.empty() || !m_tempDrops.empty()) {
                    const uint32_t rtLoc =
                        (m_frameBytes > 0U || hasOwnedParams) ? m_retTmpLocal : allocLocal(wasmValType(m_curRetTy));
                    localSet(rtLoc);
                    emitDrainTempDrops(0U);
                    emitCleanupsDownTo(0U);
                    emitRestoreSp();
                    localGet(rtLoc);
                }
            } else {
                emitDrainTempDrops(0U);
                emitCleanupsDownTo(0U);
                emitRestoreSp();
            }
        }
        m_tempDrops.clear();
        m_cleanups.clear();
        op(0x0BU); // function end

        outBody = encodeCurrentBody();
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
        if (k == NodeKind::FieldExpr && m_sema.nodeTargetKinds[id] != TargetKind::Const) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeKind btk = m_sema.types.kindOf(baseTy);
            if (btk == TypeKind::TableRow) {
                if (!emitAddr(base)) {
                    return false;
                }
                const TypeId tblTy = m_sema.types.tableRowTarget(baseTy);
                const auto& ti = m_sema.types.tableInfo(tblTy);
                for (size_t i = 0; i < ti.cols.size(); ++i) {
                    if (ti.cols[i].name == m_ast.names[id]) {
                        const uint32_t off = tableRowColOffset(baseTy, i);
                        if (off > 0U) {
                            ptrConst(off);
                            ptrAdd();
                        }
                        return true;
                    }
                }
                fail(m_ast.spans[id], std::string("column not found in ") + targetTag() + " table row");
                return false;
            }
            if (btk != TypeKind::Struct) {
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
        if (k == NodeKind::TupleIndexExpr) {
            const NodeId base = m_ast.a[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            if (m_sema.types.kindOf(baseTy) != TypeKind::Tuple) {
                fail(m_ast.spans[id], std::string("unsupported tuple index base in ") + targetTag());
                return false;
            }
            if (!emitAddr(base)) {
                return false;
            }
            const auto& ti = m_sema.types.tupleInfo(baseTy);
            const uint32_t idxVal = m_ast.b[id];
            uint32_t off = 0U;
            for (size_t i = 0; i < ti.elems.size(); ++i) {
                off = alignUpU32(off, memTypeAlign(ti.elems[i]));
                if (i == idxVal) {
                    if (off > 0U) {
                        ptrConst(off);
                        ptrAdd();
                    }
                    return true;
                }
                off += memTypeSize(ti.elems[i]);
            }
            fail(m_ast.spans[id], std::string("tuple index out of bounds in ") + targetTag());
            return false;
        }
        if (k == NodeKind::IndexExpr) {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            const TypeId baseTy = unwrapDistinct(m_sema.nodeTypes[base]);
            const TypeId elemTy = sliceElemType(baseTy);
            if (elemTy == kErrorType) {
                fail(m_ast.spans[id], std::string("unsupported index base in ") + targetTag());
                return false;
            }
            uint32_t dataLoc = 0U;
            uint32_t lenLoc = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], base, dataLoc, lenLoc)) {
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
                localGet(lenLoc);
                op(0x5AU); // i64.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
            } else if (idxVt == kValI64) {
                const uint32_t idx64 = allocLocal(kValI64);
                localTee(idx64);
                localGet(lenLoc);
                op(0xADU); // i64.extend_i32_u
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
                localGet(lenLoc);
                op(0x4FU); // i32.ge_u
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable
                op(0x0BU);
            }
            localGet(dataLoc);
            const uint32_t elemSz = memTypeSize(elemTy);
            emitCheckedMulPtrConst(idxPtr, elemSz);
            ptrAdd();
            return true;
        }
        // Rvalue aggregate expression already returns a linear-memory address. Register owning temps for drop.
        const TypeId idTy = unwrapDistinct(m_sema.nodeTypes[id]);
        if (isAggregate(idTy)) {
            if (!emitExpr(id, true)) {
                return false;
            }
            if (needsDrop(idTy)) {
                const uint32_t tmpPtr = allocLocal(ptrValType());
                localTee(tmpPtr);
                m_tempDrops.push_back(TempDropItem{tmpPtr, idTy});
            }
            return true;
        }
        fail(m_ast.spans[id], std::string("unsupported address expression in ") + targetTag());
        return false;
    }

    bool emitStmt(NodeId st, bool wantValue, bool inTailPos = false)
    {
        if (st == kInvalidNode) {
            return true;
        }
        const size_t tempFloor = m_tempDrops.size();
        if (!emitStmtInner(st, wantValue, inTailPos)) {
            if (m_tempDrops.size() > tempFloor) {
                m_tempDrops.resize(tempFloor);
            }
            return false;
        }
        if (m_tempDrops.size() > tempFloor) {
            const NodeKind sk = m_ast.kinds[st];
            const bool terminated =
                (sk == NodeKind::ReturnStmt || sk == NodeKind::BreakStmt || sk == NodeKind::ContinueStmt);
            if (!terminated) {
                if (sk == NodeKind::ExprStmt) {
                    const NodeId e = m_ast.a[st];
                    const TypeId ety = (e != kInvalidNode) ? unwrapDistinct(m_sema.nodeTypes[e]) : kUnitType;
                    if (m_sema.types.kindOf(ety) == TypeKind::Never) {
                        m_tempDrops.resize(tempFloor);
                        return true;
                    }
                    if (wantValue && !isUnitOrNever(ety)) {
                        const uint8_t vt = isAggregate(ety) ? ptrValType() : wasmValType(ety);
                        const uint32_t resLoc = allocLocal(vt);
                        localSet(resLoc);
                        emitDrainTempDrops(tempFloor);
                        localGet(resLoc);
                        return true;
                    }
                }
                emitDrainTempDrops(tempFloor);
            } else {
                m_tempDrops.resize(tempFloor);
            }
        }
        return true;
    }

    bool emitStmtInner(NodeId st, bool wantValue, bool inTailPos = false)
    {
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
                if (needsDrop(lhsTy)) {
                    const uint32_t rhsSlotTmp = allocLocal(ptrValType());
                    const uint32_t rhsOff = m_exprMemOff[st];
                    localGet(m_fpLocal);
                    if (rhsOff > 0U) {
                        ptrConst(rhsOff);
                        ptrAdd();
                    }
                    localSet(rhsSlotTmp);
                    if (!emitMoveToDest(rhs, rhsSlotTmp, lhsTy)) {
                        return false;
                    }
                    if (!emitAddr(lhs)) {
                        return false;
                    }
                    localSet(dstTmp);
                    emitDropPtr(dstTmp, lhsTy);
                    emitMemcpyConst(dstTmp, rhsSlotTmp, memTypeSize(lhsTy));
                    return true;
                }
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
                    if (!emitMoveToDest(val, 0U, m_curRetTy)) {
                        return false;
                    }
                }
                emitDrainTempDrops(0U, /*popEntries=*/false);
                emitCleanupsDownTo(0U);
                emitRestoreSp();
                op(0x0FU);
                return true;
            }
            if (val != kInvalidNode && !isUnitOrNever(m_curRetTy)) {
                if (!emitExpr(val, true, /*inTailPos=*/true)) {
                    return false;
                }
                if (m_frameBytes > 0U || !m_cleanups.empty() || !m_tempDrops.empty()) {
                    const uint32_t rtLoc = allocLocal(wasmValType(m_curRetTy));
                    localSet(rtLoc);
                    emitDrainTempDrops(0U, /*popEntries=*/false);
                    emitCleanupsDownTo(0U);
                    emitRestoreSp();
                    localGet(rtLoc);
                }
            } else {
                if (val != kInvalidNode) {
                    if (!emitExpr(val, false, /*inTailPos=*/true)) {
                        return false;
                    }
                }
                emitDrainTempDrops(0U, /*popEntries=*/false);
                emitCleanupsDownTo(0U);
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
            size_t targetCleanup = m_loops.back().cleanupDepth;
            size_t targetTemp = m_loops.back().tempDepth;
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        targetDepth = it->breakDepth;
                        targetCleanup = it->cleanupDepth;
                        targetTemp = it->tempDepth;
                        break;
                    }
                }
            }
            emitDrainTempDrops(targetTemp, /*popEntries=*/false);
            emitCleanupsDownTo(targetCleanup);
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
            size_t targetCleanup = m_loops.back().cleanupDepth;
            size_t targetTemp = m_loops.back().tempDepth;
            if (lbl != kInvalidSym) {
                for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
                    if (it->label == lbl) {
                        targetDepth = it->continueDepth;
                        targetCleanup = it->cleanupDepth;
                        targetTemp = it->tempDepth;
                        break;
                    }
                }
            }
            emitDrainTempDrops(targetTemp, /*popEntries=*/false);
            emitCleanupsDownTo(targetCleanup);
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
            localGet(m_fpLocal);
            if (m_localMemOff[lid] > 0U) {
                ptrConst(m_localMemOff[lid]);
                ptrAdd();
            }
            localSet(dstTmp);
            if (needsDrop(ty)) {
                if (!emitMoveToDest(init, dstTmp, ty)) {
                    return false;
                }
                m_cleanups.push_back(CleanupItem{lid, ty});
                return true;
            }
            const uint32_t srcTmp = allocLocal(ptrValType());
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
        const size_t rangeTempFloor = m_tempDrops.size();
        if (!emitExpr(m_ast.a[iter], true)) {
            m_tempDrops.resize(rangeTempFloor);
            return false;
        }
        localSet(curLocal);
        if (!emitExpr(m_ast.b[iter], true)) {
            m_tempDrops.resize(rangeTempFloor);
            return false;
        }
        localSet(endLocal);
        emitDrainTempDrops(rangeTempFloor);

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

        m_loops.push_back(LoopDepthInfo{m_ast.names[st], brkDepth, contDepth, m_cleanups.size(), m_tempDrops.size()});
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
        const size_t floor = m_cleanups.size();
        const TypeId blkTy = unwrapDistinct(m_sema.nodeTypes[id]);
        const bool blkProduces = !isUnitOrNever(blkTy);

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = m_ast.listPool[s + i];
            const bool isLast = (i + 1U == c);
            if (isLast && wantValue && blkProduces && needsDrop(blkTy) && isAggregate(blkTy)
                && m_ast.kinds[st] == NodeKind::ExprStmt) {
                const size_t tFloor = m_tempDrops.size();
                const uint32_t dstLoc = allocLocal(ptrValType());
                const uint32_t off = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (off > 0U) {
                    ptrConst(off);
                    ptrAdd();
                }
                localSet(dstLoc);
                if (!emitMoveToDest(m_ast.a[st], dstLoc, blkTy)) {
                    m_tempDrops.resize(tFloor);
                    m_cleanups.resize(floor);
                    return false;
                }
                emitDrainTempDrops(tFloor);
                emitCleanupsDownTo(floor);
                m_cleanups.resize(floor);
                localGet(dstLoc);
                return true;
            }
            const bool tailHere = inTailPos && isLast && (m_cleanups.size() == floor);
            if (!emitStmt(st, wantValue && isLast, tailHere)) {
                m_cleanups.resize(floor);
                return false;
            }
        }
        if (m_cleanups.size() > floor) {
            if (m_sema.nodeTypes[id] != kNeverType) {
                if (wantValue && blkProduces) {
                    const uint8_t vt = isAggregate(blkTy) ? ptrValType() : wasmValType(blkTy);
                    const uint32_t resLoc = allocLocal(vt);
                    localSet(resLoc);
                    emitCleanupsDownTo(floor);
                    localGet(resLoc);
                } else {
                    emitCleanupsDownTo(floor);
                }
            }
            m_cleanups.resize(floor);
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
        case NodeKind::MoveExpr: {
            if (isAggregate(ty) && needsDrop(ty)) {
                const uint32_t dstLoc = allocLocal(ptrValType());
                const uint32_t off = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (off > 0U) {
                    ptrConst(off);
                    ptrAdd();
                }
                localSet(dstLoc);
                if (!emitMoveToDest(m_ast.a[id], dstLoc, ty)) {
                    return false;
                }
                if (wantValue) {
                    localGet(dstLoc);
                } else {
                    emitDropPtr(dstLoc, ty);
                }
                return true;
            }
            return emitExpr(m_ast.a[id], wantValue, inTailPos);
        }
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
        case NodeKind::EmbedExpr:
            if (m_sema.nodeTargetKinds[id] != TargetKind::EmbedAsset) {
                fail(m_ast.spans[id], std::string("unresolved embedded asset in ") + targetTag());
                return false;
            }
            ok = emitEmbedValue(id, m_sema.nodeTargets[id]);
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
        case NodeKind::CoalesceExpr:
            ok = emitCoalesce(id, ty);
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
        case NodeKind::DotVariantExpr: {
            const TargetKind dtk = m_sema.nodeTargetKinds[id];
            if (dtk == TargetKind::OptionNone || dtk == TargetKind::IdNull) {
                const uint32_t baseTmp = allocLocal(ptrValType());
                const uint32_t slotOff = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (slotOff > 0U) {
                    ptrConst(slotOff);
                    ptrAdd();
                }
                localSet(baseTmp);
                emitMemzeroConst(baseTmp, memTypeSize(ty));
                localGet(baseTmp);
                ok = true;
            } else {
                fail(m_ast.spans[id], std::string("unsupported dot-variant expression in ") + targetTag());
                return false;
            }
            break;
        }
        case NodeKind::IndexExpr:
            ok = emitIndex(id, ty);
            break;
        case NodeKind::TupleIndexExpr:
            ok = emitAddr(id);
            if (ok && !isAggregate(ty)) {
                ok = emitLoadTyped(m_ast.spans[id], ty, 0U);
            }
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
            if (isAggregate(ty) && needsDrop(ty) && !isPlaceExpr(id) && !isProjectedPlace(id)) {
                const uint32_t dropTmp = allocLocal(ptrValType());
                localSet(dropTmp);
                emitDropPtr(dropTmp, ty);
            } else {
                op(0x1AU); // drop
            }
        }
        return true;
    }

    uint32_t internEmbedSliceHeader(uint32_t embedId)
    {
        if (const auto it = m_embedHeaderAddr.find(embedId); it != m_embedHeaderAddr.end()) {
            return it->second;
        }
        const uint32_t ps = ptrSize();
        auto padTo = [&](uint32_t align) {
            while ((m_dataSeg.size() % align) != 0U) {
                m_dataSeg.push_back(0U);
            }
        };
        auto appendPtrWord = [&](uint64_t val) {
            for (uint32_t b = 0U; b < ps; ++b) {
                m_dataSeg.push_back(static_cast<uint8_t>((val >> (b * 8U)) & 0xFFULL));
            }
        };
        padTo(ps);
        const uint32_t dataAddr = 1024U + static_cast<uint32_t>(m_dataSeg.size());
        uint64_t byteLen = 0ULL;
        if (embedId < m_sema.embeddedAssets.size()) {
            const auto& bytes = m_sema.embeddedAssets[embedId].bytes;
            byteLen = static_cast<uint64_t>(bytes.size());
            m_dataSeg.insert(m_dataSeg.end(), bytes.begin(), bytes.end());
        }
        padTo(ps);
        const uint32_t headerAddr = 1024U + static_cast<uint32_t>(m_dataSeg.size());
        appendPtrWord(static_cast<uint64_t>(dataAddr));
        appendPtrWord(byteLen);
        m_embedHeaderAddr[embedId] = headerAddr;
        return headerAddr;
    }

    bool internKernelSpirvSliceHeader(NodeId id, uint32_t kIdx, uint32_t& outHeaderAddr)
    {
        if (const auto it = m_kernelSpirvHeaderAddr.find(kIdx); it != m_kernelSpirvHeaderAddr.end()) {
            outHeaderAddr = it->second;
            return true;
        }
        if (kIdx >= m_sema.kernels.size()) {
            fail(m_ast.spans[id], std::string("invalid shader index for SPIR-V emission in ") + targetTag());
            return false;
        }
        if (!m_rvsdg) {
            m_rvsdg = std::make_unique<RvsdgModule>(buildAndOptimizeRvsdg(m_ast, m_strings, m_sema));
        }
        const uint32_t kFnIdx = m_sema.kernels[kIdx].fnIdx;
        uint32_t rvsdgIdx = std::numeric_limits<uint32_t>::max();
        for (uint32_t ri = 0; ri < static_cast<uint32_t>(m_rvsdg->functions.size()); ++ri) {
            if (m_rvsdg->functions[ri].fnIdx == kFnIdx) {
                rvsdgIdx = ri;
                break;
            }
        }
        if (rvsdgIdx == std::numeric_limits<uint32_t>::max()) {
            fail(m_ast.spans[id], std::string("failed to locate lowered RVSDG for shader in ") + targetTag());
            return false;
        }
        const SpirvEmitResult spv = emitKernelSpirv(*m_rvsdg, rvsdgIdx, m_sema, m_strings);
        if (!spv.ok) {
            fail(m_ast.spans[id], spv.error.empty() ? "failed to emit SPIR-V binary for shader" : spv.error);
            return false;
        }

        const uint32_t ps = ptrSize();
        const uint32_t wordAlign = std::max<uint32_t>(4U, ps);
        auto padTo = [&](uint32_t align) {
            while ((m_dataSeg.size() % align) != 0U) {
                m_dataSeg.push_back(0U);
            }
        };
        auto appendPtrWord = [&](uint64_t val) {
            for (uint32_t b = 0U; b < ps; ++b) {
                m_dataSeg.push_back(static_cast<uint8_t>((val >> (b * 8U)) & 0xFFULL));
            }
        };
        padTo(wordAlign);
        const uint32_t dataAddr = 1024U + static_cast<uint32_t>(m_dataSeg.size());
        for (uint32_t w : spv.words) {
            m_dataSeg.push_back(static_cast<uint8_t>(w & 0xFFU));
            m_dataSeg.push_back(static_cast<uint8_t>((w >> 8U) & 0xFFU));
            m_dataSeg.push_back(static_cast<uint8_t>((w >> 16U) & 0xFFU));
            m_dataSeg.push_back(static_cast<uint8_t>((w >> 24U) & 0xFFU));
        }
        padTo(ps);
        const uint32_t headerAddr = 1024U + static_cast<uint32_t>(m_dataSeg.size());
        appendPtrWord(static_cast<uint64_t>(dataAddr));
        appendPtrWord(static_cast<uint64_t>(spv.words.size()));
        m_kernelSpirvHeaderAddr[kIdx] = headerAddr;
        outHeaderAddr = headerAddr;
        return true;
    }

    bool emitEmbedValue(NodeId id, uint32_t embedId)
    {
        if (embedId >= m_sema.embeddedAssets.size()) {
            fail(m_ast.spans[id], std::string("invalid embedded asset id in ") + targetTag());
            return false;
        }
        const uint32_t headerAddr = internEmbedSliceHeader(embedId);
        ptrConst(static_cast<uint64_t>(headerAddr));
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
            if (ci.foldedValue.kind == ConstValue::Kind::Embed) {
                return emitEmbedValue(id, static_cast<uint32_t>(ci.foldedValue.unsignedVal));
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
            const size_t lhsFloor = m_tempDrops.size();
            if (!emitExpr(lhs, true)) {
                m_tempDrops.resize(lhsFloor);
                return false;
            }
            if (m_tempDrops.size() > lhsFloor) {
                const uint32_t condLoc = allocLocal(kValI32);
                localSet(condLoc);
                emitDrainTempDrops(lhsFloor);
                localGet(condLoc);
            }
            op(0x04U); // if (result i32)
            op(kValI32);
            ++m_blockDepth;
            const size_t rhsFloor = m_tempDrops.size();
            if (opKind == TokenKind::KwAnd) {
                if (!emitExpr(rhs, true)) {
                    m_tempDrops.resize(rhsFloor);
                    --m_blockDepth;
                    return false;
                }
                if (m_tempDrops.size() > rhsFloor) {
                    const uint32_t rLoc = allocLocal(kValI32);
                    localSet(rLoc);
                    emitDrainTempDrops(rhsFloor);
                    localGet(rLoc);
                }
                op(0x05U); // else
                i32Const(0);
            } else {
                i32Const(1);
                op(0x05U); // else
                if (!emitExpr(rhs, true)) {
                    m_tempDrops.resize(rhsFloor);
                    --m_blockDepth;
                    return false;
                }
                if (m_tempDrops.size() > rhsFloor) {
                    const uint32_t rLoc = allocLocal(kValI32);
                    localSet(rLoc);
                    emitDrainTempDrops(rhsFloor);
                    localGet(rLoc);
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

    bool emitCoalesce(NodeId id, TypeId ty)
    {
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId optTy = unwrapDistinct(m_sema.nodeTypes[lhs]);
        const uint32_t poff = optionPayloadOffset(optTy);
        const uint32_t optPtr = allocLocal(ptrValType());
        if (!emitExpr(lhs, true)) {
            return false;
        }
        localSet(optPtr);

        if (isAggregate(ty)) {
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t slotOff = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (slotOff > 0U) {
                ptrConst(slotOff);
                ptrAdd();
            }
            localSet(outLoc);
            localGet(optPtr);
            memOp(0x2DU, 0U, 0U); // i32.load8_u has_value
            op(0x04U);
            op(kBlockVoid);
            ++m_blockDepth;
            const uint32_t srcLoc = allocLocal(ptrValType());
            localGet(optPtr);
            if (poff > 0U) {
                ptrConst(poff);
                ptrAdd();
            }
            localSet(srcLoc);
            emitMemcpyConst(outLoc, srcLoc, memTypeSize(ty));
            if (needsDrop(ty)) {
                localGet(optPtr);
                i32Const(0);
                memOp(0x3AU, 0U, 0U); // clear has_value so payload moved cleanly
            }
            op(0x05U); // else
            const size_t rhsFloor = m_tempDrops.size();
            if (needsDrop(ty)) {
                if (!emitMoveToDest(rhs, outLoc, ty)) {
                    m_tempDrops.resize(rhsFloor);
                    --m_blockDepth;
                    return false;
                }
            } else {
                const uint32_t rhsLoc = allocLocal(ptrValType());
                if (!emitExpr(rhs, true)) {
                    m_tempDrops.resize(rhsFloor);
                    --m_blockDepth;
                    return false;
                }
                localSet(rhsLoc);
                emitMemcpyConst(outLoc, rhsLoc, memTypeSize(ty));
            }
            emitDrainTempDrops(rhsFloor);
            op(0x0BU);
            --m_blockDepth;
            localGet(outLoc);
            return true;
        }

        const uint8_t vt = wasmValType(ty);
        localGet(optPtr);
        memOp(0x2DU, 0U, 0U); // i32.load8_u has_value
        op(0x04U);
        op(vt);
        ++m_blockDepth;
        localGet(optPtr);
        if (!emitLoadTyped(m_ast.spans[id], ty, poff)) {
            --m_blockDepth;
            return false;
        }
        op(0x05U); // else
        const size_t rhsFloor = m_tempDrops.size();
        if (!emitExpr(rhs, true)) {
            m_tempDrops.resize(rhsFloor);
            --m_blockDepth;
            return false;
        }
        if (m_tempDrops.size() > rhsFloor) {
            const uint32_t rLoc = allocLocal(vt);
            localSet(rLoc);
            emitDrainTempDrops(rhsFloor);
            localGet(rLoc);
        }
        op(0x0BU);
        --m_blockDepth;
        return true;
    }

    bool emitIf(NodeId id, TypeId ty, bool wantValue, bool inTailPos = false)
    {
        const size_t condFloor = m_tempDrops.size();
        if (!emitExpr(m_ast.a[id], true)) {
            m_tempDrops.resize(condFloor);
            return false;
        }
        if (m_tempDrops.size() > condFloor) {
            const uint32_t cLoc = allocLocal(kValI32);
            localSet(cLoc);
            emitDrainTempDrops(condFloor);
            localGet(cLoc);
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
        const size_t thenFloor = m_tempDrops.size();
        if (!emitExpr(m_ast.b[id], hasVal, branchTail)) {
            m_tempDrops.resize(thenFloor);
            --m_blockDepth;
            return false;
        }
        if (m_tempDrops.size() > thenFloor) {
            if (m_sema.nodeTypes[m_ast.b[id]] != kNeverType) {
                if (hasVal) {
                    const uint32_t rLoc = allocLocal(bt);
                    localSet(rLoc);
                    emitDrainTempDrops(thenFloor);
                    localGet(rLoc);
                } else {
                    emitDrainTempDrops(thenFloor);
                }
            } else {
                m_tempDrops.resize(thenFloor);
            }
        }
        if (hasElse) {
            op(0x05U); // else
            const size_t elseFloor = m_tempDrops.size();
            if (!emitExpr(m_ast.c[id], hasVal, branchTail)) {
                m_tempDrops.resize(elseFloor);
                --m_blockDepth;
                return false;
            }
            if (m_tempDrops.size() > elseFloor) {
                if (m_sema.nodeTypes[m_ast.c[id]] != kNeverType) {
                    if (hasVal) {
                        const uint32_t rLoc = allocLocal(bt);
                        localSet(rLoc);
                        emitDrainTempDrops(elseFloor);
                        localGet(rLoc);
                    } else {
                        emitDrainTempDrops(elseFloor);
                    }
                } else {
                    m_tempDrops.resize(elseFloor);
                }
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

        m_loops.push_back(LoopDepthInfo{m_ast.names[id], brkDepth, contDepth, m_cleanups.size(), m_tempDrops.size()});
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
            || tk == TargetKind::SimdSum || tk == TargetKind::SimdBitmask || tk == TargetKind::SimdSelect
            || tk == TargetKind::SimdShl || tk == TargetKind::SimdShr || tk == TargetKind::SimdRotl
            || tk == TargetKind::SimdRotr || tk == TargetKind::SimdShuffle) {
            return emitSimdCall(id, ty);
        }

        if (tk == TargetKind::BuiltinSizeOf) {
            ptrConst(memTypeSize(static_cast<TypeId>(target)));
            return true;
        }
        if (tk == TargetKind::BuiltinAlignOf) {
            ptrConst(memTypeAlign(static_cast<TypeId>(target)));
            return true;
        }
        if (tk == TargetKind::BuiltinOffsetOf && target < m_sema.constBuiltinValues.size()) {
            ptrConst(m_sema.constBuiltinValues[target]);
            return true;
        }
        if (tk == TargetKind::BuiltinHasAttr) {
            i32Const(target != 0U ? 1 : 0);
            return true;
        }
        if ((tk == TargetKind::DistinctNew || tk == TargetKind::DistinctRaw) && argCount == 1U) {
            return emitExpr(m_ast.a[m_ast.listPool[argStart]], true);
        }
        if (tk == TargetKind::OptionSome && argCount == 1U) {
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart]];
            const TypeId innerTy = m_sema.types.optionInfo(ty).inner;
            const uint32_t poff = optionPayloadOffset(ty);
            const uint32_t baseTmp = allocLocal(ptrValType());
            const uint32_t slotOff = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (slotOff > 0U) {
                ptrConst(slotOff);
                ptrAdd();
            }
            localSet(baseTmp);
            emitMemzeroConst(baseTmp, memTypeSize(ty));
            localGet(baseTmp);
            i32Const(1);
            memOp(0x3AU, 0U, 0U); // has_value = 1
            if (isAggregate(innerTy)) {
                const uint32_t dstTmp = allocLocal(ptrValType());
                localGet(baseTmp);
                if (poff > 0U) {
                    ptrConst(poff);
                    ptrAdd();
                }
                localSet(dstTmp);
                if (needsDrop(innerTy)) {
                    if (!emitMoveToDest(valExpr, dstTmp, innerTy)) {
                        return false;
                    }
                } else {
                    const uint32_t srcTmp = allocLocal(ptrValType());
                    if (!emitExpr(valExpr, true)) {
                        return false;
                    }
                    localSet(srcTmp);
                    emitMemcpyConst(dstTmp, srcTmp, memTypeSize(innerTy));
                }
            } else {
                localGet(baseTmp);
                if (!emitExpr(valExpr, true)) {
                    return false;
                }
                if (!emitStoreTyped(m_ast.spans[id], innerTy, poff)) {
                    return false;
                }
            }
            localGet(baseTmp);
            return true;
        }

        if ((tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr) && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            uint32_t dataLoc = 0U;
            uint32_t lenLoc = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], argExpr, dataLoc, lenLoc)) {
                return false;
            }
            localGet(dataLoc);
            if (!m_isMemory64) {
                op(0xADU); // i64.extend_i32_u
            }
            return true;
        }
        if (tk == TargetKind::SysCStrPtr && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            if (!emitExpr(argExpr, true)) {
                return false;
            }
            if (!m_isMemory64) {
                op(0xADU); // i64.extend_i32_u
            }
            return true;
        }
        if ((tk == TargetKind::SysRawCopyFrom || tk == TargetKind::SysRawCopyTo) && argCount == 3U) {
            const bool isFrom = (tk == TargetKind::SysRawCopyFrom);
            const NodeId sliceExpr = m_ast.a[m_ast.listPool[argStart + (isFrom ? 0U : 1U)]];
            const NodeId rawAddrExpr = m_ast.a[m_ast.listPool[argStart + (isFrom ? 1U : 0U)]];
            const NodeId lenExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], sliceExpr, sData, sLen)) {
                return false;
            }
            const uint32_t raw64 = allocLocal(kValI64);
            if (!emitExpr(rawAddrExpr, true)) {
                return false;
            }
            localSet(raw64);
            uint32_t cntPtr = 0U;
            if (!emitPtrFromExpr(lenExpr, cntPtr)) {
                return false;
            }
            const uint32_t rawPtr = allocLocal(ptrValType());
            const uint32_t resLoc = allocLocal(ptrValType());
            ptrConst(0U);
            localSet(resLoc);
            op(0x02U); // block $fail
            op(kBlockVoid);
            if (!m_isMemory64) {
                localGet(raw64);
                i64Const(0xFFFFFFFFLL);
                op(0x56U); // i64.gt_u
                opUleb(0x0DU, 0U);
                localGet(raw64);
                op(0xA7U); // i32.wrap_i64
                localSet(rawPtr);
            } else {
                localGet(raw64);
                localSet(rawPtr);
            }
            localGet(cntPtr);
            ptrEqz();
            opUleb(0x0DU, 0U);
            localGet(rawPtr);
            ptrEqz();
            opUleb(0x0DU, 0U);
            localGet(sData);
            ptrEqz();
            opUleb(0x0DU, 0U);
            localGet(cntPtr);
            localGet(sLen);
            ptrGtU();
            opUleb(0x0DU, 0U);
            localGet(rawPtr);
            localGet(cntPtr);
            ptrAdd();
            localGet(rawPtr);
            ptrLtU();
            opUleb(0x0DU, 0U);
            localGet(sData);
            localGet(cntPtr);
            ptrAdd();
            localGet(sData);
            ptrLtU();
            opUleb(0x0DU, 0U);
            if (isFrom) {
                localGet(sData);
                localGet(rawPtr);
            } else {
                localGet(rawPtr);
                localGet(sData);
            }
            localGet(cntPtr);
            emitMemCopyOp();
            localGet(cntPtr);
            localSet(resLoc);
            op(0x0BU); // end $fail
            localGet(resLoc);
            return true;
        }

        if (tk == TargetKind::SysCaptureBacktrace && argCount == 1U) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], argExpr, sData, sLen)) {
                return false;
            }
            ptrConst(0U);
            return true;
        }

        if (tk == TargetKind::KernelSpirv) {
            uint32_t headerAddr = 0U;
            if (!internKernelSpirvSliceHeader(id, target, headerAddr)) {
                return false;
            }
            ptrConst(static_cast<uint64_t>(headerAddr));
            return true;
        }

        if (tk == TargetKind::KernelDispatchCpu) {
            fail(m_ast.spans[id], std::string(targetTag()) + " backend does not support 'Shader.dispatch_cpu'");
            return false;
        }

        if (tk == TargetKind::SliceLen || tk == TargetKind::SliceAsView || tk == TargetKind::SliceAsMut
            || tk == TargetKind::SliceSub || tk == TargetKind::SliceCopy || tk == TargetKind::SliceCopyAt
            || tk == TargetKind::SliceFill) {
            return emitSliceCall(id, ty);
        }

        if (tk == TargetKind::VecNew || tk == TargetKind::VecWithCapacity || tk == TargetKind::VecLen
            || tk == TargetKind::VecCapacity || tk == TargetKind::VecIsEmpty || tk == TargetKind::VecAsSlice
            || tk == TargetKind::VecAsMutSlice || tk == TargetKind::VecClear || tk == TargetKind::VecPop
            || tk == TargetKind::VecPush || tk == TargetKind::VecReserve || tk == TargetKind::VecResize
            || tk == TargetKind::VecExtendFromSlice) {
            return emitVecCall(id, ty);
        }

        if (tk == TargetKind::TableNew || tk == TargetKind::TableLen || tk == TargetKind::TablePush
            || tk == TargetKind::TableInsert || tk == TargetKind::TableRemove || tk == TargetKind::TableIsAlive
            || tk == TargetKind::TableGet) {
            return emitTableCall(id, ty);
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
                const NodeId argNode = m_ast.listPool[argStart + i];
                const NodeId argExpr = m_ast.a[argNode];
                const bool ownedMove = (i < callee.params.size()) && isOwnedParam(callee.params[i]);
                const bool byPtr = (i < callee.params.size())
                    && (callee.params[i].mode == ParamMode::Inout || isAggregate(callee.params[i].type));
                if (ownedMove) {
                    const uint32_t dstLoc = allocLocal(ptrValType());
                    const uint32_t argOff = m_exprMemOff[argNode];
                    localGet(m_fpLocal);
                    if (argOff > 0U) {
                        ptrConst(argOff);
                        ptrAdd();
                    }
                    localSet(dstLoc);
                    if (!emitMoveToDest(argExpr, dstLoc, callee.params[i].type)) {
                        return false;
                    }
                    localGet(dstLoc);
                } else if (byPtr) {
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

    bool emitSliceCall(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t argStart = m_ast.a[id];
        const uint32_t ps = ptrSize();

        if (tk == TargetKind::SliceLen) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            uint32_t dataLoc = 0U;
            uint32_t lenLoc = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], argExpr, dataLoc, lenLoc)) {
                return false;
            }
            localGet(lenLoc);
            return true;
        }
        if (tk == TargetKind::SliceAsView || tk == TargetKind::SliceAsMut) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart]];
            uint32_t dataLoc = 0U;
            uint32_t lenLoc = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], argExpr, dataLoc, lenLoc)) {
                return false;
            }
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localTee(outLoc);
            localGet(dataLoc);
            ptrStore(0U);
            localGet(outLoc);
            localGet(lenLoc);
            ptrStore(ps);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::SliceSub) {
            const NodeId sExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId loExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId hiExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const TypeId elemTy = sliceElemType(ty);
            const uint32_t esz = memTypeSize(elemTy);
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], sExpr, sData, sLen)) {
                return false;
            }
            uint32_t loLoc = 0U;
            uint32_t hiLoc = 0U;
            if (!emitPtrFromExpr(loExpr, loLoc) || !emitPtrFromExpr(hiExpr, hiLoc)) {
                return false;
            }
            // Trap if lo > hi || hi > sLen
            localGet(loLoc);
            localGet(hiLoc);
            ptrGtU();
            localGet(hiLoc);
            localGet(sLen);
            ptrGtU();
            op(0x72U); // i32.or
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);

            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localTee(outLoc);
            localGet(sData);
            emitCheckedMulPtrConst(loLoc, esz);
            ptrAdd();
            ptrStore(0U);
            localGet(outLoc);
            localGet(hiLoc);
            localGet(loLoc);
            ptrSub();
            ptrStore(ps);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::SliceCopy) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId elemTy = static_cast<TypeId>(m_sema.nodeTargets[id]);
            const uint32_t esz = memTypeSize(elemTy);
            uint32_t dData = 0U;
            uint32_t dLen = 0U;
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], dstExpr, dData, dLen)
                || !emitSliceOrVecDataLen(m_ast.spans[id], srcExpr, sData, sLen)) {
                return false;
            }
            const uint32_t cntLoc = allocLocal(ptrValType());
            localGet(dLen);
            localGet(sLen);
            ptrLtU();
            op(0x04U);
            op(ptrValType());
            localGet(dLen);
            op(0x05U);
            localGet(sLen);
            op(0x0BU);
            localTee(cntLoc);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            localGet(dData);
            localGet(sData);
            emitCheckedMulPtrConst(cntLoc, esz);
            emitMemCopyOp();
            op(0x0BU);
            localGet(cntLoc);
            return true;
        }
        if (tk == TargetKind::SliceCopyAt) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId dstOffExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const NodeId srcOffExpr = m_ast.a[m_ast.listPool[argStart + 3U]];
            const NodeId cntExpr = m_ast.a[m_ast.listPool[argStart + 4U]];
            const TypeId elemTy = static_cast<TypeId>(m_sema.nodeTargets[id]);
            const uint32_t esz = memTypeSize(elemTy);
            uint32_t dData = 0U;
            uint32_t dLen = 0U;
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            uint32_t dOff = 0U;
            uint32_t sOff = 0U;
            uint32_t cnt = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], dstExpr, dData, dLen) || !emitPtrFromExpr(dstOffExpr, dOff)
                || !emitSliceOrVecDataLen(m_ast.spans[id], srcExpr, sData, sLen) || !emitPtrFromExpr(srcOffExpr, sOff)
                || !emitPtrFromExpr(cntExpr, cnt)) {
                return false;
            }
            // Overflow-safe bounds checks: cnt > dLen || dOff > dLen - cnt || cnt > sLen || sOff > sLen - cnt
            localGet(cnt);
            localGet(dLen);
            ptrGtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(dOff);
            localGet(dLen);
            localGet(cnt);
            ptrSub();
            ptrGtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(cnt);
            localGet(sLen);
            ptrGtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(sOff);
            localGet(sLen);
            localGet(cnt);
            ptrSub();
            ptrGtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);

            localGet(cnt);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            localGet(dData);
            emitCheckedMulPtrConst(dOff, esz);
            ptrAdd();
            localGet(sData);
            emitCheckedMulPtrConst(sOff, esz);
            ptrAdd();
            emitCheckedMulPtrConst(cnt, esz);
            emitMemCopyOp();
            op(0x0BU);
            return true;
        }
        if (tk == TargetKind::SliceFill) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const TypeId elemTy = unwrapDistinct(static_cast<TypeId>(m_sema.nodeTargets[id]));
            const uint32_t esz = memTypeSize(elemTy);
            uint32_t dData = 0U;
            uint32_t dLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], dstExpr, dData, dLen)) {
                return false;
            }
            if (isAggregate(elemTy)) {
                const uint32_t valPtr = allocLocal(ptrValType());
                if (!emitExpr(valExpr, true)) {
                    return false;
                }
                localSet(valPtr);
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t elemDst = allocLocal(ptrValType());
                ptrConst(0U);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(dLen);
                ptrGeU();
                opUleb(0x0DU, 1U);
                localGet(dData);
                localGet(idxLoc);
                if (esz != 1U) {
                    ptrConst(esz);
                    ptrMul();
                }
                ptrAdd();
                localSet(elemDst);
                emitMemcpyConst(elemDst, valPtr, esz);
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
                return true;
            }
            const uint32_t valLoc = allocLocal(wasmValType(elemTy));
            if (!emitExpr(valExpr, true)) {
                return false;
            }
            localSet(valLoc);
            if (esz == 1U) {
                localGet(dLen);
                ptrEqz();
                op(0x45U);
                op(0x04U);
                op(kBlockVoid);
                localGet(dData);
                localGet(valLoc);
                localGet(dLen);
                emitMemFillOp();
                op(0x0BU);
                return true;
            }
            const uint32_t idxLoc = allocLocal(ptrValType());
            ptrConst(0U);
            localSet(idxLoc);
            op(0x02U);
            op(kBlockVoid);
            op(0x03U);
            op(kBlockVoid);
            localGet(idxLoc);
            localGet(dLen);
            ptrGeU();
            opUleb(0x0DU, 1U);
            localGet(dData);
            localGet(idxLoc);
            ptrConst(esz);
            ptrMul();
            ptrAdd();
            localGet(valLoc);
            if (!emitStoreTyped(m_ast.spans[id], elemTy, 0U)) {
                return false;
            }
            localGet(idxLoc);
            ptrConst(1U);
            ptrAdd();
            localSet(idxLoc);
            opUleb(0x0CU, 0U);
            op(0x0BU);
            op(0x0BU);
            return true;
        }
        return false;
    }

    bool emitVecCall(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const TypeId vecTy = unwrapDistinct(static_cast<TypeId>(m_sema.nodeTargets[id]));
        const TypeId elemTy = unwrapDistinct(m_sema.types.vecInfo(vecTy).elem);
        const uint32_t esz = memTypeSize(elemTy);
        const uint32_t eal = std::max<uint32_t>(memTypeAlign(elemTy), 16U);
        const uint32_t argStart = m_ast.a[id];
        const uint32_t ps = ptrSize();

        if (tk == TargetKind::VecNew) {
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localSet(outLoc);
            emitMemzeroConst(outLoc, 3U * ps);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::VecWithCapacity) {
            uint32_t capLoc = 0U;
            if (!emitPtrFromExpr(m_ast.a[m_ast.listPool[argStart]], capLoc)) {
                return false;
            }
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localSet(outLoc);
            emitMemzeroConst(outLoc, 3U * ps);
            localGet(capLoc);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            localGet(outLoc);
            localGet(capLoc);
            ptrConst(esz);
            ptrConst(eal);
            opUleb(0x10U, m_vecReserveFnIdx);
            op(0x0BU);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::VecLen || tk == TargetKind::VecCapacity || tk == TargetKind::VecIsEmpty) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            localGet(vPtr);
            if (tk == TargetKind::VecCapacity) {
                ptrLoad(2U * ps);
            } else {
                ptrLoad(ps);
                if (tk == TargetKind::VecIsEmpty) {
                    ptrEqz();
                }
            }
            return true;
        }
        if (tk == TargetKind::VecAsSlice || tk == TargetKind::VecAsMutSlice) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localTee(outLoc);
            localGet(vPtr);
            ptrLoad(0U);
            ptrStore(0U);
            localGet(outLoc);
            localGet(vPtr);
            ptrLoad(ps);
            ptrStore(ps);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::VecClear) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            if (needsDrop(elemTy)) {
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t lenLoc = allocLocal(ptrValType());
                const uint32_t dataLoc = allocLocal(ptrValType());
                const uint32_t elemPtr = allocLocal(ptrValType());
                localGet(vPtr);
                ptrLoad(0U);
                localSet(dataLoc);
                localGet(vPtr);
                ptrLoad(ps);
                localSet(lenLoc);
                ptrConst(0U);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(lenLoc);
                ptrGeU();
                opUleb(0x0DU, 1U);
                localGet(dataLoc);
                localGet(idxLoc);
                if (esz != 1U) {
                    ptrConst(esz);
                    ptrMul();
                }
                ptrAdd();
                localSet(elemPtr);
                emitDropPtr(elemPtr, elemTy);
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
            }
            localGet(vPtr);
            ptrConst(0U);
            ptrStore(ps);
            return true;
        }
        if (tk == TargetKind::VecPop) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localSet(outLoc);
            emitMemzeroConst(outLoc, memTypeSize(ty));
            const uint32_t lenLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(ps);
            localTee(lenLoc);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            localGet(lenLoc);
            ptrConst(1U);
            ptrSub();
            localSet(lenLoc);
            localGet(vPtr);
            localGet(lenLoc);
            ptrStore(ps);
            localGet(outLoc);
            i32Const(1);
            memOp(0x3AU, 0U, 0U); // has_value = 1
            const uint32_t poff = optionPayloadOffset(ty);
            const uint32_t dstLoc = allocLocal(ptrValType());
            const uint32_t srcLoc = allocLocal(ptrValType());
            localGet(outLoc);
            if (poff > 0U) {
                ptrConst(poff);
                ptrAdd();
            }
            localSet(dstLoc);
            localGet(vPtr);
            ptrLoad(0U);
            localGet(lenLoc);
            if (esz != 1U) {
                ptrConst(esz);
                ptrMul();
            }
            ptrAdd();
            localSet(srcLoc);
            emitMemcpyConst(dstLoc, srcLoc, esz);
            op(0x0BU);
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::VecReserve) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId extraExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            uint32_t extraLoc = 0U;
            if (!emitPtrFromExpr(extraExpr, extraLoc)) {
                return false;
            }
            const uint32_t needLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(ps);
            localGet(extraLoc);
            ptrAdd();
            localTee(needLoc);
            localGet(extraLoc);
            ptrLtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // overflow trap
            op(0x0BU);
            localGet(vPtr);
            localGet(needLoc);
            ptrConst(esz);
            ptrConst(eal);
            opUleb(0x10U, m_vecReserveFnIdx);
            return true;
        }
        if (tk == TargetKind::VecPush) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            const uint32_t lenLoc = allocLocal(ptrValType());
            const uint32_t needLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(ps);
            localTee(lenLoc);
            ptrConst(ptrMaxVal());
            ptrEq();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(lenLoc);
            ptrConst(1U);
            ptrAdd();
            localTee(needLoc);
            localGet(vPtr);
            ptrLoad(2U * ps);
            ptrGtU();
            op(0x04U);
            op(kBlockVoid);
            localGet(vPtr);
            localGet(needLoc);
            ptrConst(esz);
            ptrConst(eal);
            opUleb(0x10U, m_vecReserveFnIdx);
            op(0x0BU);

            const uint32_t dstLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(0U);
            localGet(lenLoc);
            if (esz != 1U) {
                ptrConst(esz);
                ptrMul();
            }
            ptrAdd();
            localSet(dstLoc);

            if (isAggregate(elemTy)) {
                if (needsDrop(elemTy)) {
                    if (!emitMoveToDest(valExpr, dstLoc, elemTy)) {
                        return false;
                    }
                } else {
                    const uint32_t srcLoc = allocLocal(ptrValType());
                    if (!emitExpr(valExpr, true)) {
                        return false;
                    }
                    localSet(srcLoc);
                    emitMemcpyConst(dstLoc, srcLoc, esz);
                }
            } else {
                localGet(dstLoc);
                if (!emitExpr(valExpr, true)) {
                    return false;
                }
                if (!emitStoreTyped(m_ast.spans[id], elemTy, 0U)) {
                    return false;
                }
            }
            localGet(vPtr);
            localGet(needLoc);
            ptrStore(ps);
            return true;
        }
        if (tk == TargetKind::VecResize) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId newLenExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId fillExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            uint32_t newLenLoc = 0U;
            if (!emitPtrFromExpr(newLenExpr, newLenLoc)) {
                return false;
            }
            const bool aggElem = isAggregate(elemTy);
            const uint32_t fillValLoc = allocLocal(aggElem ? ptrValType() : wasmValType(elemTy));
            if (!emitExpr(fillExpr, true)) {
                return false;
            }
            localSet(fillValLoc);
            const uint32_t oldLenLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(ps);
            localTee(oldLenLoc);
            localGet(newLenLoc);
            ptrLtU();
            op(0x04U);
            op(kBlockVoid);
            // Grow: reserve newLen and fill [oldLen..newLen).
            localGet(vPtr);
            localGet(newLenLoc);
            ptrConst(esz);
            ptrConst(eal);
            opUleb(0x10U, m_vecReserveFnIdx);
            if (!aggElem && esz == 1U) {
                localGet(vPtr);
                ptrLoad(0U);
                localGet(oldLenLoc);
                ptrAdd();
                localGet(fillValLoc);
                localGet(newLenLoc);
                localGet(oldLenLoc);
                ptrSub();
                emitMemFillOp();
            } else {
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t dataLoc = allocLocal(ptrValType());
                localGet(vPtr);
                ptrLoad(0U);
                localSet(dataLoc);
                localGet(oldLenLoc);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(newLenLoc);
                ptrGeU();
                opUleb(0x0DU, 1U);
                if (aggElem) {
                    const uint32_t elemDst = allocLocal(ptrValType());
                    localGet(dataLoc);
                    localGet(idxLoc);
                    if (esz != 1U) {
                        ptrConst(esz);
                        ptrMul();
                    }
                    ptrAdd();
                    localSet(elemDst);
                    emitMemcpyConst(elemDst, fillValLoc, esz);
                } else {
                    localGet(dataLoc);
                    localGet(idxLoc);
                    if (esz != 1U) {
                        ptrConst(esz);
                        ptrMul();
                    }
                    ptrAdd();
                    localGet(fillValLoc);
                    if (!emitStoreTyped(m_ast.spans[id], elemTy, 0U)) {
                        return false;
                    }
                }
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
            }
            op(0x05U);
            // Shrink: drop [newLen..oldLen) if owning.
            if (needsDrop(elemTy)) {
                const uint32_t idxLoc = allocLocal(ptrValType());
                const uint32_t dataLoc = allocLocal(ptrValType());
                const uint32_t elemPtr = allocLocal(ptrValType());
                localGet(vPtr);
                ptrLoad(0U);
                localSet(dataLoc);
                localGet(newLenLoc);
                localSet(idxLoc);
                op(0x02U);
                op(kBlockVoid);
                op(0x03U);
                op(kBlockVoid);
                localGet(idxLoc);
                localGet(oldLenLoc);
                ptrGeU();
                opUleb(0x0DU, 1U);
                localGet(dataLoc);
                localGet(idxLoc);
                if (esz != 1U) {
                    ptrConst(esz);
                    ptrMul();
                }
                ptrAdd();
                localSet(elemPtr);
                emitDropPtr(elemPtr, elemTy);
                localGet(idxLoc);
                ptrConst(1U);
                ptrAdd();
                localSet(idxLoc);
                opUleb(0x0CU, 0U);
                op(0x0BU);
                op(0x0BU);
            }
            op(0x0BU);
            localGet(vPtr);
            localGet(newLenLoc);
            ptrStore(ps);
            return true;
        }
        if (tk == TargetKind::VecExtendFromSlice) {
            const NodeId vNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId srcExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t vPtr = allocLocal(ptrValType());
            if (!emitAddr(vNode)) {
                return false;
            }
            localSet(vPtr);
            uint32_t sData = 0U;
            uint32_t sLen = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], srcExpr, sData, sLen)) {
                return false;
            }
            localGet(sLen);
            ptrEqz();
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            const uint32_t oldLenLoc = allocLocal(ptrValType());
            const uint32_t newLenLoc = allocLocal(ptrValType());
            localGet(vPtr);
            ptrLoad(ps);
            localTee(oldLenLoc);
            localGet(sLen);
            ptrAdd();
            localTee(newLenLoc);
            localGet(oldLenLoc);
            ptrLtU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(vPtr);
            localGet(newLenLoc);
            ptrConst(esz);
            ptrConst(eal);
            opUleb(0x10U, m_vecReserveFnIdx);
            localGet(vPtr);
            ptrLoad(0U);
            emitCheckedMulPtrConst(oldLenLoc, esz);
            ptrAdd();
            localGet(sData);
            emitCheckedMulPtrConst(sLen, esz);
            emitMemCopyOp();
            localGet(vPtr);
            localGet(newLenLoc);
            ptrStore(ps);
            op(0x0BU);
            return true;
        }
        return false;
    }

    bool emitTableCall(NodeId id, TypeId ty)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const TypeId tblTy = unwrapDistinct(static_cast<TypeId>(m_sema.nodeTargets[id]));
        const auto& ti = m_sema.types.tableInfo(tblTy);
        const size_t cn = ti.cols.size();
        const uint32_t argStart = m_ast.a[id];
        const uint32_t ps = ptrSize();

        if (tk == TargetKind::TableNew) {
            const uint32_t argCount = m_ast.b[id];
            uint32_t capLoc = 0U;
            if (argCount >= 1U) {
                if (!emitPtrFromExpr(m_ast.a[m_ast.listPool[argStart]], capLoc)) {
                    return false;
                }
                localGet(capLoc);
                ptrEqz();
                op(0x04U);
                op(kBlockVoid);
                ptrConst(16U);
                localSet(capLoc);
                op(0x0BU);
            } else {
                capLoc = allocLocal(ptrValType());
                ptrConst(16U);
                localSet(capLoc);
            }

            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localSet(outLoc);
            emitMemzeroConst(outLoc, (9U + static_cast<uint32_t>(cn)) * ps);
            localGet(outLoc);
            localGet(capLoc);
            ptrStore(1U * ps); // cap

            // Allocate _gen (cap * 4) and _alive (cap, zeroed).
            localGet(outLoc);
            emitCheckedMulPtrConst(capLoc, 4U);
            ptrConst(4U);
            opUleb(0x10U, m_allocFnIdx);
            ptrStore(4U * ps);

            const uint32_t aliveLoc = allocLocal(ptrValType());
            localGet(capLoc);
            ptrConst(16U);
            opUleb(0x10U, m_allocFnIdx);
            localTee(aliveLoc);
            i32Const(0);
            localGet(capLoc);
            emitMemFillOp();
            localGet(outLoc);
            localGet(aliveLoc);
            ptrStore(5U * ps);

            // Allocate each SoA column buffer aligned to >= 16 bytes for v128 SIMD.
            for (size_t ci = 0; ci < cn; ++ci) {
                const uint32_t csz = memTypeSize(ti.cols[ci].type);
                const uint32_t cal = std::max<uint32_t>(memTypeAlign(ti.cols[ci].type), 16U);
                localGet(outLoc);
                emitCheckedMulPtrConst(capLoc, csz);
                ptrConst(cal);
                opUleb(0x10U, m_allocFnIdx);
                ptrStore((9U + static_cast<uint32_t>(ci)) * ps);
            }
            localGet(outLoc);
            return true;
        }
        if (tk == TargetKind::TableLen) {
            const NodeId tNode = m_ast.a[m_ast.listPool[argStart]];
            if (!emitAddr(tNode)) {
                return false;
            }
            ptrLoad(3U * ps); // _alive_count
            return true;
        }
        if (tk == TargetKind::TablePush || tk == TargetKind::TableInsert) {
            const bool isPush = (tk == TargetKind::TablePush);
            const NodeId tblNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId rowArgNode = m_ast.listPool[argStart + 1U];
            const NodeId rowNode = m_ast.a[rowArgNode];
            const TypeId rowTy = unwrapDistinct(m_sema.nodeTypes[rowNode]);
            const uint32_t tPtr = allocLocal(ptrValType());
            if (!emitAddr(tblNode)) {
                return false;
            }
            localSet(tPtr);

            const uint32_t rowPtr = allocLocal(ptrValType());
            if (needsDrop(rowTy)) {
                const uint32_t rOff = m_exprMemOff[rowArgNode];
                localGet(m_fpLocal);
                if (rOff > 0U) {
                    ptrConst(rOff);
                    ptrAdd();
                }
                localSet(rowPtr);
                if (!emitMoveToDest(rowNode, rowPtr, rowTy)) {
                    return false;
                }
            } else {
                if (!emitExpr(rowNode, true)) {
                    return false;
                }
                localSet(rowPtr);
            }

            const uint32_t slotLoc = allocLocal(ptrValType());
            const uint32_t genLoc = allocLocal(kValI32);
            const uint32_t reusedLoc = allocLocal(kValI32);
            i32Const(0);
            localSet(reusedLoc);

            if (!isPush) {
                // Reuse a free-list slot if _free_len > 0.
                const uint32_t flenLoc = allocLocal(ptrValType());
                localGet(tPtr);
                ptrLoad(7U * ps);
                localTee(flenLoc);
                ptrEqz();
                op(0x45U);
                op(0x04U);
                op(kBlockVoid);
                localGet(flenLoc);
                ptrConst(1U);
                ptrSub();
                localSet(flenLoc);
                localGet(tPtr);
                localGet(flenLoc);
                ptrStore(7U * ps);
                // slot = _free[flen] (u32 -> ptr)
                localGet(tPtr);
                ptrLoad(6U * ps);
                localGet(flenLoc);
                ptrConst(4U);
                ptrMul();
                ptrAdd();
                memOp(0x28U, 2U, 0U); // i32.load
                if (m_isMemory64) {
                    op(0xADU); // i64.extend_i32_u
                }
                localSet(slotLoc);
                // gen = _gen[slot]
                localGet(tPtr);
                ptrLoad(4U * ps);
                localGet(slotLoc);
                ptrConst(4U);
                ptrMul();
                ptrAdd();
                memOp(0x28U, 2U, 0U);
                localSet(genLoc);
                i32Const(1);
                localSet(reusedLoc);
                op(0x0BU);
            }

            // If not reused, append new slot (growing all buffers if len == cap).
            localGet(reusedLoc);
            op(0x45U);
            op(0x04U);
            op(kBlockVoid);
            const uint32_t lenLoc = allocLocal(ptrValType());
            const uint32_t capLoc = allocLocal(ptrValType());
            localGet(tPtr);
            ptrLoad(0U);
            localSet(lenLoc);
            if (!isPush && m_isMemory64) {
                localGet(lenLoc);
                i64Const(0xFFFFFFFFLL);
                op(0x5AU); // i64.ge_u (slot must fit in u32 for Id[T])
                op(0x04U);
                op(kBlockVoid);
                op(0x00U);
                op(0x0BU);
            }
            localGet(tPtr);
            ptrLoad(1U * ps);
            localSet(capLoc);
            localGet(lenLoc);
            localGet(capLoc);
            ptrGeU();
            op(0x04U);
            op(kBlockVoid);
            const uint32_t ncapLoc = allocLocal(ptrValType());
            localGet(capLoc);
            ptrConst(ptrHalfMaxVal());
            ptrGtU();
            op(0x04U);
            op(ptrValType());
            ptrConst(ptrMaxVal());
            op(0x05U);
            localGet(capLoc);
            ptrConst(1U);
            ptrShl();
            op(0x0BU);
            localSet(ncapLoc);
            localGet(ncapLoc);
            ptrConst(16U);
            ptrLtU();
            op(0x04U);
            op(kBlockVoid);
            ptrConst(16U);
            localSet(ncapLoc);
            op(0x0BU);
            localGet(ncapLoc);
            localGet(lenLoc);
            ptrLeU();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable if capacity cannot exceed len
            op(0x0BU);

            // Realloc _gen (ncap * 4)
            localGet(tPtr);
            localGet(tPtr);
            ptrLoad(4U * ps);
            emitCheckedMulPtrConst(ncapLoc, 4U);
            ptrConst(4U);
            opUleb(0x10U, m_reallocFnIdx);
            ptrStore(4U * ps);

            // Realloc _alive (ncap) and zero [cap..ncap)
            const uint32_t newAliveLoc = allocLocal(ptrValType());
            localGet(tPtr);
            ptrLoad(5U * ps);
            localGet(ncapLoc);
            ptrConst(16U);
            opUleb(0x10U, m_reallocFnIdx);
            localTee(newAliveLoc);
            localGet(capLoc);
            ptrAdd();
            i32Const(0);
            localGet(ncapLoc);
            localGet(capLoc);
            ptrSub();
            emitMemFillOp();
            localGet(tPtr);
            localGet(newAliveLoc);
            ptrStore(5U * ps);

            // Realloc each SoA column buffer aligned to >= 16 bytes.
            for (size_t ci = 0; ci < cn; ++ci) {
                const uint32_t csz = memTypeSize(ti.cols[ci].type);
                const uint32_t cal = std::max<uint32_t>(memTypeAlign(ti.cols[ci].type), 16U);
                localGet(tPtr);
                localGet(tPtr);
                ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                emitCheckedMulPtrConst(ncapLoc, csz);
                ptrConst(cal);
                opUleb(0x10U, m_reallocFnIdx);
                ptrStore((9U + static_cast<uint32_t>(ci)) * ps);
            }
            localGet(tPtr);
            localGet(ncapLoc);
            ptrStore(1U * ps);
            op(0x0BU); // end grow

            localGet(lenLoc);
            localSet(slotLoc);
            localGet(tPtr);
            localGet(lenLoc);
            ptrConst(1U);
            ptrAdd();
            ptrStore(0U);
            localGet(tPtr);
            ptrLoad(4U * ps);
            localGet(slotLoc);
            ptrConst(4U);
            ptrMul();
            ptrAdd();
            i32Const(1);
            memOp(0x36U, 2U, 0U);
            i32Const(1);
            localSet(genLoc);
            op(0x0BU); // end !reused

            // Mark alive[slot] = 1, alive_count += 1, epoch += 1.
            localGet(tPtr);
            ptrLoad(5U * ps);
            localGet(slotLoc);
            ptrAdd();
            i32Const(1);
            memOp(0x3AU, 0U, 0U);
            localGet(tPtr);
            localGet(tPtr);
            ptrLoad(3U * ps);
            ptrConst(1U);
            ptrAdd();
            ptrStore(3U * ps);
            localGet(tPtr);
            localGet(tPtr);
            ptrLoad(2U * ps);
            ptrConst(1U);
            ptrAdd();
            ptrStore(2U * ps);

            // Scatter row fields into SoA columns.
            const uint32_t dstColLoc = allocLocal(ptrValType());
            const uint32_t srcColLoc = allocLocal(ptrValType());
            for (size_t ci = 0; ci < cn; ++ci) {
                const TypeId cty = ti.cols[ci].type;
                const uint32_t csz = memTypeSize(cty);
                const uint32_t roff = tableRowColOffset(rowTy, ci);
                localGet(tPtr);
                ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                localGet(slotLoc);
                if (csz != 1U) {
                    ptrConst(csz);
                    ptrMul();
                }
                ptrAdd();
                localSet(dstColLoc);
                localGet(rowPtr);
                if (roff > 0U) {
                    ptrConst(roff);
                    ptrAdd();
                }
                localSet(srcColLoc);
                emitMemcpyConst(dstColLoc, srcColLoc, csz);
            }

            if (isPush) {
                if (!isUnitOrNever(ty)) {
                    localGet(slotLoc);
                }
                return true;
            }
            const uint32_t idOutLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localTee(idOutLoc);
            localGet(slotLoc);
            if (m_isMemory64) {
                op(0xA7U); // i32.wrap_i64
            }
            memOp(0x36U, 2U, 0U); // slot
            localGet(idOutLoc);
            localGet(genLoc);
            memOp(0x36U, 2U, 4U); // gen
            localGet(idOutLoc);
            return true;
        }
        if (tk == TargetKind::TableIsAlive || tk == TargetKind::TableGet || tk == TargetKind::TableRemove) {
            const bool isGet = (tk == TargetKind::TableGet);
            const bool isRemove = (tk == TargetKind::TableRemove);
            const NodeId tNode = m_ast.a[m_ast.listPool[argStart]];
            const NodeId idNode = m_ast.a[m_ast.listPool[argStart + 1U]];
            const uint32_t tPtr = allocLocal(ptrValType());
            if (!emitAddr(tNode)) {
                return false;
            }
            localSet(tPtr);
            const uint32_t idPtr = allocLocal(ptrValType());
            if (!emitExpr(idNode, true)) {
                return false;
            }
            localSet(idPtr);

            uint32_t optOutLoc = 0U;
            if (isGet) {
                optOutLoc = allocLocal(ptrValType());
                const uint32_t off = m_exprMemOff[id];
                localGet(m_fpLocal);
                if (off > 0U) {
                    ptrConst(off);
                    ptrAdd();
                }
                localSet(optOutLoc);
                emitMemzeroConst(optOutLoc, memTypeSize(ty));
            }
            const uint32_t aliveResLoc = allocLocal(kValI32);
            i32Const(0);
            localSet(aliveResLoc);

            const uint32_t slotPtr = allocLocal(ptrValType());
            const uint32_t genVal = allocLocal(kValI32);
            localGet(idPtr);
            memOp(0x28U, 2U, 0U);
            if (m_isMemory64) {
                op(0xADU); // i64.extend_i32_u
            }
            localSet(slotPtr);
            localGet(idPtr);
            memOp(0x28U, 2U, 4U);
            localSet(genVal);

            op(0x02U); // block $dead
            op(kBlockVoid);
            localGet(genVal);
            op(0x45U); // gen == 0
            opUleb(0x0DU, 0U);
            localGet(slotPtr);
            localGet(tPtr);
            ptrLoad(0U); // len
            ptrGeU();
            opUleb(0x0DU, 0U);
            localGet(tPtr);
            ptrLoad(5U * ps); // alive ptr
            ptrEqz();
            opUleb(0x0DU, 0U);
            localGet(tPtr);
            ptrLoad(5U * ps);
            localGet(slotPtr);
            ptrAdd();
            memOp(0x2DU, 0U, 0U);
            op(0x45U);
            opUleb(0x0DU, 0U);
            localGet(tPtr);
            ptrLoad(4U * ps); // gen ptr
            ptrEqz();
            opUleb(0x0DU, 0U);
            localGet(tPtr);
            ptrLoad(4U * ps);
            localGet(slotPtr);
            ptrConst(4U);
            ptrMul();
            ptrAdd();
            memOp(0x28U, 2U, 0U);
            localGet(genVal);
            op(0x47U); // i32.ne
            opUleb(0x0DU, 0U);

            i32Const(1);
            localSet(aliveResLoc);

            if (isGet) {
                const TypeId rowTy = m_sema.types.optionInfo(ty).inner;
                const uint32_t poff = optionPayloadOffset(ty);
                localGet(optOutLoc);
                i32Const(1);
                memOp(0x3AU, 0U, 0U);
                const uint32_t dstColLoc = allocLocal(ptrValType());
                const uint32_t srcColLoc = allocLocal(ptrValType());
                for (size_t ci = 0; ci < cn; ++ci) {
                    const uint32_t csz = memTypeSize(ti.cols[ci].type);
                    const uint32_t roff = tableRowColOffset(rowTy, ci);
                    localGet(optOutLoc);
                    if (poff + roff > 0U) {
                        ptrConst(poff + roff);
                        ptrAdd();
                    }
                    localSet(dstColLoc);
                    localGet(tPtr);
                    ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                    localGet(slotPtr);
                    if (csz != 1U) {
                        ptrConst(csz);
                        ptrMul();
                    }
                    ptrAdd();
                    localSet(srcColLoc);
                    emitMemcpyConst(dstColLoc, srcColLoc, csz);
                }
            } else if (isRemove) {
                // Drop owning columns at slot.
                const uint32_t elemPtr = allocLocal(ptrValType());
                for (size_t ci = 0; ci < cn; ++ci) {
                    const TypeId cty = ti.cols[ci].type;
                    if (needsDrop(cty)) {
                        const uint32_t csz = memTypeSize(cty);
                        localGet(tPtr);
                        ptrLoad((9U + static_cast<uint32_t>(ci)) * ps);
                        localGet(slotPtr);
                        if (csz != 1U) {
                            ptrConst(csz);
                            ptrMul();
                        }
                        ptrAdd();
                        localSet(elemPtr);
                        emitDropPtr(elemPtr, cty);
                    }
                }
                // Clear alive[slot], decrement alive_count, increment epoch.
                localGet(tPtr);
                ptrLoad(5U * ps);
                localGet(slotPtr);
                ptrAdd();
                i32Const(0);
                memOp(0x3AU, 0U, 0U);
                localGet(tPtr);
                localGet(tPtr);
                ptrLoad(3U * ps);
                ptrConst(1U);
                ptrSub();
                ptrStore(3U * ps);
                localGet(tPtr);
                localGet(tPtr);
                ptrLoad(2U * ps);
                ptrConst(1U);
                ptrAdd();
                ptrStore(2U * ps);

                // If gen < 0xFFFFFFFF, increment gen and push slot to free list.
                localGet(genVal);
                i32Const(static_cast<int32_t>(0xFFFFFFFFU));
                op(0x49U); // i32.lt_u
                op(0x04U);
                op(kBlockVoid);
                localGet(tPtr);
                ptrLoad(4U * ps);
                localGet(slotPtr);
                ptrConst(4U);
                ptrMul();
                ptrAdd();
                localGet(genVal);
                i32Const(1);
                op(0x6AU);
                memOp(0x36U, 2U, 0U);

                const uint32_t flenLoc = allocLocal(ptrValType());
                const uint32_t fcapLoc = allocLocal(ptrValType());
                localGet(tPtr);
                ptrLoad(7U * ps);
                localSet(flenLoc);
                localGet(tPtr);
                ptrLoad(8U * ps);
                localSet(fcapLoc);
                localGet(flenLoc);
                localGet(fcapLoc);
                ptrGeU();
                op(0x04U);
                op(kBlockVoid);
                const uint32_t nfcapLoc = allocLocal(ptrValType());
                localGet(fcapLoc);
                ptrConst(ptrHalfMaxVal());
                ptrGtU();
                op(0x04U);
                op(ptrValType());
                ptrConst(ptrMaxVal());
                op(0x05U);
                localGet(fcapLoc);
                ptrConst(1U);
                ptrShl();
                op(0x0BU);
                localSet(nfcapLoc);
                localGet(nfcapLoc);
                ptrConst(16U);
                ptrLtU();
                op(0x04U);
                op(kBlockVoid);
                ptrConst(16U);
                localSet(nfcapLoc);
                op(0x0BU);
                localGet(nfcapLoc);
                localGet(flenLoc);
                ptrLeU();
                op(0x04U);
                op(kBlockVoid);
                op(0x00U); // unreachable if free-list capacity cannot exceed flen
                op(0x0BU);
                localGet(tPtr);
                localGet(tPtr);
                ptrLoad(6U * ps);
                emitCheckedMulPtrConst(nfcapLoc, 4U);
                ptrConst(4U);
                opUleb(0x10U, m_reallocFnIdx);
                ptrStore(6U * ps);
                localGet(tPtr);
                localGet(nfcapLoc);
                ptrStore(8U * ps);
                op(0x0BU);

                localGet(tPtr);
                ptrLoad(6U * ps);
                localGet(flenLoc);
                ptrConst(4U);
                ptrMul();
                ptrAdd();
                localGet(slotPtr);
                if (m_isMemory64) {
                    op(0xA7U);
                }
                memOp(0x36U, 2U, 0U);
                localGet(tPtr);
                localGet(flenLoc);
                ptrConst(1U);
                ptrAdd();
                ptrStore(7U * ps);
                op(0x0BU);
            }
            op(0x0BU); // end $dead

            if (isGet) {
                localGet(optOutLoc);
            } else {
                localGet(aliveResLoc);
            }
            return true;
        }
        return false;
    }

    bool emitField(NodeId id, TypeId ty)
    {
        const TargetKind ftk = m_sema.nodeTargetKinds[id];
        if (ftk == TargetKind::Const) {
            return emitIdent(id, ty);
        }
        if (ftk == TargetKind::SimdLane) {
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
        if (ftk == TargetKind::TableColField) {
            const NodeId colAccess = m_ast.a[id];
            const NodeId tblNode = m_ast.a[colAccess];
            const uint32_t colIdx = m_sema.nodeTargets[id];
            const uint32_t ps = ptrSize();
            const uint32_t tPtr = allocLocal(ptrValType());
            if (!emitAddr(tblNode)) {
                return false;
            }
            localSet(tPtr);
            // Trap if table is not dense (_alive_count != len).
            localGet(tPtr);
            ptrLoad(3U * ps);
            localGet(tPtr);
            ptrLoad(0U);
            ptrNe();
            op(0x04U);
            op(kBlockVoid);
            op(0x00U); // unreachable
            op(0x0BU);

            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localTee(outLoc);
            localGet(tPtr);
            ptrLoad((9U + colIdx) * ps);
            ptrStore(0U);
            localGet(outLoc);
            localGet(tPtr);
            ptrLoad(0U);
            ptrStore(ps);
            localGet(outLoc);
            return true;
        }
        if (ftk == TargetKind::OptionNone || ftk == TargetKind::IdNull) {
            const uint32_t outLoc = allocLocal(ptrValType());
            const uint32_t off = m_exprMemOff[id];
            localGet(m_fpLocal);
            if (off > 0U) {
                ptrConst(off);
                ptrAdd();
            }
            localSet(outLoc);
            emitMemzeroConst(outLoc, memTypeSize(ty));
            localGet(outLoc);
            return true;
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
        const TypeKind tk = m_sema.types.kindOf(ty);
        if (tk != TypeKind::Struct && tk != TypeKind::TableRow) {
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

        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        const NodeId baseExpr = m_ast.d[id];
        const bool hasZeroed = (m_ast.flags[id] & kFlagZeroed) != 0;
        const uint32_t szTy = memTypeSize(ty);
        const uint32_t alTy = memTypeAlign(ty);
        const uint32_t baseStride = alignUpU32(std::max(szTy, 4U), std::max(alTy, 4U));
        if (tk == TypeKind::TableRow) {
            const TypeId tblTy = m_sema.types.tableRowTarget(ty);
            const auto& ti = m_sema.types.tableInfo(tblTy);
            std::vector<uint8_t> providedCols(ti.cols.size(), 0U);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = m_ast.listPool[s + i];
                const SymId fname = m_ast.names[fi];
                const NodeId fval = m_ast.a[fi];
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    if (ti.cols[k].name == fname) {
                        providedCols[k] = 1U;
                        const uint32_t foff = tableRowColOffset(ty, k);
                        const TypeId fty = ti.cols[k].type;
                        if (isAggregate(fty)) {
                            const uint32_t dstTmp = allocLocal(ptrValType());
                            localGet(baseTmp);
                            if (foff > 0U) {
                                ptrConst(foff);
                                ptrAdd();
                            }
                            localSet(dstTmp);
                            if (needsDrop(fty)) {
                                if (!emitMoveToDest(fval, dstTmp, fty)) {
                                    return false;
                                }
                            } else {
                                const uint32_t srcTmp = allocLocal(ptrValType());
                                if (!emitExpr(fval, true)) {
                                    return false;
                                }
                                localSet(srcTmp);
                                emitMemcpyConst(dstTmp, srcTmp, memTypeSize(fty));
                            }
                        } else {
                            localGet(baseTmp);
                            if (!emitExpr(fval, true)) {
                                return false;
                            }
                            if (!emitStoreTyped(m_ast.spans[fi], fty, foff)) {
                                return false;
                            }
                        }
                        break;
                    }
                }
            }
            if (baseExpr != kInvalidNode) {
                const uint32_t srcBaseTmp = allocLocal(ptrValType());
                const uint32_t srcOff = slotOff + baseStride;
                localGet(m_fpLocal);
                if (srcOff > 0U) {
                    ptrConst(srcOff);
                    ptrAdd();
                }
                localSet(srcBaseTmp);
                if (needsDrop(ty)) {
                    if (!emitMoveToDest(baseExpr, srcBaseTmp, ty)) {
                        return false;
                    }
                } else {
                    const uint32_t srcTmp = allocLocal(ptrValType());
                    if (!emitExpr(baseExpr, true)) {
                        return false;
                    }
                    localSet(srcTmp);
                    emitMemcpyConst(srcBaseTmp, srcTmp, szTy);
                }
                for (size_t k = 0; k < ti.cols.size(); ++k) {
                    const uint32_t foff = tableRowColOffset(ty, k);
                    const TypeId fty = ti.cols[k].type;
                    if (providedCols[k] == 0U) {
                        const uint32_t dstF = allocLocal(ptrValType());
                        localGet(baseTmp);
                        if (foff > 0U) {
                            ptrConst(foff);
                            ptrAdd();
                        }
                        localSet(dstF);
                        const uint32_t srcF = allocLocal(ptrValType());
                        localGet(srcBaseTmp);
                        if (foff > 0U) {
                            ptrConst(foff);
                            ptrAdd();
                        }
                        localSet(srcF);
                        emitMemcpyConst(dstF, srcF, memTypeSize(fty));
                    } else if (needsDrop(fty)) {
                        const uint32_t dropF = allocLocal(ptrValType());
                        localGet(srcBaseTmp);
                        if (foff > 0U) {
                            ptrConst(foff);
                            ptrAdd();
                        }
                        localSet(dropF);
                        emitDropPtr(dropF, fty);
                    }
                }
            }
            localGet(baseTmp);
            return true;
        }

        const auto& si = m_sema.types.structInfo(ty);
        const auto sl = computeStructLayout(ty);
        std::vector<uint8_t> providedFields(si.fields.size(), 0U);
        for (uint32_t i = 0; i < c; ++i) {
            const NodeId fi = m_ast.listPool[s + i];
            const SymId fname = m_ast.names[fi];
            const NodeId fval = m_ast.a[fi];
            for (size_t k = 0; k < si.fields.size() && k < sl.fieldOffsets.size(); ++k) {
                if (si.fields[k].name == fname) {
                    providedFields[k] = 1U;
                    const uint32_t foff = sl.fieldOffsets[k];
                    const TypeId fty = si.fields[k].type;
                    if (isAggregate(fty)) {
                        const uint32_t dstTmp = allocLocal(ptrValType());
                        localGet(baseTmp);
                        if (foff > 0U) {
                            ptrConst(foff);
                            ptrAdd();
                        }
                        localSet(dstTmp);
                        if (needsDrop(fty)) {
                            if (!emitMoveToDest(fval, dstTmp, fty)) {
                                return false;
                            }
                        } else {
                            const uint32_t srcTmp = allocLocal(ptrValType());
                            if (!emitExpr(fval, true)) {
                                return false;
                            }
                            localSet(srcTmp);
                            emitMemcpyConst(dstTmp, srcTmp, memTypeSize(fty));
                        }
                    } else {
                        localGet(baseTmp);
                        if (!emitExpr(fval, true)) {
                            return false;
                        }
                        if (!emitStoreTyped(m_ast.spans[fi], fty, foff)) {
                            return false;
                        }
                    }
                    break;
                }
            }
        }
        if (baseExpr != kInvalidNode) {
            const uint32_t srcBaseTmp = allocLocal(ptrValType());
            const uint32_t srcOff = slotOff + baseStride;
            localGet(m_fpLocal);
            if (srcOff > 0U) {
                ptrConst(srcOff);
                ptrAdd();
            }
            localSet(srcBaseTmp);
            if (needsDrop(ty)) {
                if (!emitMoveToDest(baseExpr, srcBaseTmp, ty)) {
                    return false;
                }
            } else {
                const uint32_t srcTmp = allocLocal(ptrValType());
                if (!emitExpr(baseExpr, true)) {
                    return false;
                }
                localSet(srcTmp);
                emitMemcpyConst(srcBaseTmp, srcTmp, szTy);
            }
            for (size_t k = 0; k < si.fields.size() && k < sl.fieldOffsets.size(); ++k) {
                const uint32_t foff = sl.fieldOffsets[k];
                const TypeId fty = si.fields[k].type;
                if (providedFields[k] == 0U) {
                    const uint32_t dstF = allocLocal(ptrValType());
                    localGet(baseTmp);
                    if (foff > 0U) {
                        ptrConst(foff);
                        ptrAdd();
                    }
                    localSet(dstF);
                    const uint32_t srcF = allocLocal(ptrValType());
                    localGet(srcBaseTmp);
                    if (foff > 0U) {
                        ptrConst(foff);
                        ptrAdd();
                    }
                    localSet(srcF);
                    emitMemcpyConst(dstF, srcF, memTypeSize(fty));
                } else if (needsDrop(fty)) {
                    const uint32_t dropF = allocLocal(ptrValType());
                    localGet(srcBaseTmp);
                    if (foff > 0U) {
                        ptrConst(foff);
                        ptrAdd();
                    }
                    localSet(dropF);
                    emitDropPtr(dropF, fty);
                }
            }
        } else if (!hasZeroed) {
            for (size_t k = 0; k < si.fields.size() && k < sl.fieldOffsets.size(); ++k) {
                if (providedFields[k] != 0U || si.fields[k].defaultExpr == kInvalidNode) {
                    continue;
                }
                const uint32_t foff = sl.fieldOffsets[k];
                const TypeId fty = si.fields[k].type;
                const NodeId defExpr = si.fields[k].defaultExpr;
                if (isAggregate(fty)) {
                    const uint32_t dstTmp = allocLocal(ptrValType());
                    localGet(baseTmp);
                    if (foff > 0U) {
                        ptrConst(foff);
                        ptrAdd();
                    }
                    localSet(dstTmp);
                    if (needsDrop(fty)) {
                        if (!emitMoveToDest(defExpr, dstTmp, fty)) {
                            return false;
                        }
                    } else {
                        const uint32_t srcTmp = allocLocal(ptrValType());
                        if (!emitExpr(defExpr, true)) {
                            return false;
                        }
                        localSet(srcTmp);
                        emitMemcpyConst(dstTmp, srcTmp, memTypeSize(fty));
                    }
                } else {
                    localGet(baseTmp);
                    if (!emitExpr(defExpr, true)) {
                        return false;
                    }
                    if (!emitStoreTyped(m_ast.spans[id], fty, foff)) {
                        return false;
                    }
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
                localGet(baseTmp);
                if (off > 0U) {
                    ptrConst(off);
                    ptrAdd();
                }
                localSet(dstTmp);
                if (needsDrop(ai.elem)) {
                    if (!emitMoveToDest(elemExpr, dstTmp, ai.elem)) {
                        return false;
                    }
                } else {
                    const uint32_t srcTmp = allocLocal(ptrValType());
                    if (!emitExpr(elemExpr, true)) {
                        return false;
                    }
                    localSet(srcTmp);
                    emitMemcpyConst(dstTmp, srcTmp, elemSz);
                }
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
        if (m_hasSret || !m_cleanups.empty() || !m_tempDrops.empty()) {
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
        const size_t tempFloor = m_tempDrops.size();
        std::vector<uint32_t> argLocs;
        argLocs.reserve(argCount);
        for (uint32_t i = 0; i < argCount; ++i) {
            const NodeId argExpr = m_ast.a[m_ast.listPool[argStart + i]];
            const bool hasParam = (i < callee.params.size());
            const bool byPtr =
                hasParam && (callee.params[i].mode == ParamMode::Inout || isAggregate(callee.params[i].type));
            const uint8_t argVt =
                byPtr ? ptrValType() : wasmValType(hasParam ? callee.params[i].type : m_sema.nodeTypes[argExpr]);
            const uint32_t argLoc = allocLocal(argVt);
            if (byPtr) {
                if (!emitAddr(argExpr)) {
                    m_tempDrops.resize(tempFloor);
                    return false;
                }
            } else {
                if (!emitExpr(argExpr, true)) {
                    m_tempDrops.resize(tempFloor);
                    return false;
                }
            }
            localSet(argLoc);
            argLocs.push_back(argLoc);
        }
        // Drain any owning rvalue temporaries created during argument evaluation while the caller's frame is still
        // live.
        if (m_tempDrops.size() > tempFloor) {
            emitDrainTempDrops(tempFloor);
        }
        // Restore caller shadow stack before tail call so deep recursion stays O(1) in both Wasm and shadow stack.
        emitRestoreSp();
        for (uint32_t loc : argLocs) {
            localGet(loc);
        }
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

    bool emitSimdSliceOffsetChecked(NodeId offExpr, uint32_t lenLoc, uint32_t lanes, uint32_t& outOffPtr)
    {
        // Trap if lanes > lenLoc BEFORE evaluating offExpr (matching self-hosted eval order).
        ptrConst(lanes);
        localGet(lenLoc);
        ptrGtU();
        op(0x04U);
        op(kBlockVoid);
        op(0x00U); // unreachable
        op(0x0BU);

        if (!emitExpr(offExpr, true)) {
            return false;
        }
        const TypeId offTy = unwrapDistinct(m_sema.nodeTypes[offExpr]);
        const uint8_t offVt = wasmValType(offTy);
        outOffPtr = allocLocal(ptrValType());

        if (m_isMemory64) {
            if (offVt == kValI32) {
                op(isSigned(offTy) ? 0xACU : 0xADU);
            }
            localTee(outOffPtr);
            localGet(lenLoc);
            i64Const(static_cast<int64_t>(lanes));
            op(0x7DU); // i64.sub
            op(0x56U); // i64.gt_u
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
        } else if (offVt == kValI64) {
            const uint32_t off64 = allocLocal(kValI64);
            localTee(off64);
            localGet(lenLoc);
            op(0xADU); // i64.extend_i32_u
            i64Const(static_cast<int64_t>(lanes));
            op(0x7DU); // i64.sub
            op(0x56U); // i64.gt_u
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
            localGet(off64);
            op(0xA7U); // i32.wrap_i64
            localSet(outOffPtr);
        } else {
            localTee(outOffPtr);
            localGet(lenLoc);
            i32Const(static_cast<int32_t>(lanes));
            op(0x6BU); // i32.sub
            op(0x4BU); // i32.gt_u
            op(0x04U);
            op(kBlockVoid);
            op(0x00U);
            op(0x0BU);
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
            uint32_t baseLocal = 0U;
            uint32_t lenLocal = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], srcExpr, baseLocal, lenLocal)) {
                return false;
            }
            uint32_t offPtr = 0U;
            if (!emitSimdSliceOffsetChecked(offExpr, lenLocal, sv.lanes, offPtr)) {
                return false;
            }
            localGet(baseLocal);
            emitCheckedMulPtrConst(offPtr, elemSz);
            ptrAdd();
            opSimdMem(0x00U, 0U, 0U); // v128.load (align=0 for arbitrary element offset)
            return true;
        }

        if (tk == TargetKind::SimdStore && argCount == 3U) {
            const NodeId dstExpr = m_ast.a[m_ast.listPool[argStart]];
            const NodeId offExpr = m_ast.a[m_ast.listPool[argStart + 1U]];
            const NodeId valExpr = m_ast.a[m_ast.listPool[argStart + 2U]];
            const uint32_t elemSz = memTypeSize(sv.elem);
            uint32_t baseLocal = 0U;
            uint32_t lenLocal = 0U;
            if (!emitSliceOrVecDataLen(m_ast.spans[id], dstExpr, baseLocal, lenLocal)) {
                return false;
            }
            uint32_t offPtr = 0U;
            if (!emitSimdSliceOffsetChecked(offExpr, lenLocal, sv.lanes, offPtr)) {
                return false;
            }
            localGet(baseLocal);
            emitCheckedMulPtrConst(offPtr, elemSz);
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

        if ((tk == TargetKind::SimdShl || tk == TargetKind::SimdShr || tk == TargetKind::SimdRotl
             || tk == TargetKind::SimdRotr)
            && argCount == 2U) {
            const bool isSigned = m_sema.types.isSignedInt(sv.elem);
            const uint32_t shlOp = (sv.lanes == 16U) ? 0x6BU
                : (sv.lanes == 8U)                   ? 0x8BU
                : (sv.lanes == 4U)                   ? 0xABU
                                                     : 0xCBU;
            const uint32_t shrUOp = (sv.lanes == 16U) ? 0x6DU
                : (sv.lanes == 8U)                    ? 0x8DU
                : (sv.lanes == 4U)                    ? 0xADU
                                                      : 0xCDU;
            const uint32_t shrSOp = (sv.lanes == 16U) ? 0x6CU
                : (sv.lanes == 8U)                    ? 0x8CU
                : (sv.lanes == 4U)                    ? 0xACU
                                                      : 0xCCU;
            const uint32_t bits = 128U / sv.lanes;
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            if (tk == TargetKind::SimdShl) {
                opSimd(shlOp);
                return true;
            }
            if (tk == TargetKind::SimdShr) {
                opSimd(isSigned ? shrSOp : shrUOp);
                return true;
            }
            const uint32_t cLoc = allocLocal(kValI32);
            const uint32_t vLoc = allocLocal(kValV128);
            localSet(cLoc);
            localSet(vLoc);
            const bool isRotr = (tk == TargetKind::SimdRotr);
            localGet(vLoc);
            if (isRotr) {
                localGet(cLoc);
                opSimd(shrUOp);
                localGet(vLoc);
                i32Const(static_cast<int32_t>(bits));
                localGet(cLoc);
                op(0x6BU); // i32.sub
                opSimd(shlOp);
            } else {
                localGet(cLoc);
                opSimd(shlOp);
                localGet(vLoc);
                i32Const(static_cast<int32_t>(bits));
                localGet(cLoc);
                op(0x6BU); // i32.sub
                opSimd(shrUOp);
            }
            opSimd(0x50U); // v128.or
            return true;
        }

        if (tk == TargetKind::SimdShuffle && argCount == 2U && sv.lanes == 16U) {
            if (!emitExpr(m_ast.a[m_ast.listPool[argStart]], true)
                || !emitExpr(m_ast.a[m_ast.listPool[argStart + 1U]], true)) {
                return false;
            }
            opSimd(0x0EU); // i8x16.swizzle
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
