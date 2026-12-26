// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SpirvEmit.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <unordered_map>

namespace Stria {
namespace {

// SPIR-V 1.3 binary header constants.
inline constexpr uint32_t kSpvMagic = 0x07230203U;
inline constexpr uint32_t kSpvVersion13 = 0x00010300U;
inline constexpr uint32_t kSpvGenerator = 0U;

// SPIR-V opcodes (verified against SPIRV-Tools unified1).
inline constexpr uint16_t kOpExtension = 10U;
inline constexpr uint16_t kOpExtInstImport = 11U;
inline constexpr uint16_t kOpExtInst = 12U;
inline constexpr uint16_t kOpMemoryModel = 14U;
inline constexpr uint16_t kOpEntryPoint = 15U;
inline constexpr uint16_t kOpExecutionMode = 16U;
inline constexpr uint16_t kOpCapability = 17U;
inline constexpr uint16_t kOpTypeVoid = 19U;
inline constexpr uint16_t kOpTypeBool = 20U;
inline constexpr uint16_t kOpTypeInt = 21U;
inline constexpr uint16_t kOpTypeFloat = 22U;
inline constexpr uint16_t kOpTypeVector = 23U;
inline constexpr uint16_t kOpTypeArray = 28U;
inline constexpr uint16_t kOpTypeRuntimeArray = 29U;
inline constexpr uint16_t kOpTypeStruct = 30U;
inline constexpr uint16_t kOpTypePointer = 32U;
inline constexpr uint16_t kOpTypeFunction = 33U;
inline constexpr uint16_t kOpConstantTrue = 41U;
inline constexpr uint16_t kOpConstantFalse = 42U;
inline constexpr uint16_t kOpConstant = 43U;
inline constexpr uint16_t kOpConstantComposite = 44U;
inline constexpr uint16_t kOpConstantNull = 46U;
inline constexpr uint16_t kOpFunction = 54U;
inline constexpr uint16_t kOpFunctionEnd = 56U;
inline constexpr uint16_t kOpVariable = 59U;
inline constexpr uint16_t kOpLoad = 61U;
inline constexpr uint16_t kOpStore = 62U;
inline constexpr uint16_t kOpAccessChain = 65U;
inline constexpr uint16_t kOpArrayLength = 68U;
inline constexpr uint16_t kOpDecorate = 71U;
inline constexpr uint16_t kOpMemberDecorate = 72U;
inline constexpr uint16_t kOpCompositeConstruct = 80U;
inline constexpr uint16_t kOpCompositeExtract = 81U;
inline constexpr uint16_t kOpConvertFToU = 109U;
inline constexpr uint16_t kOpConvertFToS = 110U;
inline constexpr uint16_t kOpConvertSToF = 111U;
inline constexpr uint16_t kOpConvertUToF = 112U;
inline constexpr uint16_t kOpBitcast = 124U;
inline constexpr uint16_t kOpSNegate = 126U;
inline constexpr uint16_t kOpFNegate = 127U;
inline constexpr uint16_t kOpIAdd = 128U;
inline constexpr uint16_t kOpFAdd = 129U;
inline constexpr uint16_t kOpISub = 130U;
inline constexpr uint16_t kOpFSub = 131U;
inline constexpr uint16_t kOpIMul = 132U;
inline constexpr uint16_t kOpFMul = 133U;
inline constexpr uint16_t kOpUDiv = 134U;
inline constexpr uint16_t kOpSDiv = 135U;
inline constexpr uint16_t kOpFDiv = 136U;
inline constexpr uint16_t kOpUMod = 137U;
inline constexpr uint16_t kOpSRem = 138U;
inline constexpr uint16_t kOpVectorTimesScalar = 142U;
inline constexpr uint16_t kOpDot = 148U;
inline constexpr uint16_t kOpAny = 154U;
inline constexpr uint16_t kOpAll = 155U;
inline constexpr uint16_t kOpIsNan = 156U;
inline constexpr uint16_t kOpLogicalEqual = 164U;
inline constexpr uint16_t kOpLogicalNotEqual = 165U;
inline constexpr uint16_t kOpLogicalOr = 166U;
inline constexpr uint16_t kOpLogicalAnd = 167U;
inline constexpr uint16_t kOpLogicalNot = 168U;
inline constexpr uint16_t kOpSelect = 169U;
inline constexpr uint16_t kOpIEqual = 170U;
inline constexpr uint16_t kOpINotEqual = 171U;
inline constexpr uint16_t kOpUGreaterThan = 172U;
inline constexpr uint16_t kOpSGreaterThan = 173U;
inline constexpr uint16_t kOpUGreaterThanEqual = 174U;
inline constexpr uint16_t kOpSGreaterThanEqual = 175U;
inline constexpr uint16_t kOpULessThan = 176U;
inline constexpr uint16_t kOpSLessThan = 177U;
inline constexpr uint16_t kOpULessThanEqual = 178U;
inline constexpr uint16_t kOpSLessThanEqual = 179U;
inline constexpr uint16_t kOpFOrdEqual = 180U;
inline constexpr uint16_t kOpFUnordNotEqual = 183U;
inline constexpr uint16_t kOpFOrdLessThan = 184U;
inline constexpr uint16_t kOpFOrdGreaterThan = 186U;
inline constexpr uint16_t kOpFOrdLessThanEqual = 188U;
inline constexpr uint16_t kOpFOrdGreaterThanEqual = 190U;
inline constexpr uint16_t kOpShiftRightLogical = 194U;
inline constexpr uint16_t kOpShiftRightArithmetic = 195U;
inline constexpr uint16_t kOpShiftLeftLogical = 196U;
inline constexpr uint16_t kOpBitwiseOr = 197U;
inline constexpr uint16_t kOpBitwiseXor = 198U;
inline constexpr uint16_t kOpBitwiseAnd = 199U;
inline constexpr uint16_t kOpNot = 200U;
inline constexpr uint16_t kOpPhi = 245U;
inline constexpr uint16_t kOpLoopMerge = 246U;
inline constexpr uint16_t kOpSelectionMerge = 247U;
inline constexpr uint16_t kOpLabel = 248U;
inline constexpr uint16_t kOpBranch = 249U;
inline constexpr uint16_t kOpBranchConditional = 250U;
inline constexpr uint16_t kOpReturn = 253U;
inline constexpr uint16_t kOpUnreachable = 255U;

// SPIR-V enum constants.
inline constexpr uint32_t kCapShader = 1U;
inline constexpr uint32_t kCapDenormFlushToZero = 4465U;
inline constexpr uint32_t kCapSignedZeroInfNanPreserve = 4466U;
inline constexpr uint32_t kCapRoundingModeRTE = 4467U;

inline constexpr uint32_t kAddrLogical = 0U;
inline constexpr uint32_t kMemGlsl450 = 1U;
inline constexpr uint32_t kExecModelGlCompute = 5U;
inline constexpr uint32_t kExecModeLocalSize = 17U;
inline constexpr uint32_t kExecModeDenormFlushToZero = 4460U;
inline constexpr uint32_t kExecModeSignedZeroInfNanPreserve = 4461U;
inline constexpr uint32_t kExecModeRoundingModeRTE = 4462U;

inline constexpr uint32_t kStorageInput = 1U;
inline constexpr uint32_t kStorageFunction = 7U;
inline constexpr uint32_t kStoragePushConstant = 9U;
inline constexpr uint32_t kStorageBuffer = 12U;

inline constexpr uint32_t kDecBlock = 2U;
inline constexpr uint32_t kDecArrayStride = 6U;
inline constexpr uint32_t kDecBuiltIn = 11U;
inline constexpr uint32_t kDecNonWritable = 24U;
inline constexpr uint32_t kDecBinding = 33U;
inline constexpr uint32_t kDecDescriptorSet = 34U;
inline constexpr uint32_t kDecOffset = 35U;
inline constexpr uint32_t kDecNoContraction = 42U;

inline constexpr uint32_t kBuiltInGlobalInvocationId = 28U;

// GLSL.std.450 instruction numbers.
inline constexpr uint32_t kGlslFAbs = 4U;
inline constexpr uint32_t kGlslSAbs = 5U;
inline constexpr uint32_t kGlslSqrt = 31U;
inline constexpr uint32_t kGlslUMin = 38U;
inline constexpr uint32_t kGlslSMin = 39U;
inline constexpr uint32_t kGlslUMax = 41U;
inline constexpr uint32_t kGlslSMax = 42U;
inline constexpr uint32_t kGlslFma = 50U;
inline constexpr uint32_t kGlslNMin = 79U;
inline constexpr uint32_t kGlslNMax = 80U;

void emitInst(std::vector<uint32_t>& buf, uint16_t op, const std::vector<uint32_t>& operands)
{
    const auto wordCount = static_cast<uint32_t>(1U + operands.size());
    buf.push_back((wordCount << 16U) | static_cast<uint32_t>(op));
    buf.insert(buf.end(), operands.begin(), operands.end());
}

void appendStringWords(std::vector<uint32_t>& out, std::string_view s)
{
    const size_t bytes = s.size() + 1U; // Includes trailing NUL.
    const size_t words = (bytes + 3U) / 4U;
    for (size_t w = 0; w < words; ++w) {
        uint32_t word = 0U;
        for (size_t b = 0; b < 4U; ++b) {
            const size_t idx = w * 4U + b;
            const uint8_t ch = (idx < s.size()) ? static_cast<uint8_t>(s[idx]) : 0U;
            word |= static_cast<uint32_t>(ch) << (b * 8U);
        }
        out.push_back(word);
    }
}

class SpirvEmitter
{
public:
    SpirvEmitter(const RvsdgModule& mod, uint32_t rvsdgFnIdx, const SemaResult& sema, const StringPool& strings)
        : m_graph(mod.graph)
        , m_rf(mod.functions[rvsdgFnIdx])
        , m_sema(sema)
        , m_strings(strings)
        , m_ki(sema.kernels[m_rf.kernelIdx])
    {
    }

    SpirvEmitResult run()
    {
        SpirvEmitResult res;
        if (!m_rf.isKernel) {
            res.error = "SPIR-V emission requires a '@kernel' function";
            return res;
        }

        const bool exactFp = (m_ki.fpMode == KernelFpMode::Exact);

        // 1. Capabilities and extensions.
        emitInst(m_secCaps, kOpCapability, {kCapShader});
        if (exactFp) {
            emitInst(m_secCaps, kOpCapability, {kCapDenormFlushToZero});
            emitInst(m_secCaps, kOpCapability, {kCapSignedZeroInfNanPreserve});
            emitInst(m_secCaps, kOpCapability, {kCapRoundingModeRTE});
            std::vector<uint32_t> extOps;
            appendStringWords(extOps, "SPV_KHR_float_controls");
            emitInst(m_secExts, kOpExtension, extOps);
        }

        // 2. Extended instruction set import.
        m_glslExtId = nextId();
        {
            std::vector<uint32_t> ops = {m_glslExtId};
            appendStringWords(ops, "GLSL.std.450");
            emitInst(m_secExtImports, kOpExtInstImport, ops);
        }

        // 3. Memory model.
        emitInst(m_secMemModel, kOpMemoryModel, {kAddrLogical, kMemGlsl450});

        // 4. Core types and entry point ID.
        m_voidTy = nextId();
        emitInst(m_secTypes, kOpTypeVoid, {m_voidTy});
        m_fnVoidTy = nextId();
        emitInst(m_secTypes, kOpTypeFunction, {m_fnVoidTy, m_voidTy});
        m_mainFnId = nextId();

        // 5. Declare interface variables (GlobalInvocationId, PushConstant, StorageBuffers).
        std::vector<uint32_t> entryInterface;
        if (m_ki.hasGlobalId) {
            const uint32_t v3u32Ty = getVecType(kU32Type, 3U);
            const uint32_t ptrInV3 = getPointerType(kStorageInput, v3u32Ty);
            m_gidVarId = nextId();
            emitInst(m_secTypes, kOpVariable, {ptrInV3, m_gidVarId, kStorageInput});
            emitInst(m_secAnnot, kOpDecorate, {m_gidVarId, kDecBuiltIn, kBuiltInGlobalInvocationId});
            entryInterface.push_back(m_gidVarId);
        }

        const auto& fnInfo = m_sema.fns[m_rf.fnIdx];
        for (const auto& bind : m_ki.bindings) {
            const uint32_t paramLocal = fnInfo.params[bind.paramIdx].localId;
            if (bind.kind == KernelParamBinding::Kind::PushConstant) {
                const uint32_t pushBlockTy = emitPushBlockStructType(bind.elemType);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const uint32_t ptrPush = getPointerType(kStoragePushConstant, pushBlockTy);
                m_pushVarId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrPush, m_pushVarId, kStoragePushConstant});
                m_pushParamLocal = paramLocal;
            } else if (bind.kind == KernelParamBinding::Kind::StorageRead
                       || bind.kind == KernelParamBinding::Kind::StorageReadWrite) {
                const uint32_t elemSpvTy = getValueType(bind.elemType);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const TypeLayout elemLay = m_sema.types.layoutOf(bind.elemType);
                const uint32_t stride = elemLay.valid ? static_cast<uint32_t>(elemLay.size) : 4U;

                const uint32_t rtaTy = nextId();
                emitInst(m_secTypes, kOpTypeRuntimeArray, {rtaTy, elemSpvTy});
                emitInst(m_secAnnot, kOpDecorate, {rtaTy, kDecArrayStride, stride});

                const uint32_t blkTy = nextId();
                emitInst(m_secTypes, kOpTypeStruct, {blkTy, rtaTy});
                emitInst(m_secAnnot, kOpDecorate, {blkTy, kDecBlock});
                emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecOffset, 0U});
                if (bind.kind == KernelParamBinding::Kind::StorageRead) {
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecNonWritable});
                }

                const uint32_t ptrBlk = getPointerType(kStorageBuffer, blkTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrBlk, varId, kStorageBuffer});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecDescriptorSet, 0U});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecBinding, bind.bindingIdx});

                SsboBinding sb;
                sb.varId = varId;
                sb.elemType = bind.elemType;
                sb.elemSpvTy = elemSpvTy;
                sb.writable = (bind.kind == KernelParamBinding::Kind::StorageReadWrite);
                m_ssboByLocal[paramLocal] = sb;
            }
        }

        // 6. Entry point and execution modes.
        {
            std::vector<uint32_t> epOps = {kExecModelGlCompute, m_mainFnId};
            appendStringWords(epOps, "main");
            epOps.insert(epOps.end(), entryInterface.begin(), entryInterface.end());
            emitInst(m_secEntryPoints, kOpEntryPoint, epOps);
        }
        emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeLocalSize, m_ki.wgX, m_ki.wgY, m_ki.wgZ});
        if (exactFp) {
            emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeSignedZeroInfNanPreserve, 32U});
            emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeRoundingModeRTE, 32U});
            emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeDenormFlushToZero, 32U});
        }

        // 7. Build function body.
        const uint32_t entryLbl = nextId();
        m_curLabel = entryLbl;
        m_blockTerminated = false;

        // Bind root region parameter nodes.
        const RvsdgRegionId root = m_rf.rootRegion;
        const uint32_t as = m_graph.regionArgStart[root];
        const uint32_t ac = m_graph.regionArgCount[root];
        for (uint32_t i = 0; i < ac; ++i) {
            const RvsdgNodeId argNode = m_graph.portPool[as + i];
            if (m_graph.nodeOps[argNode] != RvsdgOp::RegionArg) {
                continue;
            }
            const uint32_t paramIdx = static_cast<uint32_t>(m_graph.nodeImmU64[argNode]);
            const uint32_t localId = m_graph.nodeAux[argNode];
            if (m_ki.hasGlobalId && paramIdx == m_ki.globalIdParamIdx) {
                const uint32_t v3u32Ty = getVecType(kU32Type, 3U);
                const uint32_t gidVec = nextId();
                emitInst(m_fnBody, kOpLoad, {v3u32Ty, gidVec, m_gidVarId});
                if (m_ki.globalIdIsVec3) {
                    m_nodeSpvId[argNode] = gidVec;
                } else {
                    const uint32_t u32Ty = getU32Type();
                    const uint32_t gx = nextId();
                    emitInst(m_fnBody, kOpCompositeExtract, {u32Ty, gx, gidVec, 0U});
                    m_nodeSpvId[argNode] = gx;
                }
            } else if (m_ki.hasPushConstant && paramIdx == m_ki.pushParamIdx) {
                const uint32_t pushVal = emitLoadPushStruct(m_ki.pushType);
                m_nodeSpvId[argNode] = pushVal;
            } else if (m_ssboByLocal.contains(localId)) {
                m_ssboByNode[argNode] = m_ssboByLocal[localId];
            }
        }

        emitRegion(root);
        if (!m_error.empty()) {
            res.error = m_error;
            return res;
        }
        if (!m_blockTerminated) {
            emitInst(m_fnBody, kOpReturn, {});
        }

        optimizeFunctionBody();

        // 8. Assemble final SPIR-V binary word stream in mandatory section order.
        std::vector<uint32_t>& w = res.words;
        w.push_back(kSpvMagic);
        w.push_back(kSpvVersion13);
        w.push_back(kSpvGenerator);
        w.push_back(m_nextId);
        w.push_back(0U);

        auto append = [&](const std::vector<uint32_t>& sec) {
            w.insert(w.end(), sec.begin(), sec.end());
        };
        append(m_secCaps);
        append(m_secExts);
        append(m_secExtImports);
        append(m_secMemModel);
        append(m_secEntryPoints);
        append(m_secExecModes);
        append(m_secAnnot);
        append(m_secTypes);

        emitInst(w, kOpFunction, {m_voidTy, m_mainFnId, 0U, m_fnVoidTy});
        emitInst(w, kOpLabel, {entryLbl});
        append(m_fnVars);
        append(m_fnEntryHoisted);
        append(m_fnBody);
        emitInst(w, kOpFunctionEnd, {});

        res.ok = true;
        return res;
    }

private:
    struct SsboBinding
    {
        uint32_t varId = 0;
        TypeId elemType = kErrorType;
        uint32_t elemSpvTy = 0;
        bool writable = false;
    };

    struct LoopTarget
    {
        uint32_t mergeLbl = 0;
        uint32_t contLbl = 0;
    };

    const RvsdgGraph& m_graph;
    const RvsdgFunction& m_rf;
    const SemaResult& m_sema;
    const StringPool& m_strings;
    const KernelInfo& m_ki;

    uint32_t m_nextId = 1U;
    std::string m_error;

    std::vector<uint32_t> m_secCaps;
    std::vector<uint32_t> m_secExts;
    std::vector<uint32_t> m_secExtImports;
    std::vector<uint32_t> m_secMemModel;
    std::vector<uint32_t> m_secEntryPoints;
    std::vector<uint32_t> m_secExecModes;
    std::vector<uint32_t> m_secAnnot;
    std::vector<uint32_t> m_secTypes;
    std::vector<uint32_t> m_fnVars;
    std::vector<uint32_t> m_fnEntryHoisted;
    std::vector<uint32_t> m_fnBody;

    uint32_t m_glslExtId = 0;
    uint32_t m_voidTy = 0;
    uint32_t m_fnVoidTy = 0;
    uint32_t m_boolTy = 0;
    uint32_t m_u32Ty = 0;
    uint32_t m_i32Ty = 0;
    uint32_t m_f32Ty = 0;
    uint32_t m_mainFnId = 0;
    uint32_t m_gidVarId = 0;
    uint32_t m_pushVarId = 0;
    uint32_t m_pushParamLocal = 0;

    uint32_t m_curLabel = 0;
    bool m_blockTerminated = false;

    std::unordered_map<uint64_t, uint32_t> m_vecTypeCache;
    std::unordered_map<uint64_t, uint32_t> m_ptrTypeCache;
    std::unordered_map<uint64_t, uint32_t> m_arrTypeCache;
    std::unordered_map<TypeId, uint32_t> m_structTypeCache;
    std::unordered_map<uint32_t, uint32_t> m_constU32Cache;
    std::unordered_map<int32_t, uint32_t> m_constI32Cache;
    std::unordered_map<uint32_t, uint32_t> m_constF32Cache;
    std::unordered_map<uint64_t, uint32_t> m_constCompositeCache;
    std::unordered_map<uint32_t, uint32_t> m_constNullCache;
    std::unordered_map<uint32_t, uint32_t> m_arrayLengthCache;
    uint32_t m_constTrueId = 0;
    uint32_t m_constFalseId = 0;

    std::unordered_map<uint32_t, SsboBinding> m_ssboByLocal;
    std::unordered_map<RvsdgNodeId, SsboBinding> m_ssboByNode;
    std::unordered_map<RvsdgNodeId, uint32_t> m_nodeSpvId;
    std::unordered_map<uint32_t, uint32_t> m_localVarSpvId;
    std::unordered_map<uint32_t, TypeId> m_localVarType;
    std::vector<LoopTarget> m_loopStack;

    uint32_t nextId()
    {
        return m_nextId++;
    }

    bool fail(std::string msg)
    {
        if (m_error.empty()) {
            m_error = std::move(msg);
        }
        return false;
    }

    static bool isSpvPureCseOp(uint16_t op)
    {
        switch (op) {
        case kOpExtInst:
        case kOpAccessChain:
        case kOpArrayLength:
        case kOpCompositeConstruct:
        case kOpCompositeExtract:
        case kOpConvertFToU:
        case kOpConvertFToS:
        case kOpConvertSToF:
        case kOpConvertUToF:
        case kOpBitcast:
        case kOpSNegate:
        case kOpFNegate:
        case kOpIAdd:
        case kOpFAdd:
        case kOpISub:
        case kOpFSub:
        case kOpIMul:
        case kOpFMul:
        case kOpUDiv:
        case kOpSDiv:
        case kOpFDiv:
        case kOpUMod:
        case kOpSRem:
        case kOpVectorTimesScalar:
        case kOpDot:
        case kOpAny:
        case kOpAll:
        case kOpIsNan:
        case kOpLogicalEqual:
        case kOpLogicalNotEqual:
        case kOpLogicalOr:
        case kOpLogicalAnd:
        case kOpLogicalNot:
        case kOpSelect:
        case kOpIEqual:
        case kOpINotEqual:
        case kOpUGreaterThan:
        case kOpSGreaterThan:
        case kOpUGreaterThanEqual:
        case kOpSGreaterThanEqual:
        case kOpULessThan:
        case kOpSLessThan:
        case kOpULessThanEqual:
        case kOpSLessThanEqual:
        case kOpFOrdEqual:
        case kOpFUnordNotEqual:
        case kOpFOrdLessThan:
        case kOpFOrdGreaterThan:
        case kOpFOrdLessThanEqual:
        case kOpFOrdGreaterThanEqual:
        case kOpShiftRightLogical:
        case kOpShiftRightArithmetic:
        case kOpShiftLeftLogical:
        case kOpBitwiseOr:
        case kOpBitwiseXor:
        case kOpBitwiseAnd:
        case kOpNot:
            return true;
        default:
            return false;
        }
    }

    static bool isSpvCommutativeBinaryOp(uint16_t op)
    {
        switch (op) {
        case kOpIAdd:
        case kOpFAdd:
        case kOpIMul:
        case kOpFMul:
        case kOpDot:
        case kOpLogicalEqual:
        case kOpLogicalNotEqual:
        case kOpLogicalOr:
        case kOpLogicalAnd:
        case kOpIEqual:
        case kOpINotEqual:
        case kOpFOrdEqual:
        case kOpFUnordNotEqual:
        case kOpBitwiseOr:
        case kOpBitwiseXor:
        case kOpBitwiseAnd:
            return true;
        default:
            return false;
        }
    }

    static bool spvHasResultId(uint16_t op)
    {
        return op == kOpLoad || op == kOpPhi || isSpvPureCseOp(op);
    }

    static bool spvOperandIsId(uint16_t op, uint32_t opIdx)
    {
        switch (op) {
        case kOpLabel:
        case kOpReturn:
        case kOpUnreachable:
            return false;
        case kOpBranch:
            return opIdx == 0U;
        case kOpBranchConditional:
            return opIdx <= 2U;
        case kOpSelectionMerge:
            return opIdx == 0U;
        case kOpLoopMerge:
            return opIdx <= 1U;
        case kOpStore:
            return opIdx <= 1U;
        case kOpLoad:
            return opIdx == 2U;
        case kOpCompositeExtract:
        case kOpArrayLength:
            return opIdx == 2U;
        case kOpExtInst:
            return opIdx == 2U || opIdx >= 4U;
        default:
            return opIdx >= 2U;
        }
    }

    void optimizeFunctionBody()
    {
        std::vector<uint32_t> words;
        words.reserve(m_fnEntryHoisted.size() + m_fnBody.size());
        words.insert(words.end(), m_fnEntryHoisted.begin(), m_fnEntryHoisted.end());
        words.insert(words.end(), m_fnBody.begin(), m_fnBody.end());
        if (words.empty()) {
            return;
        }

        std::vector<uint32_t> instStart;
        std::vector<uint32_t> instCount;
        {
            size_t pos = 0U;
            while (pos < words.size()) {
                const uint32_t wc = words[pos] >> 16U;
                if (wc == 0U || pos + wc > words.size()) {
                    return;
                }
                instStart.push_back(static_cast<uint32_t>(pos));
                instCount.push_back(wc);
                pos += wc;
            }
        }
        const size_t nInst = instStart.size();
        const size_t idBound = static_cast<size_t>(m_nextId);

        std::vector<uint8_t> hasNoContraction(idBound, 0U);
        {
            size_t pos = 0U;
            while (pos < m_secAnnot.size()) {
                const uint32_t hdr = m_secAnnot[pos];
                const uint32_t wc = hdr >> 16U;
                const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
                if (wc == 0U || pos + wc > m_secAnnot.size()) {
                    break;
                }
                if (op == kOpDecorate && wc >= 3U && m_secAnnot[pos + 2U] == kDecNoContraction) {
                    const uint32_t tid = m_secAnnot[pos + 1U];
                    if (tid < idBound) {
                        hasNoContraction[tid] = 1U;
                    }
                }
                pos += wc;
            }
        }

        // Run entry-dominated and block-scoped CSE over pure value instructions.
        std::vector<uint32_t> repl(idBound, 0U);
        for (size_t i = 0U; i < idBound; ++i) {
            repl[i] = static_cast<uint32_t>(i);
        }
        std::vector<uint8_t> eliminated(idBound, 0U);
        std::vector<uint8_t> instDead(nInst, 0U);
        std::vector<size_t> entryCse;
        std::vector<size_t> blockCse;
        bool inEntryBlock = true;

        auto instMatches = [&](size_t a, size_t b) -> bool {
            const uint32_t sa = instStart[a];
            const uint32_t sb = instStart[b];
            const uint32_t wc = instCount[a];
            if (wc != instCount[b] || words[sa] != words[sb]) {
                return false;
            }
            if (words[sa + 1U] != words[sb + 1U]) {
                return false;
            }
            const uint32_t ra = words[sa + 2U];
            const uint32_t rb = words[sb + 2U];
            if (ra < idBound && rb < idBound && hasNoContraction[ra] != hasNoContraction[rb]) {
                return false;
            }
            const uint16_t op = static_cast<uint16_t>(words[sa] & 0xFFFFU);
            if (wc == 5U && isSpvCommutativeBinaryOp(op)) {
                const uint32_t a0 = words[sa + 3U];
                const uint32_t a1 = words[sa + 4U];
                const uint32_t b0 = words[sb + 3U];
                const uint32_t b1 = words[sb + 4U];
                return (a0 == b0 && a1 == b1) || (a0 == b1 && a1 == b0);
            }
            for (uint32_t k = 3U; k < wc; ++k) {
                if (words[sa + k] != words[sb + k]) {
                    return false;
                }
            }
            return true;
        };

        for (size_t ii = 0U; ii < nInst; ++ii) {
            const uint32_t st = instStart[ii];
            const uint32_t wc = instCount[ii];
            const uint16_t op = static_cast<uint16_t>(words[st] & 0xFFFFU);
            if (op == kOpLabel) {
                inEntryBlock = false;
                blockCse.clear();
                continue;
            }
            for (uint32_t opIdx = 0U; opIdx + 1U < wc; ++opIdx) {
                if (spvOperandIsId(op, opIdx)) {
                    const uint32_t curId = words[st + 1U + opIdx];
                    if (curId < idBound) {
                        words[st + 1U + opIdx] = repl[curId];
                    }
                }
            }
            if (isSpvPureCseOp(op) && wc >= 3U) {
                const uint32_t resId = words[st + 2U];
                uint32_t foundId = 0U;
                for (size_t prev : entryCse) {
                    if (instMatches(prev, ii)) {
                        foundId = words[instStart[prev] + 2U];
                        break;
                    }
                }
                if (foundId == 0U && !inEntryBlock) {
                    for (size_t prev : blockCse) {
                        if (instMatches(prev, ii)) {
                            foundId = words[instStart[prev] + 2U];
                            break;
                        }
                    }
                }
                if (foundId != 0U) {
                    if (resId < idBound) {
                        repl[resId] = foundId;
                        eliminated[resId] = 1U;
                    }
                    instDead[ii] = 1U;
                } else if (inEntryBlock) {
                    entryCse.push_back(ii);
                } else {
                    blockCse.push_back(ii);
                }
            }
        }

        // Resolve OpPhi operands whose back-edge definitions were replaced later in the function.
        for (size_t ii = 0U; ii < nInst; ++ii) {
            if (instDead[ii] != 0U) {
                continue;
            }
            const uint32_t st = instStart[ii];
            const uint32_t wc = instCount[ii];
            const uint16_t op = static_cast<uint16_t>(words[st] & 0xFFFFU);
            if (op != kOpPhi) {
                continue;
            }
            for (uint32_t opIdx = 2U; opIdx + 1U < wc; ++opIdx) {
                const uint32_t curId = words[st + 1U + opIdx];
                if (curId < idBound) {
                    words[st + 1U + opIdx] = repl[curId];
                }
            }
        }

        // Run backward DCE over pure value instructions and unused phis.
        std::vector<uint32_t> defInst(idBound, 0U);
        std::vector<uint8_t> instLive(nInst, 0U);
        std::vector<size_t> worklist;
        worklist.reserve(nInst);
        for (size_t ii = 0U; ii < nInst; ++ii) {
            if (instDead[ii] != 0U) {
                continue;
            }
            const uint32_t st = instStart[ii];
            const uint32_t wc = instCount[ii];
            const uint16_t op = static_cast<uint16_t>(words[st] & 0xFFFFU);
            if (spvHasResultId(op) && wc >= 3U) {
                const uint32_t resId = words[st + 2U];
                if (resId < idBound) {
                    defInst[resId] = static_cast<uint32_t>(ii + 1U);
                }
            }
            if (!isSpvPureCseOp(op) && op != kOpPhi) {
                instLive[ii] = 1U;
                worklist.push_back(ii);
            }
        }
        while (!worklist.empty()) {
            const size_t ii = worklist.back();
            worklist.pop_back();
            const uint32_t st = instStart[ii];
            const uint32_t wc = instCount[ii];
            const uint16_t op = static_cast<uint16_t>(words[st] & 0xFFFFU);
            for (uint32_t opIdx = 0U; opIdx + 1U < wc; ++opIdx) {
                if (spvOperandIsId(op, opIdx)) {
                    const uint32_t useId = words[st + 1U + opIdx];
                    if (useId < idBound && defInst[useId] != 0U) {
                        const size_t di = static_cast<size_t>(defInst[useId] - 1U);
                        if (instLive[di] == 0U) {
                            instLive[di] = 1U;
                            worklist.push_back(di);
                        }
                    }
                }
            }
        }

        // Rebuild m_fnEntryHoisted (folded into m_fnBody) and prune dead annotations.
        m_fnEntryHoisted.clear();
        m_fnBody.clear();
        m_fnBody.reserve(words.size());
        for (size_t ii = 0U; ii < nInst; ++ii) {
            const uint32_t st = instStart[ii];
            const uint32_t wc = instCount[ii];
            const uint16_t op = static_cast<uint16_t>(words[st] & 0xFFFFU);
            if (instDead[ii] != 0U || instLive[ii] == 0U) {
                if (spvHasResultId(op) && wc >= 3U) {
                    const uint32_t resId = words[st + 2U];
                    if (resId < idBound) {
                        eliminated[resId] = 1U;
                    }
                }
                continue;
            }
            m_fnBody.insert(m_fnBody.end(), words.begin() + static_cast<std::ptrdiff_t>(st),
                            words.begin() + static_cast<std::ptrdiff_t>(st + wc));
        }

        std::vector<uint32_t> cleanAnnot;
        cleanAnnot.reserve(m_secAnnot.size());
        {
            size_t pos = 0U;
            while (pos < m_secAnnot.size()) {
                const uint32_t hdr = m_secAnnot[pos];
                const uint32_t wc = hdr >> 16U;
                const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
                if (wc == 0U || pos + wc > m_secAnnot.size()) {
                    break;
                }
                bool dropAnnot = false;
                if (op == kOpDecorate && wc >= 2U) {
                    const uint32_t tid = m_secAnnot[pos + 1U];
                    if (tid < idBound && eliminated[tid] != 0U) {
                        dropAnnot = true;
                    }
                }
                if (!dropAnnot) {
                    cleanAnnot.insert(cleanAnnot.end(), m_secAnnot.begin() + static_cast<std::ptrdiff_t>(pos),
                                      m_secAnnot.begin() + static_cast<std::ptrdiff_t>(pos + wc));
                }
                pos += wc;
            }
        }
        m_secAnnot = std::move(cleanAnnot);
    }

    // Hoists OpArrayLength into the function entry block and caches the result ID per storage buffer.
    uint32_t getHoistedArrayLength(const SsboBinding& sb)
    {
        if (const auto it = m_arrayLengthCache.find(sb.varId); it != m_arrayLengthCache.end()) {
            return it->second;
        }
        const uint32_t u32Ty = getU32Type();
        const uint32_t lenId = nextId();
        emitInst(m_fnEntryHoisted, kOpArrayLength, {u32Ty, lenId, sb.varId, 0U});
        m_arrayLengthCache.emplace(sb.varId, lenId);
        return lenId;
    }

    uint32_t getBoolType()
    {
        if (m_boolTy == 0) {
            m_boolTy = nextId();
            emitInst(m_secTypes, kOpTypeBool, {m_boolTy});
        }
        return m_boolTy;
    }

    uint32_t getU32Type()
    {
        if (m_u32Ty == 0) {
            m_u32Ty = nextId();
            emitInst(m_secTypes, kOpTypeInt, {m_u32Ty, 32U, 0U});
        }
        return m_u32Ty;
    }

    uint32_t getI32Type()
    {
        if (m_i32Ty == 0) {
            m_i32Ty = nextId();
            emitInst(m_secTypes, kOpTypeInt, {m_i32Ty, 32U, 1U});
        }
        return m_i32Ty;
    }

    uint32_t getF32Type()
    {
        if (m_f32Ty == 0) {
            m_f32Ty = nextId();
            emitInst(m_secTypes, kOpTypeFloat, {m_f32Ty, 32U});
        }
        return m_f32Ty;
    }

    uint32_t getVecType(TypeId elemTy, uint32_t lanes)
    {
        const uint32_t elemSpv = getValueType(elemTy);
        const uint64_t key = (static_cast<uint64_t>(elemSpv) << 8U) | static_cast<uint64_t>(lanes);
        if (const auto it = m_vecTypeCache.find(key); it != m_vecTypeCache.end()) {
            return it->second;
        }
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpTypeVector, {id, elemSpv, lanes});
        m_vecTypeCache[key] = id;
        return id;
    }

    uint32_t getPointerType(uint32_t storageClass, uint32_t pointeeSpvTy)
    {
        const uint64_t key = (static_cast<uint64_t>(storageClass) << 32U) | static_cast<uint64_t>(pointeeSpvTy);
        if (const auto it = m_ptrTypeCache.find(key); it != m_ptrTypeCache.end()) {
            return it->second;
        }
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpTypePointer, {id, storageClass, pointeeSpvTy});
        m_ptrTypeCache[key] = id;
        return id;
    }

    uint32_t getConstU32(uint32_t val)
    {
        if (const auto it = m_constU32Cache.find(val); it != m_constU32Cache.end()) {
            return it->second;
        }
        const uint32_t ty = getU32Type();
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpConstant, {ty, id, val});
        m_constU32Cache[val] = id;
        return id;
    }

    uint32_t getConstI32(int32_t val)
    {
        if (const auto it = m_constI32Cache.find(val); it != m_constI32Cache.end()) {
            return it->second;
        }
        const uint32_t ty = getI32Type();
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpConstant, {ty, id, static_cast<uint32_t>(val)});
        m_constI32Cache[val] = id;
        return id;
    }

    uint32_t getConstF32(float val)
    {
        const uint32_t bits = std::bit_cast<uint32_t>(val);
        if (const auto it = m_constF32Cache.find(bits); it != m_constF32Cache.end()) {
            return it->second;
        }
        const uint32_t ty = getF32Type();
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpConstant, {ty, id, bits});
        m_constF32Cache[bits] = id;
        return id;
    }

    uint32_t getConstBool(bool val)
    {
        if (val) {
            if (m_constTrueId == 0) {
                const uint32_t ty = getBoolType();
                m_constTrueId = nextId();
                emitInst(m_secTypes, kOpConstantTrue, {ty, m_constTrueId});
            }
            return m_constTrueId;
        }
        if (m_constFalseId == 0) {
            const uint32_t ty = getBoolType();
            m_constFalseId = nextId();
            emitInst(m_secTypes, kOpConstantFalse, {ty, m_constFalseId});
        }
        return m_constFalseId;
    }

    uint32_t getConstNull(uint32_t spvTy)
    {
        if (const auto it = m_constNullCache.find(spvTy); it != m_constNullCache.end()) {
            return it->second;
        }
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpConstantNull, {spvTy, id});
        m_constNullCache[spvTy] = id;
        return id;
    }

    uint32_t getSplatConst(TypeId ty, uint32_t scalarConstId)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        if (!m_sema.types.isSimdVec(ty)) {
            return scalarConstId;
        }
        const auto& sv = m_sema.types.simdVecInfo(ty);
        const uint32_t vecSpvTy = getVecType(sv.elem, sv.lanes);
        const uint64_t key = (static_cast<uint64_t>(vecSpvTy) << 32U) | static_cast<uint64_t>(scalarConstId);
        if (const auto it = m_constCompositeCache.find(key); it != m_constCompositeCache.end()) {
            return it->second;
        }
        const uint32_t id = nextId();
        std::vector<uint32_t> ops = {vecSpvTy, id};
        for (uint32_t i = 0; i < sv.lanes; ++i) {
            ops.push_back(scalarConstId);
        }
        emitInst(m_secTypes, kOpConstantComposite, ops);
        m_constCompositeCache[key] = id;
        return id;
    }

    uint32_t getBoolOrVecBoolType(TypeId ty)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        if (m_sema.types.isSimdVec(ty)) {
            return getVecType(kBoolType, m_sema.types.simdVecInfo(ty).lanes);
        }
        return getBoolType();
    }

    uint32_t ensureU32Index(RvsdgNodeId idxNode)
    {
        const uint32_t rawId = getNodeVal(idxNode);
        TypeId idxTy = m_graph.nodeTypes[idxNode];
        while (m_sema.types.kindOf(idxTy) == TypeKind::Distinct) {
            idxTy = m_sema.types.distinctInfo(idxTy).underlying;
        }
        if (m_sema.types.isSignedInt(idxTy)) {
            const uint32_t u32Id = nextId();
            emitInst(m_fnBody, kOpBitcast, {getU32Type(), u32Id, rawId});
            return u32Id;
        }
        return rawId;
    }

    uint32_t emitEquality(TypeId argTy, uint32_t a, uint32_t b, bool isNe)
    {
        while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
            argTy = m_sema.types.distinctInfo(argTy).underlying;
        }
        const uint32_t boolTy = getBoolType();
        const TypeKind k = m_sema.types.kindOf(argTy);
        if (k == TypeKind::Bool) {
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpLogicalNotEqual : kOpLogicalEqual, {boolTy, id, a, b});
            return id;
        }
        if (m_sema.types.isFloat(argTy)) {
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpFUnordNotEqual : kOpFOrdEqual, {boolTy, id, a, b});
            return id;
        }
        if (m_sema.types.isInt(argTy)) {
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpINotEqual : kOpIEqual, {boolTy, id, a, b});
            return id;
        }
        if (k == TypeKind::SimdVec) {
            const auto& sv = m_sema.types.simdVecInfo(argTy);
            const uint32_t vecBoolTy = getVecType(kBoolType, sv.lanes);
            const uint16_t cmpOp = m_sema.types.isFloat(sv.elem) ? (isNe ? kOpFUnordNotEqual : kOpFOrdEqual)
                                                                 : (isNe ? kOpINotEqual : kOpIEqual);
            const uint32_t vecCmp = nextId();
            emitInst(m_fnBody, cmpOp, {vecBoolTy, vecCmp, a, b});
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpAny : kOpAll, {boolTy, id, vecCmp});
            return id;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(argTy);
            if (ai.length == 0U) {
                return getConstBool(!isNe);
            }
            const uint32_t elemSpvTy = getValueType(ai.elem);
            uint32_t acc = 0U;
            for (uint64_t i = 0; i < ai.length; ++i) {
                const uint32_t ea = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {elemSpvTy, ea, a, static_cast<uint32_t>(i)});
                const uint32_t eb = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {elemSpvTy, eb, b, static_cast<uint32_t>(i)});
                const uint32_t cmp = emitEquality(ai.elem, ea, eb, isNe);
                if (acc == 0U) {
                    acc = cmp;
                } else {
                    const uint32_t nextAcc = nextId();
                    emitInst(m_fnBody, isNe ? kOpLogicalOr : kOpLogicalAnd, {boolTy, nextAcc, acc, cmp});
                    acc = nextAcc;
                }
            }
            return acc;
        }
        if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(argTy);
            if (si.fields.empty()) {
                return getConstBool(!isNe);
            }
            uint32_t acc = 0U;
            for (uint32_t i = 0; i < si.fields.size(); ++i) {
                const uint32_t fieldSpvTy = getValueType(si.fields[i].type);
                const uint32_t fa = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {fieldSpvTy, fa, a, i});
                const uint32_t fb = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {fieldSpvTy, fb, b, i});
                const uint32_t cmp = emitEquality(si.fields[i].type, fa, fb, isNe);
                if (acc == 0U) {
                    acc = cmp;
                } else {
                    const uint32_t nextAcc = nextId();
                    emitInst(m_fnBody, isNe ? kOpLogicalOr : kOpLogicalAnd, {boolTy, nextAcc, acc, cmp});
                    acc = nextAcc;
                }
            }
            return acc;
        }
        fail("unsupported equality operand type in '@kernel' SPIR-V emission");
        return getConstBool(false);
    }

    uint32_t getValueType(TypeId ty)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        switch (m_sema.types.kindOf(ty)) {
        case TypeKind::Unit:
            return m_voidTy;
        case TypeKind::Bool:
            return getBoolType();
        case TypeKind::U32:
        case TypeKind::USize:
            return getU32Type();
        case TypeKind::I32:
        case TypeKind::ISize:
            return getI32Type();
        case TypeKind::F32:
            return getF32Type();
        case TypeKind::SimdVec: {
            const auto& sv = m_sema.types.simdVecInfo(ty);
            return getVecType(sv.elem, sv.lanes);
        }
        case TypeKind::Array: {
            const auto& ai = m_sema.types.arrayInfo(ty);
            const uint32_t elemSpv = getValueType(ai.elem);
            if (!m_error.empty()) {
                return 0;
            }
            const uint64_t key = (static_cast<uint64_t>(elemSpv) << 32U) ^ (ai.length * 1099511628211ULL);
            if (const auto it = m_arrTypeCache.find(key); it != m_arrTypeCache.end()) {
                return it->second;
            }
            const uint32_t lenId = getConstU32(static_cast<uint32_t>(ai.length));
            const uint32_t id = nextId();
            emitInst(m_secTypes, kOpTypeArray, {id, elemSpv, lenId});
            const TypeLayout el = m_sema.types.layoutOf(ai.elem);
            if (el.valid && el.size > 0U) {
                emitInst(m_secAnnot, kOpDecorate, {id, kDecArrayStride, static_cast<uint32_t>(el.size)});
            }
            m_arrTypeCache[key] = id;
            return id;
        }
        case TypeKind::Struct: {
            if (const auto it = m_structTypeCache.find(ty); it != m_structTypeCache.end()) {
                return it->second;
            }
            const auto& si = m_sema.types.structInfo(ty);
            const StructLayout sl = m_sema.types.structLayoutOf(ty);
            std::vector<uint32_t> memberTypes;
            memberTypes.reserve(si.fields.size() + 1U);
            const uint32_t id = nextId();
            memberTypes.push_back(id);
            for (const auto& f : si.fields) {
                const uint32_t ft = getValueType(f.type);
                if (!m_error.empty()) {
                    return 0;
                }
                memberTypes.push_back(ft);
            }
            emitInst(m_secTypes, kOpTypeStruct, memberTypes);
            if (sl.valid && sl.fields.size() == si.fields.size()) {
                for (uint32_t i = 0; i < si.fields.size(); ++i) {
                    emitInst(m_secAnnot, kOpMemberDecorate,
                             {id, i, kDecOffset, static_cast<uint32_t>(sl.fields[i].byteOffset)});
                }
            }
            m_structTypeCache[ty] = id;
            return id;
        }
        default:
            fail("unsupported SPIR-V type '" + m_sema.types.format(ty, m_strings) + "'");
            return 0;
        }
    }

    uint32_t emitPushBlockStructType(TypeId pushTy)
    {
        const auto& si = m_sema.types.structInfo(pushTy);
        const StructLayout sl = m_sema.types.structLayoutOf(pushTy);
        const uint32_t blkId = nextId();
        std::vector<uint32_t> ops = {blkId};
        for (const auto& f : si.fields) {
            const uint32_t ft = getValueType(f.type);
            if (!m_error.empty()) {
                return 0;
            }
            ops.push_back(ft);
        }
        emitInst(m_secTypes, kOpTypeStruct, ops);
        emitInst(m_secAnnot, kOpDecorate, {blkId, kDecBlock});
        if (sl.valid && sl.fields.size() == si.fields.size()) {
            for (uint32_t i = 0; i < si.fields.size(); ++i) {
                emitInst(m_secAnnot, kOpMemberDecorate,
                         {blkId, i, kDecOffset, static_cast<uint32_t>(sl.fields[i].byteOffset)});
            }
        }
        return blkId;
    }

    uint32_t emitLoadPushStruct(TypeId pushTy)
    {
        const auto& si = m_sema.types.structInfo(pushTy);
        const uint32_t structSpvTy = getValueType(pushTy);
        std::vector<uint32_t> loadedFields;
        loadedFields.reserve(si.fields.size());
        for (uint32_t i = 0; i < si.fields.size(); ++i) {
            const uint32_t fieldSpvTy = getValueType(si.fields[i].type);
            const uint32_t ptrTy = getPointerType(kStoragePushConstant, fieldSpvTy);
            const uint32_t idxConst = getConstU32(i);
            const uint32_t ptrId = nextId();
            emitInst(m_fnBody, kOpAccessChain, {ptrTy, ptrId, m_pushVarId, idxConst});
            const uint32_t valId = nextId();
            emitInst(m_fnBody, kOpLoad, {fieldSpvTy, valId, ptrId});
            loadedFields.push_back(valId);
        }
        const uint32_t outId = nextId();
        std::vector<uint32_t> ops = {structSpvTy, outId};
        ops.insert(ops.end(), loadedFields.begin(), loadedFields.end());
        emitInst(m_fnBody, kOpCompositeConstruct, ops);
        return outId;
    }

    void maybeDecorateNoContraction(uint32_t id, uint8_t flags)
    {
        if ((flags & kRvsdgFlagNoContraction) != 0) {
            emitInst(m_secAnnot, kOpDecorate, {id, kDecNoContraction});
        }
    }

    uint32_t ensureLocalVar(uint32_t localId, TypeId ty)
    {
        if (const auto it = m_localVarSpvId.find(localId); it != m_localVarSpvId.end()) {
            return it->second;
        }
        const uint32_t valTy = getValueType(ty);
        const uint32_t ptrTy = getPointerType(kStorageFunction, valTy);
        const uint32_t varId = nextId();
        emitInst(m_fnVars, kOpVariable, {ptrTy, varId, kStorageFunction});
        m_localVarSpvId[localId] = varId;
        m_localVarType[localId] = ty;
        return varId;
    }

    bool findSsbo(RvsdgNodeId node, SsboBinding& out) const
    {
        if (const auto it = m_ssboByNode.find(node); it != m_ssboByNode.end()) {
            out = it->second;
            return true;
        }
        return false;
    }

    uint32_t getNodeVal(RvsdgNodeId n)
    {
        if (const auto it = m_nodeSpvId.find(n); it != m_nodeSpvId.end()) {
            return it->second;
        }
        fail("missing SPIR-V value for RVSDG node");
        return 0;
    }

    void emitRegion(RvsdgRegionId reg)
    {
        for (RvsdgNodeId cur = m_graph.regionFirstNode[reg]; cur != kInvalidRvsdgNode;
             cur = m_graph.nodeNextInRegion[cur]) {
            if (!m_error.empty() || m_blockTerminated) {
                return;
            }
            emitNode(cur);
        }
    }

    void emitNode(RvsdgNodeId n)
    {
        const RvsdgOp op = m_graph.nodeOps[n];
        const TypeId ty = m_graph.nodeTypes[n];
        const uint8_t flags = m_graph.nodeFlags[n];
        const uint32_t is = m_graph.nodeInputStart[n];
        const uint32_t ic = m_graph.nodeInputCount[n];

        switch (op) {
        case RvsdgOp::StateToken:
        case RvsdgOp::RegionArg:
            return;
        case RvsdgOp::LocalAlloc:
            (void)ensureLocalVar(m_graph.nodeAux[n], ty);
            return;
        case RvsdgOp::LocalLoad: {
            const uint32_t lid = m_graph.nodeAux[n];
            const uint32_t varId = ensureLocalVar(lid, ty);
            const uint32_t spvTy = getValueType(ty);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpLoad, {spvTy, id, varId});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::LocalStore: {
            const uint32_t lid = m_graph.nodeAux[n];
            const uint32_t fpCount = m_graph.nodeAux2[n];
            const uint32_t fpStart = static_cast<uint32_t>(m_graph.nodeImmU64[n]);
            const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
            const uint32_t varId = ensureLocalVar(lid, varTy);
            const uint32_t rhsId = getNodeVal(m_graph.inputPool[is + 1U]);
            if (fpCount == 0U) {
                emitInst(m_fnBody, kOpStore, {varId, rhsId});
            } else {
                const uint32_t fieldSpvTy = getValueType(ty);
                const uint32_t ptrTy = getPointerType(kStorageFunction, fieldSpvTy);
                std::vector<uint32_t> chainOps = {ptrTy, 0U, varId};
                const uint32_t ptrId = nextId();
                chainOps[1] = ptrId;
                for (uint32_t i = 0; i < fpCount; ++i) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + i]));
                }
                emitInst(m_fnBody, kOpAccessChain, chainOps);
                emitInst(m_fnBody, kOpStore, {ptrId, rhsId});
            }
            return;
        }
        case RvsdgOp::ConstInt: {
            if (m_sema.types.isSignedInt(ty)) {
                m_nodeSpvId[n] = getConstI32(static_cast<int32_t>(m_graph.nodeImmU64[n]));
            } else {
                m_nodeSpvId[n] = getConstU32(static_cast<uint32_t>(m_graph.nodeImmU64[n]));
            }
            return;
        }
        case RvsdgOp::ConstFloat: {
            const double dv = std::bit_cast<double>(m_graph.nodeImmU64[n]);
            m_nodeSpvId[n] = getConstF32(static_cast<float>(dv));
            return;
        }
        case RvsdgOp::ConstBool:
            m_nodeSpvId[n] = getConstBool(m_graph.nodeImmU64[n] != 0ULL);
            return;
        case RvsdgOp::ConstZero: {
            const uint32_t spvTy = getValueType(ty);
            m_nodeSpvId[n] = getConstNull(spvTy);
            return;
        }
        case RvsdgOp::SliceLen: {
            SsboBinding sb;
            if (!findSsbo(m_graph.inputPool[is], sb)) {
                fail("Slice.len inside '@kernel' requires a storage buffer slice");
                return;
            }
            m_nodeSpvId[n] = getHoistedArrayLength(sb);
            return;
        }
        case RvsdgOp::IndexLoad: {
            const RvsdgNodeId baseNode = m_graph.inputPool[is + 1U];
            const RvsdgNodeId idxNode = m_graph.inputPool[is + 2U];
            const uint32_t idxId = ensureU32Index(idxNode);
            SsboBinding sb;
            if (findSsbo(baseNode, sb)) {
                // Return a zeroed value when the index reaches or exceeds the buffer length.
                const uint32_t boolTy = getBoolType();
                const uint32_t lenId = getHoistedArrayLength(sb);
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, lenId});

                const uint32_t thenLbl = nextId();
                const uint32_t elseLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, elseLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t ptrElem = getPointerType(kStorageBuffer, sb.elemSpvTy);
                const uint32_t ptrId = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ptrElem, ptrId, sb.varId, getConstU32(0U), idxId});
                const uint32_t loadedId = nextId();
                emitInst(m_fnBody, kOpLoad, {sb.elemSpvTy, loadedId, ptrId});
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {elseLbl});
                const uint32_t nullId = getConstNull(sb.elemSpvTy);
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                const uint32_t phiId = nextId();
                emitInst(m_fnBody, kOpPhi, {sb.elemSpvTy, phiId, loadedId, thenLbl, nullId, elseLbl});
                m_curLabel = mergeLbl;
                m_nodeSpvId[n] = phiId;
                return;
            }
            TypeId baseTy = m_graph.nodeTypes[baseNode];
            while (m_sema.types.kindOf(baseTy) == TypeKind::Distinct) {
                baseTy = m_sema.types.distinctInfo(baseTy).underlying;
            }
            if (m_sema.types.kindOf(baseTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(baseTy);
                const uint32_t arrSpvTy = getValueType(baseTy);
                const uint32_t elemSpvTy = getValueType(ai.elem);
                const uint32_t baseValId = getNodeVal(baseNode);

                const uint32_t ptrArr = getPointerType(kStorageFunction, arrSpvTy);
                const uint32_t tmpVar = nextId();
                emitInst(m_fnVars, kOpVariable, {ptrArr, tmpVar, kStorageFunction});
                emitInst(m_fnBody, kOpStore, {tmpVar, baseValId});

                const uint32_t boolTy = getBoolType();
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, getConstU32(static_cast<uint32_t>(ai.length))});

                const uint32_t thenLbl = nextId();
                const uint32_t elseLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, elseLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t ptrElem = getPointerType(kStorageFunction, elemSpvTy);
                const uint32_t ptrId = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ptrElem, ptrId, tmpVar, idxId});
                const uint32_t loadedId = nextId();
                emitInst(m_fnBody, kOpLoad, {elemSpvTy, loadedId, ptrId});
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {elseLbl});
                const uint32_t nullId = getConstNull(elemSpvTy);
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                const uint32_t phiId = nextId();
                emitInst(m_fnBody, kOpPhi, {elemSpvTy, phiId, loadedId, thenLbl, nullId, elseLbl});
                m_curLabel = mergeLbl;
                m_nodeSpvId[n] = phiId;
                return;
            }
            fail("unsupported index base inside '@kernel' SPIR-V emitter");
            return;
        }
        case RvsdgOp::IndexStore: {
            const RvsdgNodeId baseNode = m_graph.inputPool[is + 1U];
            const RvsdgNodeId idxNode = m_graph.inputPool[is + 2U];
            const RvsdgNodeId valNode = m_graph.inputPool[is + 3U];
            const uint32_t idxId = ensureU32Index(idxNode);
            const uint32_t valId = getNodeVal(valNode);
            const uint32_t fpStart = m_graph.nodeAux[n];
            const uint32_t fpCount = m_graph.nodeAux2[n];
            SsboBinding sb;
            if (findSsbo(baseNode, sb)) {
                // Skip the store when the index reaches or exceeds the buffer length.
                const uint32_t boolTy = getBoolType();
                const uint32_t lenId = getHoistedArrayLength(sb);
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, lenId});

                const uint32_t thenLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t storeSpvTy = (fpCount == 0U) ? sb.elemSpvTy : getValueType(ty);
                const uint32_t ptrTy = getPointerType(kStorageBuffer, storeSpvTy);
                const uint32_t ptrId = nextId();
                std::vector<uint32_t> chainOps = {ptrTy, ptrId, sb.varId, getConstU32(0U), idxId};
                for (uint32_t i = 0; i < fpCount; ++i) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + i]));
                }
                emitInst(m_fnBody, kOpAccessChain, chainOps);
                emitInst(m_fnBody, kOpStore, {ptrId, valId});
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                m_curLabel = mergeLbl;
                return;
            }
            TypeId baseTy = m_graph.nodeTypes[baseNode];
            while (m_sema.types.kindOf(baseTy) == TypeKind::Distinct) {
                baseTy = m_sema.types.distinctInfo(baseTy).underlying;
            }
            if (m_sema.types.kindOf(baseTy) == TypeKind::Array) {
                const auto& ai = m_sema.types.arrayInfo(baseTy);
                std::vector<uint32_t> outerFieldsRev;
                RvsdgNodeId rootBase = baseNode;
                while (rootBase != kInvalidRvsdgNode && m_graph.nodeOps[rootBase] == RvsdgOp::FieldProj) {
                    outerFieldsRev.push_back(m_graph.nodeAux[rootBase]);
                    rootBase = m_graph.inputPool[m_graph.nodeInputStart[rootBase]];
                }
                std::reverse(outerFieldsRev.begin(), outerFieldsRev.end());

                if (rootBase != kInvalidRvsdgNode && m_graph.nodeOps[rootBase] == RvsdgOp::LocalLoad) {
                    const uint32_t lid = m_graph.nodeAux[rootBase];
                    const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
                    const uint32_t varId = ensureLocalVar(lid, varTy);

                    const uint32_t boolTy = getBoolType();
                    const uint32_t inbId = nextId();
                    emitInst(m_fnBody, kOpULessThan,
                             {boolTy, inbId, idxId, getConstU32(static_cast<uint32_t>(ai.length))});

                    const uint32_t thenLbl = nextId();
                    const uint32_t mergeLbl = nextId();
                    emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                    emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                    emitInst(m_fnBody, kOpLabel, {thenLbl});
                    const uint32_t storeSpvTy = getValueType(ty);
                    const uint32_t ptrTy = getPointerType(kStorageFunction, storeSpvTy);
                    const uint32_t ptrId = nextId();
                    std::vector<uint32_t> chainOps = {ptrTy, ptrId, varId};
                    for (uint32_t fi : outerFieldsRev) {
                        chainOps.push_back(getConstU32(fi));
                    }
                    chainOps.push_back(idxId);
                    for (uint32_t i = 0; i < fpCount; ++i) {
                        chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + i]));
                    }
                    emitInst(m_fnBody, kOpAccessChain, chainOps);
                    emitInst(m_fnBody, kOpStore, {ptrId, valId});
                    emitInst(m_fnBody, kOpBranch, {mergeLbl});

                    emitInst(m_fnBody, kOpLabel, {mergeLbl});
                    m_curLabel = mergeLbl;
                    return;
                }
                if (rootBase != kInvalidRvsdgNode && m_graph.nodeOps[rootBase] == RvsdgOp::IndexLoad) {
                    const uint32_t ris = m_graph.nodeInputStart[rootBase];
                    const RvsdgNodeId outerBase = m_graph.inputPool[ris + 1U];
                    const RvsdgNodeId outerIdxNode = m_graph.inputPool[ris + 2U];
                    SsboBinding outerSb;
                    if (findSsbo(outerBase, outerSb)) {
                        const uint32_t outerIdxId = ensureU32Index(outerIdxNode);
                        const uint32_t boolTy = getBoolType();
                        const uint32_t lenId = getHoistedArrayLength(outerSb);
                        const uint32_t inbOuter = nextId();
                        emitInst(m_fnBody, kOpULessThan, {boolTy, inbOuter, outerIdxId, lenId});
                        const uint32_t inbInner = nextId();
                        emitInst(m_fnBody, kOpULessThan,
                                 {boolTy, inbInner, idxId, getConstU32(static_cast<uint32_t>(ai.length))});
                        const uint32_t inbId = nextId();
                        emitInst(m_fnBody, kOpLogicalAnd, {boolTy, inbId, inbOuter, inbInner});

                        const uint32_t thenLbl = nextId();
                        const uint32_t mergeLbl = nextId();
                        emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                        emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                        emitInst(m_fnBody, kOpLabel, {thenLbl});
                        const uint32_t storeSpvTy = getValueType(ty);
                        const uint32_t ptrTy = getPointerType(kStorageBuffer, storeSpvTy);
                        const uint32_t ptrId = nextId();
                        std::vector<uint32_t> chainOps = {ptrTy, ptrId, outerSb.varId, getConstU32(0U), outerIdxId};
                        for (uint32_t fi : outerFieldsRev) {
                            chainOps.push_back(getConstU32(fi));
                        }
                        chainOps.push_back(idxId);
                        for (uint32_t i = 0; i < fpCount; ++i) {
                            chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + i]));
                        }
                        emitInst(m_fnBody, kOpAccessChain, chainOps);
                        emitInst(m_fnBody, kOpStore, {ptrId, valId});
                        emitInst(m_fnBody, kOpBranch, {mergeLbl});

                        emitInst(m_fnBody, kOpLabel, {mergeLbl});
                        m_curLabel = mergeLbl;
                        return;
                    }
                }
            }
            fail("unsupported index store target inside '@kernel' SPIR-V emitter");
            return;
        }
        case RvsdgOp::FieldProj:
        case RvsdgOp::TupleProj:
        case RvsdgOp::SimdLane: {
            const uint32_t baseId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpCompositeExtract, {resTy, id, baseId, m_graph.nodeAux[n]});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::StructConstruct:
        case RvsdgOp::ArrayConstruct:
        case RvsdgOp::SimdConstruct: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            std::vector<uint32_t> ops = {resTy, id};
            for (uint32_t i = 0; i < ic; ++i) {
                ops.push_back(getNodeVal(m_graph.inputPool[is + i]));
            }
            emitInst(m_fnBody, kOpCompositeConstruct, ops);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdSplat: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t scalarId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t lanes = m_sema.types.simdVecInfo(ty).lanes;
            const uint32_t id = nextId();
            std::vector<uint32_t> ops = {resTy, id};
            for (uint32_t i = 0; i < lanes; ++i) {
                ops.push_back(scalarId);
            }
            emitInst(m_fnBody, kOpCompositeConstruct, ops);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::Neg: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t id = nextId();
            const bool isFlt = m_sema.types.isFloat(ty)
                || (m_sema.types.isSimdVec(ty) && m_sema.types.isFloat(m_sema.types.simdVecInfo(ty).elem));
            emitInst(m_fnBody, isFlt ? kOpFNegate : kOpSNegate, {resTy, id, a});
            if (isFlt) {
                maybeDecorateNoContraction(id, flags);
            }
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::Not: {
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpLogicalNot, {getBoolType(), id, getNodeVal(m_graph.inputPool[is])});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::BitNot: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpNot, {resTy, id, getNodeVal(m_graph.inputPool[is])});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::CastFrom:
        case RvsdgOp::CastTrunc:
        case RvsdgOp::CastSat:
        case RvsdgOp::Bitcast: {
            const RvsdgNodeId srcNode = m_graph.inputPool[is];
            const TypeId srcTy = m_graph.nodeTypes[srcNode];
            const uint32_t srcId = getNodeVal(srcNode);
            const uint32_t srcSpvTy = getValueType(srcTy);
            const uint32_t dstSpvTy = getValueType(ty);
            if (srcSpvTy == dstSpvTy) {
                m_nodeSpvId[n] = srcId;
                return;
            }
            if (op == RvsdgOp::CastSat) {
                const uint32_t boolTy = getBoolType();
                if (m_sema.types.isFloat(srcTy) && m_sema.types.isSignedInt(ty)) {
                    const uint32_t isNan = nextId();
                    emitInst(m_fnBody, kOpIsNan, {boolTy, isNan, srcId});
                    const uint32_t tooLow = nextId();
                    emitInst(m_fnBody, kOpFOrdLessThanEqual, {boolTy, tooLow, srcId, getConstF32(-2147483648.0F)});
                    const uint32_t tooHigh = nextId();
                    emitInst(m_fnBody, kOpFOrdGreaterThanEqual, {boolTy, tooHigh, srcId, getConstF32(2147483648.0F)});
                    const uint32_t bad1 = nextId();
                    emitInst(m_fnBody, kOpLogicalOr, {boolTy, bad1, isNan, tooLow});
                    const uint32_t bad = nextId();
                    emitInst(m_fnBody, kOpLogicalOr, {boolTy, bad, bad1, tooHigh});
                    const uint32_t safeF = nextId();
                    emitInst(m_fnBody, kOpSelect, {srcSpvTy, safeF, bad, getConstF32(0.0F), srcId});
                    const uint32_t conv = nextId();
                    emitInst(m_fnBody, kOpConvertFToS, {dstSpvTy, conv, safeF});
                    const uint32_t r1 = nextId();
                    emitInst(m_fnBody, kOpSelect,
                             {dstSpvTy, r1, tooHigh, getConstI32(std::numeric_limits<int32_t>::max()), conv});
                    const uint32_t r2 = nextId();
                    emitInst(m_fnBody, kOpSelect,
                             {dstSpvTy, r2, tooLow, getConstI32(std::numeric_limits<int32_t>::min()), r1});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {dstSpvTy, res, isNan, getConstI32(0), r2});
                    m_nodeSpvId[n] = res;
                    return;
                }
                if (m_sema.types.isFloat(srcTy) && m_sema.types.isUnsignedInt(ty)) {
                    const uint32_t isNan = nextId();
                    emitInst(m_fnBody, kOpIsNan, {boolTy, isNan, srcId});
                    const uint32_t tooLow = nextId();
                    emitInst(m_fnBody, kOpFOrdLessThanEqual, {boolTy, tooLow, srcId, getConstF32(0.0F)});
                    const uint32_t tooHigh = nextId();
                    emitInst(m_fnBody, kOpFOrdGreaterThanEqual, {boolTy, tooHigh, srcId, getConstF32(4294967296.0F)});
                    const uint32_t lowOrNan = nextId();
                    emitInst(m_fnBody, kOpLogicalOr, {boolTy, lowOrNan, isNan, tooLow});
                    const uint32_t bad = nextId();
                    emitInst(m_fnBody, kOpLogicalOr, {boolTy, bad, lowOrNan, tooHigh});
                    const uint32_t safeF = nextId();
                    emitInst(m_fnBody, kOpSelect, {srcSpvTy, safeF, bad, getConstF32(0.0F), srcId});
                    const uint32_t conv = nextId();
                    emitInst(m_fnBody, kOpConvertFToU, {dstSpvTy, conv, safeF});
                    const uint32_t r1 = nextId();
                    emitInst(m_fnBody, kOpSelect, {dstSpvTy, r1, tooHigh, getConstU32(0xFFFFFFFFU), conv});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {dstSpvTy, res, lowOrNan, getConstU32(0U), r1});
                    m_nodeSpvId[n] = res;
                    return;
                }
                if (m_sema.types.isSignedInt(srcTy) && m_sema.types.isUnsignedInt(ty)) {
                    const uint32_t isNeg = nextId();
                    emitInst(m_fnBody, kOpSLessThan, {boolTy, isNeg, srcId, getConstI32(0)});
                    const uint32_t casted = nextId();
                    emitInst(m_fnBody, kOpBitcast, {dstSpvTy, casted, srcId});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {dstSpvTy, res, isNeg, getConstU32(0U), casted});
                    m_nodeSpvId[n] = res;
                    return;
                }
                if (m_sema.types.isUnsignedInt(srcTy) && m_sema.types.isSignedInt(ty)) {
                    const uint32_t tooBig = nextId();
                    emitInst(m_fnBody, kOpUGreaterThan, {boolTy, tooBig, srcId, getConstU32(0x7FFFFFFFU)});
                    const uint32_t casted = nextId();
                    emitInst(m_fnBody, kOpBitcast, {dstSpvTy, casted, srcId});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect,
                             {dstSpvTy, res, tooBig, getConstI32(std::numeric_limits<int32_t>::max()), casted});
                    m_nodeSpvId[n] = res;
                    return;
                }
            }
            const uint32_t id = nextId();
            if (op == RvsdgOp::Bitcast) {
                emitInst(m_fnBody, kOpBitcast, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(ty) && m_sema.types.isUnsignedInt(srcTy)) {
                emitInst(m_fnBody, kOpConvertUToF, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(ty) && m_sema.types.isSignedInt(srcTy)) {
                emitInst(m_fnBody, kOpConvertSToF, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(srcTy) && m_sema.types.isSignedInt(ty)) {
                emitInst(m_fnBody, kOpConvertFToS, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(srcTy) && m_sema.types.isUnsignedInt(ty)) {
                emitInst(m_fnBody, kOpConvertFToU, {dstSpvTy, id, srcId});
            } else if (srcTy == kBoolType && m_sema.types.isInt(ty)) {
                const uint32_t one = m_sema.types.isSignedInt(ty) ? getConstI32(1) : getConstU32(1U);
                const uint32_t zero = m_sema.types.isSignedInt(ty) ? getConstI32(0) : getConstU32(0U);
                emitInst(m_fnBody, kOpSelect, {dstSpvTy, id, srcId, one, zero});
            } else {
                emitInst(m_fnBody, kOpBitcast, {dstSpvTy, id, srcId});
            }
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::Add:
        case RvsdgOp::Sub:
        case RvsdgOp::Mul:
        case RvsdgOp::Div: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            const uint16_t spvOp = (op == RvsdgOp::Add) ? kOpFAdd
                : (op == RvsdgOp::Sub)                  ? kOpFSub
                : (op == RvsdgOp::Mul)                  ? kOpFMul
                                                        : kOpFDiv;
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            maybeDecorateNoContraction(id, flags);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdScale: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t v = getNodeVal(m_graph.inputPool[is]);
            const uint32_t s = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpVectorTimesScalar, {resTy, id, v, s});
            maybeDecorateNoContraction(id, flags);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::WrapAdd:
        case RvsdgOp::WrapSub:
        case RvsdgOp::WrapMul: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            const uint16_t spvOp = (op == RvsdgOp::WrapAdd) ? kOpIAdd : ((op == RvsdgOp::WrapSub) ? kOpISub : kOpIMul);
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SatAdd:
        case RvsdgOp::SatSub: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t condTy = getBoolOrVecBoolType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            const bool isSigned = m_sema.types.isSignedInt(elemTy);
            if (!isSigned) {
                if (op == RvsdgOp::SatAdd) {
                    const uint32_t sum = nextId();
                    emitInst(m_fnBody, kOpIAdd, {resTy, sum, a, b});
                    const uint32_t ov = nextId();
                    emitInst(m_fnBody, kOpULessThan, {condTy, ov, sum, a});
                    const uint32_t maxU = getSplatConst(ty, getConstU32(0xFFFFFFFFU));
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {resTy, res, ov, maxU, sum});
                    m_nodeSpvId[n] = res;
                } else {
                    const uint32_t ge = nextId();
                    emitInst(m_fnBody, kOpUGreaterThanEqual, {condTy, ge, a, b});
                    const uint32_t diff = nextId();
                    emitInst(m_fnBody, kOpISub, {resTy, diff, a, b});
                    const uint32_t zeroU = getSplatConst(ty, getConstU32(0U));
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {resTy, res, ge, diff, zeroU});
                    m_nodeSpvId[n] = res;
                }
            } else {
                const uint32_t raw = nextId();
                emitInst(m_fnBody, (op == RvsdgOp::SatAdd) ? kOpIAdd : kOpISub, {resTy, raw, a, b});
                const uint32_t x1 = nextId();
                emitInst(m_fnBody, kOpBitwiseXor, {resTy, x1, a, (op == RvsdgOp::SatAdd) ? raw : b});
                const uint32_t x2 = nextId();
                emitInst(m_fnBody, kOpBitwiseXor, {resTy, x2, (op == RvsdgOp::SatAdd) ? b : a, raw});
                const uint32_t ovMask = nextId();
                emitInst(m_fnBody, kOpBitwiseAnd, {resTy, ovMask, x1, x2});
                const uint32_t zeroI = getSplatConst(ty, getConstI32(0));
                const uint32_t ov = nextId();
                emitInst(m_fnBody, kOpSLessThan, {condTy, ov, ovMask, zeroI});
                const uint32_t negA = nextId();
                emitInst(m_fnBody, kOpSLessThan, {condTy, negA, a, zeroI});
                const uint32_t minI = getSplatConst(ty, getConstI32(std::numeric_limits<int32_t>::min()));
                const uint32_t maxI = getSplatConst(ty, getConstI32(std::numeric_limits<int32_t>::max()));
                const uint32_t clampVal = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, clampVal, negA, minI, maxI});
                const uint32_t res = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, res, ov, clampVal, raw});
                m_nodeSpvId[n] = res;
            }
            return;
        }
        case RvsdgOp::DivOr:
        case RvsdgOp::RemOr: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t boolTy = getBoolType();
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t fb = getNodeVal(m_graph.inputPool[is + 2U]);
            const bool isSigned = m_sema.types.isSignedInt(ty);
            if (!isSigned) {
                const uint32_t isZero = nextId();
                emitInst(m_fnBody, kOpIEqual, {boolTy, isZero, b, getConstU32(0U)});
                const uint32_t safeB = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, safeB, isZero, getConstU32(1U), b});
                const uint32_t q = nextId();
                emitInst(m_fnBody, (op == RvsdgOp::DivOr) ? kOpUDiv : kOpUMod, {resTy, q, a, safeB});
                const uint32_t res = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, res, isZero, fb, q});
                m_nodeSpvId[n] = res;
            } else {
                const uint32_t isZero = nextId();
                emitInst(m_fnBody, kOpIEqual, {boolTy, isZero, b, getConstI32(0)});
                const uint32_t isMin = nextId();
                emitInst(m_fnBody, kOpIEqual, {boolTy, isMin, a, getConstI32(std::numeric_limits<int32_t>::min())});
                const uint32_t isNeg1 = nextId();
                emitInst(m_fnBody, kOpIEqual, {boolTy, isNeg1, b, getConstI32(-1)});
                const uint32_t isOv = nextId();
                emitInst(m_fnBody, kOpLogicalAnd, {boolTy, isOv, isMin, isNeg1});
                const uint32_t bad = nextId();
                emitInst(m_fnBody, kOpLogicalOr, {boolTy, bad, isZero, isOv});
                const uint32_t safeB = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, safeB, bad, getConstI32(1), b});
                const uint32_t q = nextId();
                emitInst(m_fnBody, (op == RvsdgOp::DivOr) ? kOpSDiv : kOpSRem, {resTy, q, a, safeB});
                const uint32_t res = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, res, bad, fb, q});
                m_nodeSpvId[n] = res;
            }
            return;
        }
        case RvsdgOp::BitAnd:
        case RvsdgOp::BitOr:
        case RvsdgOp::BitXor:
        case RvsdgOp::Shl:
        case RvsdgOp::Shr: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const RvsdgNodeId bNode = m_graph.inputPool[is + 1U];
            uint32_t b = getNodeVal(bNode);
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            uint16_t spvOp = kOpBitwiseAnd;
            if (op == RvsdgOp::BitOr) {
                spvOp = kOpBitwiseOr;
            } else if (op == RvsdgOp::BitXor) {
                spvOp = kOpBitwiseXor;
            } else if (op == RvsdgOp::Shl || op == RvsdgOp::Shr) {
                const TypeId bTy = m_graph.nodeTypes[bNode];
                const TypeId bElemTy = m_sema.types.isSimdVec(bTy) ? m_sema.types.simdVecInfo(bTy).elem : bTy;
                const uint32_t maskScalar = m_sema.types.isSignedInt(bElemTy) ? getConstI32(31) : getConstU32(31U);
                const uint32_t maskId = getSplatConst(bTy, maskScalar);
                const uint32_t bSpvTy = getValueType(bTy);
                const uint32_t maskedB = nextId();
                emitInst(m_fnBody, kOpBitwiseAnd, {bSpvTy, maskedB, b, maskId});
                b = maskedB;
                spvOp = (op == RvsdgOp::Shl)
                    ? kOpShiftLeftLogical
                    : (m_sema.types.isSignedInt(elemTy) ? kOpShiftRightArithmetic : kOpShiftRightLogical);
            }
            const uint32_t id = nextId();
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::Eq:
        case RvsdgOp::Ne: {
            const RvsdgNodeId ln = m_graph.inputPool[is];
            const RvsdgNodeId rn = m_graph.inputPool[is + 1U];
            const TypeId argTy = m_graph.nodeTypes[ln];
            const uint32_t a = getNodeVal(ln);
            const uint32_t b = getNodeVal(rn);
            m_nodeSpvId[n] = emitEquality(argTy, a, b, op == RvsdgOp::Ne);
            return;
        }
        case RvsdgOp::Lt:
        case RvsdgOp::Le:
        case RvsdgOp::Gt:
        case RvsdgOp::Ge: {
            const RvsdgNodeId ln = m_graph.inputPool[is];
            const RvsdgNodeId rn = m_graph.inputPool[is + 1U];
            const TypeId argTy = m_graph.nodeTypes[ln];
            const uint32_t a = getNodeVal(ln);
            const uint32_t b = getNodeVal(rn);
            const uint32_t id = nextId();
            uint16_t spvOp = kOpULessThan;
            if (m_sema.types.isFloat(argTy)) {
                switch (op) {
                case RvsdgOp::Lt:
                    spvOp = kOpFOrdLessThan;
                    break;
                case RvsdgOp::Le:
                    spvOp = kOpFOrdLessThanEqual;
                    break;
                case RvsdgOp::Gt:
                    spvOp = kOpFOrdGreaterThan;
                    break;
                case RvsdgOp::Ge:
                    spvOp = kOpFOrdGreaterThanEqual;
                    break;
                default:
                    break;
                }
            } else if (m_sema.types.isSignedInt(argTy)) {
                switch (op) {
                case RvsdgOp::Lt:
                    spvOp = kOpSLessThan;
                    break;
                case RvsdgOp::Le:
                    spvOp = kOpSLessThanEqual;
                    break;
                case RvsdgOp::Gt:
                    spvOp = kOpSGreaterThan;
                    break;
                case RvsdgOp::Ge:
                    spvOp = kOpSGreaterThanEqual;
                    break;
                default:
                    break;
                }
            } else {
                switch (op) {
                case RvsdgOp::Lt:
                    spvOp = kOpULessThan;
                    break;
                case RvsdgOp::Le:
                    spvOp = kOpULessThanEqual;
                    break;
                case RvsdgOp::Gt:
                    spvOp = kOpUGreaterThan;
                    break;
                case RvsdgOp::Ge:
                    spvOp = kOpUGreaterThanEqual;
                    break;
                default:
                    break;
                }
            }
            emitInst(m_fnBody, spvOp, {getBoolType(), id, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::LogAnd:
        case RvsdgOp::LogOr: {
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, (op == RvsdgOp::LogAnd) ? kOpLogicalAnd : kOpLogicalOr, {getBoolType(), id, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::FloatFma: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t c = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslFma, a, b, c});
            maybeDecorateNoContraction(id, flags);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::FloatMin:
        case RvsdgOp::FloatMax: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            uint32_t glslOp = 0U;
            if (m_sema.types.isFloat(elemTy)) {
                glslOp = (op == RvsdgOp::FloatMin) ? kGlslNMin : kGlslNMax;
            } else if (m_sema.types.isSignedInt(elemTy)) {
                glslOp = (op == RvsdgOp::FloatMin) ? kGlslSMin : kGlslSMax;
            } else {
                glslOp = (op == RvsdgOp::FloatMin) ? kGlslUMin : kGlslUMax;
            }
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, glslOp, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::FloatSqrt: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslSqrt, a});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdAbs: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            if (m_sema.types.isFloat(elemTy)) {
                const uint32_t id = nextId();
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslFAbs, a});
                m_nodeSpvId[n] = id;
            } else if (m_sema.types.isSignedInt(elemTy)) {
                const uint32_t absVal = nextId();
                emitInst(m_fnBody, kOpExtInst, {resTy, absVal, m_glslExtId, kGlslSAbs, a});
                const uint32_t condTy = getBoolOrVecBoolType(ty);
                const uint32_t minI = getSplatConst(ty, getConstI32(std::numeric_limits<int32_t>::min()));
                const uint32_t maxI = getSplatConst(ty, getConstI32(std::numeric_limits<int32_t>::max()));
                const uint32_t isMin = nextId();
                emitInst(m_fnBody, kOpIEqual, {condTy, isMin, a, minI});
                const uint32_t sat = nextId();
                emitInst(m_fnBody, kOpSelect, {resTy, sat, isMin, maxI, absVal});
                m_nodeSpvId[n] = sat;
            } else {
                m_nodeSpvId[n] = a;
            }
            return;
        }
        case RvsdgOp::SimdDot: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpDot, {resTy, id, a, b});
            maybeDecorateNoContraction(id, flags);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdSum: {
            const RvsdgNodeId vn = m_graph.inputPool[is];
            const TypeId vecTy = m_graph.nodeTypes[vn];
            const uint32_t vId = getNodeVal(vn);
            const uint32_t lanes = m_sema.types.simdVecInfo(vecTy).lanes;
            const uint32_t resTy = getValueType(ty);
            const bool isFlt = m_sema.types.isFloat(ty);
            uint32_t acc = nextId();
            emitInst(m_fnBody, kOpCompositeExtract, {resTy, acc, vId, 0U});
            for (uint32_t l = 1U; l < lanes; ++l) {
                const uint32_t laneVal = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {resTy, laneVal, vId, l});
                const uint32_t nextAcc = nextId();
                emitInst(m_fnBody, isFlt ? kOpFAdd : kOpIAdd, {resTy, nextAcc, acc, laneVal});
                if (isFlt) {
                    maybeDecorateNoContraction(nextAcc, flags);
                }
                acc = nextAcc;
            }
            m_nodeSpvId[n] = acc;
            return;
        }
        case RvsdgOp::Gamma: {
            const RvsdgRegionId gammaReg = m_graph.nodeAux[n];
            const uint32_t condId = getNodeVal(m_graph.regionPredNode[gammaReg]);
            const uint32_t ss = m_graph.regionSubStart[gammaReg];
            const RvsdgRegionId thenReg = m_graph.subregionPool[ss];
            const RvsdgRegionId elseReg = m_graph.subregionPool[ss + 1U];
            const bool hasVal = (ty != kUnitType && ty != kNeverType);
            const bool elseEmpty = (m_graph.regionFirstNode[elseReg] == kInvalidRvsdgNode) && !hasVal;

            const uint32_t thenLbl = nextId();
            const uint32_t mergeLbl = nextId();
            const uint32_t elseLbl = elseEmpty ? mergeLbl : nextId();

            emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
            emitInst(m_fnBody, kOpBranchConditional, {condId, thenLbl, elseLbl});

            // Then branch.
            emitInst(m_fnBody, kOpLabel, {thenLbl});
            m_curLabel = thenLbl;
            m_blockTerminated = false;
            emitRegion(thenReg);
            const bool thenTerm = m_blockTerminated;
            const uint32_t thenEndLbl = m_curLabel;
            uint32_t thenValId = 0;
            if (!thenTerm) {
                if (hasVal && m_graph.regionResultCount[thenReg] >= 2U) {
                    thenValId = getNodeVal(m_graph.portPool[m_graph.regionResultStart[thenReg] + 1U]);
                }
                emitInst(m_fnBody, kOpBranch, {mergeLbl});
            }

            // Else branch.
            bool elseTerm = false;
            uint32_t elseEndLbl = elseLbl;
            uint32_t elseValId = 0;
            if (!elseEmpty) {
                emitInst(m_fnBody, kOpLabel, {elseLbl});
                m_curLabel = elseLbl;
                m_blockTerminated = false;
                emitRegion(elseReg);
                elseTerm = m_blockTerminated;
                elseEndLbl = m_curLabel;
                if (!elseTerm) {
                    if (hasVal && m_graph.regionResultCount[elseReg] >= 2U) {
                        elseValId = getNodeVal(m_graph.portPool[m_graph.regionResultStart[elseReg] + 1U]);
                    }
                    emitInst(m_fnBody, kOpBranch, {mergeLbl});
                }
            }

            emitInst(m_fnBody, kOpLabel, {mergeLbl});
            m_curLabel = mergeLbl;
            if (thenTerm && elseTerm) {
                emitInst(m_fnBody, kOpUnreachable, {});
                m_blockTerminated = true;
                return;
            }
            m_blockTerminated = false;
            if (hasVal) {
                const uint32_t resTy = getValueType(ty);
                if (!thenTerm && !elseTerm) {
                    if (thenValId == 0U || elseValId == 0U) {
                        fail("missing Gamma branch result value");
                        return;
                    }
                    const uint32_t phiId = nextId();
                    emitInst(m_fnBody, kOpPhi, {resTy, phiId, thenValId, thenEndLbl, elseValId, elseEndLbl});
                    m_nodeSpvId[n] = phiId;
                } else if (!thenTerm) {
                    if (thenValId == 0U) {
                        fail("missing Gamma branch result value");
                        return;
                    }
                    m_nodeSpvId[n] = thenValId;
                } else {
                    if (elseValId == 0U) {
                        fail("missing Gamma branch result value");
                        return;
                    }
                    m_nodeSpvId[n] = elseValId;
                }
            }
            return;
        }
        case RvsdgOp::Theta: {
            const RvsdgRegionId thetaReg = m_graph.nodeAux[n];
            const uint32_t hdrLbl = nextId();
            const uint32_t bodyLbl = nextId();
            const uint32_t contLbl = nextId();
            const uint32_t mergeLbl = nextId();

            if (m_graph.regionLoopIsCounted[thetaReg] != 0) {
                const RvsdgNodeId startNode = m_graph.regionLoopStart[thetaReg];
                const RvsdgNodeId endNode = m_graph.regionLoopEnd[thetaReg];
                const RvsdgNodeId indVarNode = m_graph.regionLoopVarNode[thetaReg];
                const TypeId idxTy = m_graph.nodeTypes[indVarNode];
                const uint32_t idxSpvTy = getValueType(idxTy);
                const bool isSigned = m_sema.types.isSignedInt(idxTy);
                const bool inclusive = (m_graph.regionLoopInclusive[thetaReg] != 0);

                const uint32_t startId = getNodeVal(startNode);
                const uint32_t endId = getNodeVal(endNode);
                const uint32_t ptrIdx = getPointerType(kStorageFunction, idxSpvTy);
                const uint32_t indVarPtr = nextId();
                emitInst(m_fnVars, kOpVariable, {ptrIdx, indVarPtr, kStorageFunction});
                emitInst(m_fnBody, kOpStore, {indVarPtr, startId});
                emitInst(m_fnBody, kOpBranch, {hdrLbl});

                emitInst(m_fnBody, kOpLabel, {hdrLbl});
                const uint32_t curIdx = nextId();
                emitInst(m_fnBody, kOpLoad, {idxSpvTy, curIdx, indVarPtr});
                const uint32_t condId = nextId();
                const uint16_t cmpOp = isSigned ? (inclusive ? kOpSLessThanEqual : kOpSLessThan)
                                                : (inclusive ? kOpULessThanEqual : kOpULessThan);
                emitInst(m_fnBody, cmpOp, {getBoolType(), condId, curIdx, endId});
                emitInst(m_fnBody, kOpLoopMerge, {mergeLbl, contLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {condId, bodyLbl, mergeLbl});

                emitInst(m_fnBody, kOpLabel, {bodyLbl});
                m_curLabel = bodyLbl;
                m_blockTerminated = false;
                m_nodeSpvId[indVarNode] = curIdx;
                m_loopStack.push_back(LoopTarget{mergeLbl, contLbl});
                emitRegion(thetaReg);
                m_loopStack.pop_back();
                if (!m_blockTerminated) {
                    emitInst(m_fnBody, kOpBranch, {contLbl});
                }

                emitInst(m_fnBody, kOpLabel, {contLbl});
                const uint32_t curIdx2 = nextId();
                emitInst(m_fnBody, kOpLoad, {idxSpvTy, curIdx2, indVarPtr});
                const uint32_t one = isSigned ? getConstI32(1) : getConstU32(1U);
                if (inclusive) {
                    const uint32_t atEnd = nextId();
                    emitInst(m_fnBody, kOpIEqual, {getBoolType(), atEnd, curIdx2, endId});
                    const uint32_t nextIdx = nextId();
                    emitInst(m_fnBody, kOpIAdd, {idxSpvTy, nextIdx, curIdx2, one});
                    emitInst(m_fnBody, kOpStore, {indVarPtr, nextIdx});
                    emitInst(m_fnBody, kOpBranchConditional, {atEnd, mergeLbl, hdrLbl});
                } else {
                    const uint32_t nextIdx = nextId();
                    emitInst(m_fnBody, kOpIAdd, {idxSpvTy, nextIdx, curIdx2, one});
                    emitInst(m_fnBody, kOpStore, {indVarPtr, nextIdx});
                    emitInst(m_fnBody, kOpBranch, {hdrLbl});
                }

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                m_curLabel = mergeLbl;
                m_blockTerminated = false;
                return;
            }

            if (ic > 1U) {
                fail("unsupported non-range 'for' loop in '@kernel' SPIR-V emission");
                return;
            }

            // General unstructured `loop { ... }`.
            emitInst(m_fnBody, kOpBranch, {hdrLbl});
            emitInst(m_fnBody, kOpLabel, {hdrLbl});
            emitInst(m_fnBody, kOpLoopMerge, {mergeLbl, contLbl, 0U});
            emitInst(m_fnBody, kOpBranch, {bodyLbl});

            emitInst(m_fnBody, kOpLabel, {bodyLbl});
            m_curLabel = bodyLbl;
            m_blockTerminated = false;
            m_loopStack.push_back(LoopTarget{mergeLbl, contLbl});
            emitRegion(thetaReg);
            m_loopStack.pop_back();
            if (!m_blockTerminated) {
                emitInst(m_fnBody, kOpBranch, {contLbl});
            }

            emitInst(m_fnBody, kOpLabel, {contLbl});
            emitInst(m_fnBody, kOpBranch, {hdrLbl});

            emitInst(m_fnBody, kOpLabel, {mergeLbl});
            m_curLabel = mergeLbl;
            m_blockTerminated = false;
            return;
        }
        case RvsdgOp::Return:
            emitInst(m_fnBody, kOpReturn, {});
            m_blockTerminated = true;
            return;
        case RvsdgOp::Break:
            if (m_loopStack.empty()) {
                fail("'break' outside loop in '@kernel'");
                return;
            }
            emitInst(m_fnBody, kOpBranch, {m_loopStack.back().mergeLbl});
            m_blockTerminated = true;
            return;
        case RvsdgOp::Continue:
            if (m_loopStack.empty()) {
                fail("'continue' outside loop in '@kernel'");
                return;
            }
            emitInst(m_fnBody, kOpBranch, {m_loopStack.back().contLbl});
            m_blockTerminated = true;
            return;
        default:
            fail(std::string("unsupported RVSDG operation '") + rvsdgOpName(op) + "' in '@kernel' SPIR-V emission");
            return;
        }
    }
};

} // namespace

SpirvEmitResult emitKernelSpirv(const RvsdgModule& mod, uint32_t rvsdgFnIdx, const SemaResult& sema,
                                const StringPool& strings)
{
    if (rvsdgFnIdx >= mod.functions.size()) {
        return SpirvEmitResult{false, {}, "invalid RVSDG function index"};
    }
    const auto& rf = mod.functions[rvsdgFnIdx];
    if (!rf.isKernel || rf.kernelIdx >= sema.kernels.size()) {
        return SpirvEmitResult{false, {}, "SPIR-V emission requires a '@kernel' function"};
    }
    SpirvEmitter emitter(mod, rvsdgFnIdx, sema, strings);
    return emitter.run();
}

} // namespace Stria
