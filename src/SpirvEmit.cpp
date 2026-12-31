// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SpirvEmit.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace Stria {
namespace {

// SPIR-V binary header constants.
inline constexpr uint32_t kSpvMagic = 0x07230203U;
inline constexpr uint32_t kSpvVersion15 = 0x00010500U;
inline constexpr uint32_t kSpvGenerator = 0U;

// SPIR-V opcodes (verified against SPIRV-Tools unified1).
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
inline constexpr uint16_t kOpTypeMatrix = 24U;
inline constexpr uint16_t kOpTypeImage = 25U;
inline constexpr uint16_t kOpTypeSampler = 26U;
inline constexpr uint16_t kOpTypeSampledImage = 27U;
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
inline constexpr uint16_t kOpSpecConstantTrue = 48U;
inline constexpr uint16_t kOpSpecConstantFalse = 49U;
inline constexpr uint16_t kOpSpecConstant = 50U;
inline constexpr uint16_t kOpSpecConstantComposite = 51U;
inline constexpr uint16_t kOpFunction = 54U;
inline constexpr uint16_t kOpFunctionParameter = 55U;
inline constexpr uint16_t kOpFunctionEnd = 56U;
inline constexpr uint16_t kOpFunctionCall = 57U;
inline constexpr uint16_t kOpVariable = 59U;
inline constexpr uint16_t kOpLoad = 61U;
inline constexpr uint16_t kOpStore = 62U;
inline constexpr uint16_t kOpAccessChain = 65U;
inline constexpr uint16_t kOpArrayLength = 68U;
inline constexpr uint16_t kOpDecorate = 71U;
inline constexpr uint16_t kOpMemberDecorate = 72U;
inline constexpr uint16_t kOpVectorExtractDynamic = 77U;
inline constexpr uint16_t kOpVectorInsertDynamic = 78U;
inline constexpr uint16_t kOpVectorShuffle = 79U;
inline constexpr uint16_t kOpCompositeConstruct = 80U;
inline constexpr uint16_t kOpCompositeExtract = 81U;
inline constexpr uint16_t kOpCopyObject = 83U;
inline constexpr uint16_t kOpTranspose = 84U;
inline constexpr uint16_t kOpSampledImage = 86U;
inline constexpr uint16_t kOpImageSampleImplicitLod = 87U;
inline constexpr uint16_t kOpImageSampleExplicitLod = 88U;
inline constexpr uint16_t kOpImageSampleDrefImplicitLod = 89U;
inline constexpr uint16_t kOpImageSampleDrefExplicitLod = 90U;
inline constexpr uint16_t kOpImageFetch = 95U;
inline constexpr uint16_t kOpImageGather = 96U;
inline constexpr uint16_t kOpImageDrefGather = 97U;
inline constexpr uint16_t kOpImageRead = 98U;
inline constexpr uint16_t kOpImageWrite = 99U;
inline constexpr uint16_t kOpImage = 100U;
inline constexpr uint16_t kOpImageQuerySizeLod = 103U;
inline constexpr uint16_t kOpImageQuerySize = 104U;
inline constexpr uint16_t kOpImageQueryLevels = 106U;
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
inline constexpr uint16_t kOpMatrixTimesScalar = 143U;
inline constexpr uint16_t kOpVectorTimesMatrix = 144U;
inline constexpr uint16_t kOpMatrixTimesVector = 145U;
inline constexpr uint16_t kOpMatrixTimesMatrix = 146U;
inline constexpr uint16_t kOpDot = 148U;
inline constexpr uint16_t kOpAny = 154U;
inline constexpr uint16_t kOpAll = 155U;
inline constexpr uint16_t kOpIsNan = 156U;
inline constexpr uint16_t kOpIsInf = 157U;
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
inline constexpr uint16_t kOpBitFieldInsert = 201U;
inline constexpr uint16_t kOpBitFieldSExtract = 202U;
inline constexpr uint16_t kOpBitFieldUExtract = 203U;
inline constexpr uint16_t kOpBitReverse = 204U;
inline constexpr uint16_t kOpBitCount = 205U;
inline constexpr uint16_t kOpDPdx = 207U;
inline constexpr uint16_t kOpDPdy = 208U;
inline constexpr uint16_t kOpFwidth = 209U;
inline constexpr uint16_t kOpControlBarrier = 224U;
inline constexpr uint16_t kOpMemoryBarrier = 225U;
inline constexpr uint16_t kOpAtomicLoad = 227U;
inline constexpr uint16_t kOpAtomicStore = 228U;
inline constexpr uint16_t kOpAtomicExchange = 229U;
inline constexpr uint16_t kOpAtomicCompareExchange = 230U;
inline constexpr uint16_t kOpAtomicIAdd = 234U;
inline constexpr uint16_t kOpAtomicSMin = 236U;
inline constexpr uint16_t kOpAtomicUMin = 237U;
inline constexpr uint16_t kOpAtomicSMax = 238U;
inline constexpr uint16_t kOpAtomicUMax = 239U;
inline constexpr uint16_t kOpAtomicAnd = 240U;
inline constexpr uint16_t kOpAtomicOr = 241U;
inline constexpr uint16_t kOpAtomicXor = 242U;
inline constexpr uint16_t kOpPhi = 245U;
inline constexpr uint16_t kOpLoopMerge = 246U;
inline constexpr uint16_t kOpSelectionMerge = 247U;
inline constexpr uint16_t kOpLabel = 248U;
inline constexpr uint16_t kOpBranch = 249U;
inline constexpr uint16_t kOpBranchConditional = 250U;
inline constexpr uint16_t kOpSwitch = 251U;
inline constexpr uint16_t kOpKill = 252U;
inline constexpr uint16_t kOpReturn = 253U;
inline constexpr uint16_t kOpReturnValue = 254U;
inline constexpr uint16_t kOpUnreachable = 255U;

// SPIR-V enum constants.
inline constexpr uint32_t kCapShader = 1U;
inline constexpr uint32_t kCapSampleRateShading = 35U;
inline constexpr uint32_t kCapStorageImageExtendedFormats = 49U;
inline constexpr uint32_t kCapImageQuery = 50U;
inline constexpr uint32_t kCapShaderLayer = 69U;
inline constexpr uint32_t kCapShaderViewportIndex = 70U;
inline constexpr uint32_t kCapDrawParameters = 4427U;
inline constexpr uint32_t kCapDenormFlushToZero = 4465U;
inline constexpr uint32_t kCapSignedZeroInfNanPreserve = 4466U;
inline constexpr uint32_t kCapRoundingModeRTE = 4467U;
inline constexpr uint32_t kCapShaderNonUniform = 5301U;
inline constexpr uint32_t kCapRuntimeDescriptorArray = 5302U;
inline constexpr uint32_t kCapSampledImageArrayNonUniformIndexing = 5307U;
inline constexpr uint32_t kCapStorageImageArrayNonUniformIndexing = 5309U;

inline constexpr uint32_t kAddrLogical = 0U;
inline constexpr uint32_t kMemGlsl450 = 1U;
inline constexpr uint32_t kExecModelVertex = 0U;
inline constexpr uint32_t kExecModelFragment = 4U;
inline constexpr uint32_t kExecModelGlCompute = 5U;
inline constexpr uint32_t kExecModeOriginUpperLeft = 7U;
inline constexpr uint32_t kExecModeEarlyFragmentTests = 9U;
inline constexpr uint32_t kExecModeDepthReplacing = 12U;
inline constexpr uint32_t kExecModeDepthGreater = 14U;
inline constexpr uint32_t kExecModeDepthLess = 15U;
inline constexpr uint32_t kExecModeDepthUnchanged = 16U;
inline constexpr uint32_t kExecModeLocalSize = 17U;
inline constexpr uint32_t kExecModeDenormFlushToZero = 4460U;
inline constexpr uint32_t kExecModeSignedZeroInfNanPreserve = 4461U;
inline constexpr uint32_t kExecModeRoundingModeRTE = 4462U;

inline constexpr uint32_t kStorageUniformConstant = 0U;
inline constexpr uint32_t kStorageInput = 1U;
inline constexpr uint32_t kStorageUniform = 2U;
inline constexpr uint32_t kStorageOutput = 3U;
inline constexpr uint32_t kStorageWorkgroup = 4U;
inline constexpr uint32_t kStorageFunction = 7U;
inline constexpr uint32_t kStoragePushConstant = 9U;
inline constexpr uint32_t kStorageBuffer = 12U;

inline constexpr uint32_t kDecSpecId = 1U;
inline constexpr uint32_t kDecBlock = 2U;
inline constexpr uint32_t kDecColMajor = 5U;
inline constexpr uint32_t kDecArrayStride = 6U;
inline constexpr uint32_t kDecMatrixStride = 7U;
inline constexpr uint32_t kDecBuiltIn = 11U;
inline constexpr uint32_t kDecNoPerspective = 13U;
inline constexpr uint32_t kDecFlat = 14U;
inline constexpr uint32_t kDecCentroid = 16U;
inline constexpr uint32_t kDecSample = 17U;
inline constexpr uint32_t kDecNonWritable = 24U;
inline constexpr uint32_t kDecNonReadable = 25U;
inline constexpr uint32_t kDecLocation = 30U;
inline constexpr uint32_t kDecIndex = 32U;
inline constexpr uint32_t kDecBinding = 33U;
inline constexpr uint32_t kDecDescriptorSet = 34U;
inline constexpr uint32_t kDecOffset = 35U;
inline constexpr uint32_t kDecNoContraction = 42U;
inline constexpr uint32_t kDecNonUniform = 5300U;

inline constexpr uint32_t kBuiltInPosition = 0U;
inline constexpr uint32_t kBuiltInPointSize = 1U;
inline constexpr uint32_t kBuiltInLayer = 9U;
inline constexpr uint32_t kBuiltInViewportIndex = 10U;
inline constexpr uint32_t kBuiltInFragCoord = 15U;
inline constexpr uint32_t kBuiltInPointCoord = 16U;
inline constexpr uint32_t kBuiltInFrontFacing = 17U;
inline constexpr uint32_t kBuiltInSampleId = 18U;
inline constexpr uint32_t kBuiltInSamplePosition = 19U;
inline constexpr uint32_t kBuiltInSampleMask = 20U;
inline constexpr uint32_t kBuiltInFragDepth = 22U;
inline constexpr uint32_t kBuiltInHelperInvocation = 23U;
inline constexpr uint32_t kBuiltInNumWorkgroups = 24U;
inline constexpr uint32_t kBuiltInWorkgroupSize = 25U;
inline constexpr uint32_t kBuiltInWorkgroupId = 26U;
inline constexpr uint32_t kBuiltInLocalInvocationId = 27U;
inline constexpr uint32_t kBuiltInGlobalInvocationId = 28U;
inline constexpr uint32_t kBuiltInLocalInvocationIndex = 29U;
inline constexpr uint32_t kBuiltInVertexIndex = 42U;
inline constexpr uint32_t kBuiltInInstanceIndex = 43U;
inline constexpr uint32_t kBuiltInBaseVertex = 4424U;
inline constexpr uint32_t kBuiltInBaseInstance = 4425U;
inline constexpr uint32_t kBuiltInDrawIndex = 4426U;

inline constexpr uint32_t kImgFmtRgba32f = 1U;
inline constexpr uint32_t kImgFmtRgba16f = 2U;
inline constexpr uint32_t kImgFmtR32f = 3U;
inline constexpr uint32_t kImgFmtRgba8 = 4U;
inline constexpr uint32_t kImgFmtRgba8Snorm = 5U;
inline constexpr uint32_t kImgFmtRg32f = 6U;
inline constexpr uint32_t kImgFmtRgba32i = 21U;
inline constexpr uint32_t kImgFmtRgba16i = 22U;
inline constexpr uint32_t kImgFmtRgba8i = 23U;
inline constexpr uint32_t kImgFmtR32i = 24U;
inline constexpr uint32_t kImgFmtRgba32ui = 30U;
inline constexpr uint32_t kImgFmtRgba16ui = 31U;
inline constexpr uint32_t kImgFmtRgba8ui = 32U;
inline constexpr uint32_t kImgFmtR32ui = 33U;

inline constexpr uint32_t kScopeDevice = 1U;
inline constexpr uint32_t kScopeWorkgroup = 2U;

inline constexpr uint32_t kMemSemAcquire = 0x00000002U;
inline constexpr uint32_t kMemSemRelease = 0x00000004U;
inline constexpr uint32_t kMemSemAcquireRelease = 0x00000008U;
inline constexpr uint32_t kMemSemUniformMemory = 0x00000040U;
inline constexpr uint32_t kMemSemWorkgroupMemory = 0x00000100U;
inline constexpr uint32_t kMemSemImageMemory = 0x00000800U;

inline constexpr uint32_t kDim2D = 1U;
inline constexpr uint32_t kDim3D = 2U;
inline constexpr uint32_t kDimCube = 3U;
inline constexpr uint32_t kImageOperandsBias = 1U;
inline constexpr uint32_t kImageOperandsLod = 2U;
inline constexpr uint32_t kImageOperandsGrad = 4U;

// GLSL.std.450 instruction numbers.
inline constexpr uint32_t kGlslRound = 1U;
inline constexpr uint32_t kGlslTrunc = 3U;
inline constexpr uint32_t kGlslFAbs = 4U;
inline constexpr uint32_t kGlslSAbs = 5U;
inline constexpr uint32_t kGlslFSign = 6U;
inline constexpr uint32_t kGlslSSign = 7U;
inline constexpr uint32_t kGlslFloor = 8U;
inline constexpr uint32_t kGlslCeil = 9U;
inline constexpr uint32_t kGlslFract = 10U;
inline constexpr uint32_t kGlslRadians = 11U;
inline constexpr uint32_t kGlslDegrees = 12U;
inline constexpr uint32_t kGlslSin = 13U;
inline constexpr uint32_t kGlslCos = 14U;
inline constexpr uint32_t kGlslTan = 15U;
inline constexpr uint32_t kGlslAsin = 16U;
inline constexpr uint32_t kGlslAcos = 17U;
inline constexpr uint32_t kGlslAtan = 18U;
inline constexpr uint32_t kGlslAtan2 = 25U;
inline constexpr uint32_t kGlslPow = 26U;
inline constexpr uint32_t kGlslExp = 27U;
inline constexpr uint32_t kGlslLog = 28U;
inline constexpr uint32_t kGlslExp2 = 29U;
inline constexpr uint32_t kGlslLog2 = 30U;
inline constexpr uint32_t kGlslSqrt = 31U;
inline constexpr uint32_t kGlslInverseSqrt = 32U;
inline constexpr uint32_t kGlslDeterminant = 33U;
inline constexpr uint32_t kGlslMatrixInverse = 34U;
inline constexpr uint32_t kGlslUMin = 38U;
inline constexpr uint32_t kGlslSMin = 39U;
inline constexpr uint32_t kGlslUMax = 41U;
inline constexpr uint32_t kGlslSMax = 42U;
inline constexpr uint32_t kGlslFClamp = 43U;
inline constexpr uint32_t kGlslUClamp = 44U;
inline constexpr uint32_t kGlslSClamp = 45U;
inline constexpr uint32_t kGlslFMix = 46U;
inline constexpr uint32_t kGlslStep = 48U;
inline constexpr uint32_t kGlslSmoothStep = 49U;
inline constexpr uint32_t kGlslFma = 50U;
inline constexpr uint32_t kGlslPackSnorm4x8 = 54U;
inline constexpr uint32_t kGlslPackUnorm4x8 = 55U;
inline constexpr uint32_t kGlslPackSnorm2x16 = 56U;
inline constexpr uint32_t kGlslPackUnorm2x16 = 57U;
inline constexpr uint32_t kGlslPackHalf2x16 = 58U;
inline constexpr uint32_t kGlslUnpackSnorm2x16 = 60U;
inline constexpr uint32_t kGlslUnpackUnorm2x16 = 61U;
inline constexpr uint32_t kGlslUnpackHalf2x16 = 62U;
inline constexpr uint32_t kGlslUnpackSnorm4x8 = 63U;
inline constexpr uint32_t kGlslUnpackUnorm4x8 = 64U;
inline constexpr uint32_t kGlslLength = 66U;
inline constexpr uint32_t kGlslDistance = 67U;
inline constexpr uint32_t kGlslCross = 68U;
inline constexpr uint32_t kGlslNormalize = 69U;
inline constexpr uint32_t kGlslFaceForward = 70U;
inline constexpr uint32_t kGlslReflect = 71U;
inline constexpr uint32_t kGlslRefract = 72U;
inline constexpr uint32_t kGlslFindILsb = 73U;
inline constexpr uint32_t kGlslFindUMsb = 75U;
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
        : m_mod(mod)
        , m_graph(mod.graph)
        , m_rf(mod.functions[rvsdgFnIdx])
        , m_sema(sema)
        , m_strings(strings)
        , m_ki(sema.kernels[m_rf.kernelIdx])
        , m_exactFp(m_ki.fpMode == KernelFpMode::Exact)
    {
    }

    SpirvEmitResult run()
    {
        SpirvEmitResult res;
        if (!m_rf.isKernel) {
            res.error = "SPIR-V emission requires a shader function";
            return res;
        }

        const bool exactFp = (m_ki.fpMode == KernelFpMode::Exact);
        const bool isGraphics = (m_ki.stage != ShaderStage::Compute);
        const uint32_t spvVersion = kSpvVersion15;

        // 1. Capabilities and extensions.
        emitInst(m_secCaps, kOpCapability, {kCapShader});
        if (exactFp) {
            emitInst(m_secCaps, kOpCapability, {kCapDenormFlushToZero});
            emitInst(m_secCaps, kOpCapability, {kCapSignedZeroInfNanPreserve});
            emitInst(m_secCaps, kOpCapability, {kCapRoundingModeRTE});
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

        // 5. Declare interface variables (inputs, outputs, push constants, UBOs, samplers, SSBOs).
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
                entryInterface.push_back(m_pushVarId);
            } else if (bind.kind == KernelParamBinding::Kind::StorageRead
                       || bind.kind == KernelParamBinding::Kind::StorageReadWrite) {
                const uint32_t elemSpvTy = getValueType(bind.elemType);
                const uint32_t elemBlockSpvTy = getBlockType(bind.elemType, /*isStd140=*/false);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const uint32_t stride = gpuElemStride(bind.elemType, /*isStd140=*/false);

                const uint32_t rtaTy = nextId();
                emitInst(m_secTypes, kOpTypeRuntimeArray, {rtaTy, elemBlockSpvTy});
                emitInst(m_secAnnot, kOpDecorate, {rtaTy, kDecArrayStride, stride});

                const uint32_t blkTy = nextId();
                emitInst(m_secTypes, kOpTypeStruct, {blkTy, rtaTy});
                emitInst(m_secAnnot, kOpDecorate, {blkTy, kDecBlock});
                emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecOffset, 0U});
                if (const uint32_t ms = matrixMemberStride(bind.elemType, /*isStd140=*/false); ms != 0U) {
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecColMajor});
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecMatrixStride, ms});
                }
                if (bind.kind == KernelParamBinding::Kind::StorageRead) {
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkTy, 0U, kDecNonWritable});
                }

                const uint32_t ptrBlk = getPointerType(kStorageBuffer, blkTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrBlk, varId, kStorageBuffer});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecDescriptorSet, bind.setIdx});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecBinding, bind.bindingIdx});
                entryInterface.push_back(varId);

                SsboBinding sb;
                sb.varId = varId;
                sb.elemType = bind.elemType;
                sb.elemSpvTy = elemSpvTy;
                sb.elemBlockSpvTy = elemBlockSpvTy;
                sb.writable = (bind.kind == KernelParamBinding::Kind::StorageReadWrite);
                m_ssboByLocal[paramLocal] = sb;
            } else if (bind.kind == KernelParamBinding::Kind::StageInput
                       || bind.kind == KernelParamBinding::Kind::BuiltInInput) {
                const uint32_t valSpvTy = getValueType(bind.elemType);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const bool isSampleMask =
                    (bind.kind == KernelParamBinding::Kind::BuiltInInput && bind.builtIn == ShaderBuiltIn::SampleMask);
                const uint32_t varSpvTy = isSampleMask ? getFixedArrayType(valSpvTy, 1ULL) : valSpvTy;
                const uint32_t ptrIn = getPointerType(kStorageInput, varSpvTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrIn, varId, kStorageInput});
                if (bind.kind == KernelParamBinding::Kind::StageInput) {
                    emitInst(m_secAnnot, kOpDecorate, {varId, kDecLocation, bind.location});
                    emitInterpDecorations(varId, bind.interpFlags);
                } else {
                    ensureBuiltInCap(bind.builtIn);
                    emitInst(m_secAnnot, kOpDecorate, {varId, kDecBuiltIn, spvBuiltInCode(bind.builtIn)});
                    if (m_ki.stage == ShaderStage::Fragment && builtInNeedsFragFlat(bind.builtIn)) {
                        emitInst(m_secAnnot, kOpDecorate, {varId, kDecFlat});
                    }
                }
                entryInterface.push_back(varId);
                m_inputVarByParam[bind.paramIdx] =
                    StageVarBinding{varId, valSpvTy, bind.elemType, varSpvTy, isSampleMask};
            } else if (bind.kind == KernelParamBinding::Kind::UniformBuffer) {
                const uint32_t uboBlkTy = emitUniformBlockStructType(bind.elemType);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const uint32_t ptrUbo = getPointerType(kStorageUniform, uboBlkTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrUbo, varId, kStorageUniform});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecDescriptorSet, bind.setIdx});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecBinding, bind.bindingIdx});
                entryInterface.push_back(varId);
                m_uboByParam[bind.paramIdx] = UboBinding{varId, bind.elemType};
            } else if (bind.kind == KernelParamBinding::Kind::Sampler2D
                       || bind.kind == KernelParamBinding::Kind::Sampler2DArray
                       || bind.kind == KernelParamBinding::Kind::StorageImage2D
                       || bind.kind == KernelParamBinding::Kind::Texture2D
                       || bind.kind == KernelParamBinding::Kind::Sampler
                       || bind.kind == KernelParamBinding::Kind::Sampler3D
                       || bind.kind == KernelParamBinding::Kind::SamplerCube
                       || bind.kind == KernelParamBinding::Kind::Sampler2DShadow) {
                uint32_t imgTy = 0U;
                uint32_t elemSpvTy = 0U;
                if (bind.kind == KernelParamBinding::Kind::Sampler2D) {
                    imgTy = getImage2DType(false);
                    elemSpvTy = getSampledImageType(false);
                } else if (bind.kind == KernelParamBinding::Kind::Sampler2DArray) {
                    imgTy = getImage2DType(true);
                    elemSpvTy = getSampledImageType(true);
                } else if (bind.kind == KernelParamBinding::Kind::Texture2D) {
                    imgTy = getImage2DType(false);
                    elemSpvTy = imgTy;
                } else if (bind.kind == KernelParamBinding::Kind::Sampler) {
                    elemSpvTy = getSamplerType();
                } else if (bind.kind == KernelParamBinding::Kind::Sampler3D) {
                    imgTy = getImage3DType();
                    elemSpvTy = getSampledImage3DType();
                } else if (bind.kind == KernelParamBinding::Kind::SamplerCube) {
                    imgTy = getImageCubeType();
                    elemSpvTy = getSampledImageCubeType();
                } else if (bind.kind == KernelParamBinding::Kind::Sampler2DShadow) {
                    imgTy = getImage2DShadowType();
                    elemSpvTy = getSampledImage2DShadowType();
                } else {
                    imgTy = getStorageImage2DType(bind.imageFormat);
                    elemSpvTy = imgTy;
                }
                uint32_t varSpvTy = elemSpvTy;
                if (bind.descriptorArrayKind == kDescArrayFixed) {
                    varSpvTy = getFixedArrayType(elemSpvTy, bind.descriptorArrayLen);
                } else if (bind.descriptorArrayKind == kDescArrayRuntime) {
                    ensureRuntimeDescriptorArrayCap();
                    varSpvTy = getRuntimeArrayType(elemSpvTy);
                }
                const uint32_t ptrDesc = getPointerType(kStorageUniformConstant, varSpvTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrDesc, varId, kStorageUniformConstant});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecDescriptorSet, bind.setIdx});
                emitInst(m_secAnnot, kOpDecorate, {varId, kDecBinding, bind.bindingIdx});
                if (bind.kind == KernelParamBinding::Kind::StorageImage2D) {
                    if ((bind.imageAccessFlags & kStorageImageReadOnly) != 0U) {
                        emitInst(m_secAnnot, kOpDecorate, {varId, kDecNonWritable});
                    }
                    if ((bind.imageAccessFlags & kStorageImageWriteOnly) != 0U) {
                        emitInst(m_secAnnot, kOpDecorate, {varId, kDecNonReadable});
                    }
                }
                entryInterface.push_back(varId);
                m_descByLocal[paramLocal] =
                    DescriptorBinding{varId, imgTy, elemSpvTy, bind.kind, bind.descriptorArrayKind, bind.imageFormat};
            }
        }

        // Declare graphics stage output variables.
        bool writesFragDepth = false;
        if (isGraphics) {
            for (const auto& out : m_ki.outputs) {
                const uint32_t outSpvTy = getValueType(out.type);
                if (!m_error.empty()) {
                    res.error = m_error;
                    return res;
                }
                const bool isSampleMask = (out.isBuiltIn && out.builtIn == ShaderBuiltIn::SampleMask);
                const uint32_t varSpvTy = isSampleMask ? getFixedArrayType(outSpvTy, 1ULL) : outSpvTy;
                const uint32_t ptrOut = getPointerType(kStorageOutput, varSpvTy);
                const uint32_t varId = nextId();
                emitInst(m_secTypes, kOpVariable, {ptrOut, varId, kStorageOutput});
                if (out.isBuiltIn) {
                    ensureBuiltInCap(out.builtIn);
                    emitInst(m_secAnnot, kOpDecorate, {varId, kDecBuiltIn, spvBuiltInCode(out.builtIn)});
                    if (out.builtIn == ShaderBuiltIn::FragDepth) {
                        writesFragDepth = true;
                    }
                } else {
                    emitInst(m_secAnnot, kOpDecorate, {varId, kDecLocation, out.location});
                    if (out.hasIndex) {
                        emitInst(m_secAnnot, kOpDecorate, {varId, kDecIndex, out.blendIndex});
                    }
                    emitInterpDecorations(varId, out.interpFlags);
                }
                entryInterface.push_back(varId);
                m_outputVars.push_back(StageVarBinding{varId, outSpvTy, out.type, varSpvTy, isSampleMask});
            }
        }

        // Declare workgroup-shared variables (listed in OpEntryPoint for SPIR-V 1.5).
        for (uint32_t wgLid : m_ki.workgroupLocals) {
            if (wgLid >= m_sema.locals.size() || m_localVarSpvId.contains(wgLid)) {
                continue;
            }
            const TypeId wgTy = m_sema.locals[wgLid].type;
            const uint32_t valSpvTy = getValueType(wgTy);
            if (!m_error.empty()) {
                res.error = m_error;
                return res;
            }
            const uint32_t ptrWg = getPointerType(kStorageWorkgroup, valSpvTy);
            const uint32_t varId = nextId();
            emitInst(m_secTypes, kOpVariable, {ptrWg, varId, kStorageWorkgroup});
            entryInterface.push_back(varId);
            m_localVarSpvId[wgLid] = varId;
            m_localVarType[wgLid] = wgTy;
        }

        // 6. Entry point and execution modes.
        {
            const uint32_t execModel = (m_ki.stage == ShaderStage::Vertex) ? kExecModelVertex
                : (m_ki.stage == ShaderStage::Fragment)                    ? kExecModelFragment
                                                                           : kExecModelGlCompute;
            std::vector<uint32_t> epOps = {execModel, m_mainFnId};
            appendStringWords(epOps, "main");
            epOps.insert(epOps.end(), entryInterface.begin(), entryInterface.end());
            emitInst(m_secEntryPoints, kOpEntryPoint, epOps);
        }
        if (m_ki.stage == ShaderStage::Compute) {
            constexpr uint32_t kNoSpec = std::numeric_limits<uint32_t>::max();
            if (m_ki.wgSpecConstX != kNoSpec || m_ki.wgSpecConstY != kNoSpec || m_ki.wgSpecConstZ != kNoSpec) {
                const uint32_t xId =
                    (m_ki.wgSpecConstX != kNoSpec) ? getSpecConst(m_ki.wgSpecConstX) : getConstU32(m_ki.wgX);
                const uint32_t yId =
                    (m_ki.wgSpecConstY != kNoSpec) ? getSpecConst(m_ki.wgSpecConstY) : getConstU32(m_ki.wgY);
                const uint32_t zId =
                    (m_ki.wgSpecConstZ != kNoSpec) ? getSpecConst(m_ki.wgSpecConstZ) : getConstU32(m_ki.wgZ);
                const uint32_t v3u32Ty = getVecType(kU32Type, 3U);
                const uint32_t wgId = nextId();
                emitInst(m_secTypes, kOpSpecConstantComposite, {v3u32Ty, wgId, xId, yId, zId});
                emitInst(m_secAnnot, kOpDecorate, {wgId, kDecBuiltIn, kBuiltInWorkgroupSize});
            } else {
                emitInst(m_secExecModes, kOpExecutionMode,
                         {m_mainFnId, kExecModeLocalSize, m_ki.wgX, m_ki.wgY, m_ki.wgZ});
            }
        } else if (m_ki.stage == ShaderStage::Fragment) {
            emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeOriginUpperLeft});
            if (m_ki.earlyFragmentTests) {
                emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeEarlyFragmentTests});
            }
            if (writesFragDepth) {
                emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeDepthReplacing});
                if (m_ki.depthMode == FragmentDepthMode::Greater) {
                    emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeDepthGreater});
                } else if (m_ki.depthMode == FragmentDepthMode::Less) {
                    emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeDepthLess});
                } else if (m_ki.depthMode == FragmentDepthMode::Unchanged) {
                    emitInst(m_secExecModes, kOpExecutionMode, {m_mainFnId, kExecModeDepthUnchanged});
                }
            }
        }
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
            } else if (const auto inIt = m_inputVarByParam.find(paramIdx); inIt != m_inputVarByParam.end()) {
                if (inIt->second.isSampleMask) {
                    const uint32_t loadedArr = nextId();
                    emitInst(m_fnBody, kOpLoad, {inIt->second.varSpvTy, loadedArr, inIt->second.varId});
                    const uint32_t extracted = nextId();
                    emitInst(m_fnBody, kOpCompositeExtract, {inIt->second.spvTy, extracted, loadedArr, 0U});
                    m_nodeSpvId[argNode] = extracted;
                } else {
                    const uint32_t loaded = nextId();
                    emitInst(m_fnBody, kOpLoad, {inIt->second.spvTy, loaded, inIt->second.varId});
                    m_nodeSpvId[argNode] = loaded;
                }
            } else if (const auto uboIt = m_uboByParam.find(paramIdx); uboIt != m_uboByParam.end()) {
                const uint32_t uboVal = emitLoadUniformStruct(uboIt->second.varId, uboIt->second.structType);
                m_nodeSpvId[argNode] = uboVal;
            } else if (const auto descIt = m_descByLocal.find(localId); descIt != m_descByLocal.end()) {
                m_descByNode[argNode] = descIt->second;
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
            if (isGraphics && !m_ki.outputs.empty() && m_graph.regionResultCount[root] >= 2U) {
                const RvsdgNodeId tailNode = m_graph.portPool[m_graph.regionResultStart[root] + 1U];
                emitStageOutputs(getNodeVal(tailNode));
            }
            emitInst(m_fnBody, kOpReturn, {});
        }
        if (!m_error.empty()) {
            res.error = m_error;
            return res;
        }

        optimizeFunctionBody();

        emitInst(m_emittedFuncs, kOpFunction, {m_voidTy, m_mainFnId, 0U, m_fnVoidTy});
        emitInst(m_emittedFuncs, kOpLabel, {entryLbl});
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnVars.begin(), m_fnVars.end());
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnEntryHoisted.begin(), m_fnEntryHoisted.end());
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnBody.begin(), m_fnBody.end());
        emitInst(m_emittedFuncs, kOpFunctionEnd, {});

        // Emit called pure shader helper functions in FIFO discovery order.
        for (size_t hi = 0; hi < m_pendingHelpers.size(); ++hi) {
            const HelperSpec spec = m_pendingHelpers[hi];
            emitHelperFunction(spec);
            if (!m_error.empty()) {
                res.error = m_error;
                return res;
            }
        }

        // 8. Assemble final SPIR-V binary word stream in mandatory section order.
        std::vector<uint32_t>& w = res.words;
        w.push_back(kSpvMagic);
        w.push_back(spvVersion);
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
        append(m_emittedFuncs);

        res.ok = true;
        return res;
    }

private:
    struct SsboBinding
    {
        uint32_t varId = 0;
        TypeId elemType = kErrorType;
        uint32_t elemSpvTy = 0;
        uint32_t elemBlockSpvTy = 0;
        bool writable = false;
    };

    struct StageVarBinding
    {
        uint32_t varId = 0;
        uint32_t spvTy = 0;
        TypeId striaType = kErrorType;
        uint32_t varSpvTy = 0;
        bool isSampleMask = false;
    };

    struct UboBinding
    {
        uint32_t varId = 0;
        TypeId structType = kErrorType;
    };

    struct DescriptorBinding
    {
        uint32_t varId = 0;
        uint32_t imgTy = 0;
        uint32_t elemSpvTy = 0;
        KernelParamBinding::Kind kind = KernelParamBinding::Kind::Sampler2D;
        uint8_t arrayKind = kDescArrayNone;
        StorageImageFormat format = StorageImageFormat::Rgba8;
        bool isNonUniform = false;
    };

    struct LoadedDescriptor
    {
        uint32_t loadedId = 0;
        uint32_t imgTy = 0;
        uint32_t elemSpvTy = 0;
        KernelParamBinding::Kind kind = KernelParamBinding::Kind::Sampler2D;
        bool isNonUniform = false;
        uint32_t ptrId = 0;
        StorageImageFormat format = StorageImageFormat::Rgba8;
    };

    struct HelperSpec
    {
        uint32_t calleeFnIdx = 0;
        std::vector<uint8_t> imgFormats;
        std::vector<uint8_t> nonUniformParams;
        bool operator==(const HelperSpec& o) const = default;
    };

    struct LoopTarget
    {
        uint32_t mergeLbl = 0;
        uint32_t contLbl = 0;
    };

    const RvsdgModule& m_mod;
    const RvsdgGraph& m_graph;
    const RvsdgFunction& m_rf;
    const SemaResult& m_sema;
    const StringPool& m_strings;
    const KernelInfo& m_ki;
    bool m_exactFp = false;
    bool m_inHelper = false;
    TypeId m_curHelperRetTy = kUnitType;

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
    std::vector<uint32_t> m_emittedFuncs;

    uint32_t m_glslExtId = 0;
    uint32_t m_voidTy = 0;
    uint32_t m_fnVoidTy = 0;
    uint32_t m_boolTy = 0;
    uint32_t m_u32Ty = 0;
    uint32_t m_i32Ty = 0;
    uint32_t m_f32Ty = 0;
    uint32_t m_mat2Ty = 0;
    uint32_t m_mat3Ty = 0;
    uint32_t m_mat4Ty = 0;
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
    uint32_t m_img2DTy = 0;
    uint32_t m_sampledImg2DTy = 0;
    uint32_t m_img2DArrayTy = 0;
    uint32_t m_sampledImg2DArrayTy = 0;
    uint32_t m_samplerTy = 0;
    uint32_t m_img3DTy = 0;
    uint32_t m_sampledImg3DTy = 0;
    uint32_t m_imgCubeTy = 0;
    uint32_t m_sampledImgCubeTy = 0;
    uint32_t m_img2DShadowTy = 0;
    uint32_t m_sampledImg2DShadowTy = 0;
    std::unordered_map<uint64_t, uint32_t> m_storageImg2DCache;
    std::unordered_map<uint32_t, uint32_t> m_runtimeArrTypeCache;
    bool m_hasCapImageQuery = false;
    bool m_hasCapSampleRateShading = false;
    bool m_hasCapDrawParameters = false;
    bool m_hasCapShaderLayer = false;
    bool m_hasCapShaderViewportIndex = false;
    bool m_hasCapStorageImageExtFmts = false;
    bool m_hasCapRuntimeDescArray = false;
    bool m_hasCapShaderNonUniform = false;
    bool m_hasCapSampledImgNonUniform = false;
    bool m_hasCapStorageImgNonUniform = false;

    std::vector<std::pair<std::vector<uint32_t>, uint32_t>> m_fnTypeCache;
    std::vector<std::pair<HelperSpec, uint32_t>> m_helperSpecs;
    std::vector<HelperSpec> m_pendingHelpers;
    std::unordered_map<uint32_t, uint32_t> m_specConstCache;
    std::unordered_set<uint32_t> m_inoutParamLocals;

    std::unordered_map<uint64_t, uint32_t> m_stridedArrTypeCache;
    std::unordered_map<TypeId, uint32_t> m_std140StructCache;
    std::unordered_map<TypeId, uint32_t> m_std430StructCache;
    std::unordered_map<uint32_t, StageVarBinding> m_inputVarByParam;
    std::unordered_map<uint32_t, UboBinding> m_uboByParam;
    std::unordered_map<uint32_t, DescriptorBinding> m_descByLocal;
    std::unordered_map<RvsdgNodeId, DescriptorBinding> m_descByNode;
    std::unordered_map<RvsdgNodeId, LoadedDescriptor> m_loadedDescByNode;
    std::unordered_set<uint32_t> m_nonUniformSpvIds;
    std::unordered_set<uint32_t> m_nonUniformLocals;
    std::vector<StageVarBinding> m_outputVars;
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
        case kOpVectorExtractDynamic:
        case kOpVectorInsertDynamic:
        case kOpVectorShuffle:
        case kOpCompositeConstruct:
        case kOpCompositeExtract:
        case kOpTranspose:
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
        case kOpMatrixTimesScalar:
        case kOpVectorTimesMatrix:
        case kOpMatrixTimesVector:
        case kOpMatrixTimesMatrix:
        case kOpDot:
        case kOpAny:
        case kOpAll:
        case kOpIsNan:
        case kOpIsInf:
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
        case kOpBitFieldInsert:
        case kOpBitFieldSExtract:
        case kOpBitFieldUExtract:
        case kOpBitReverse:
        case kOpBitCount:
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
        return op == kOpLoad || op == kOpPhi || op == kOpFunctionCall || op == kOpCopyObject || op == kOpSampledImage
            || op == kOpImageSampleImplicitLod || op == kOpImageSampleExplicitLod || op == kOpImageSampleDrefImplicitLod
            || op == kOpImageSampleDrefExplicitLod || op == kOpImageFetch || op == kOpImageGather
            || op == kOpImageDrefGather || op == kOpImageRead || op == kOpImage || op == kOpImageQuerySizeLod
            || op == kOpImageQuerySize || op == kOpImageQueryLevels || op == kOpDPdx || op == kOpDPdy || op == kOpFwidth
            || op == kOpAtomicLoad || op == kOpAtomicExchange || op == kOpAtomicCompareExchange || op == kOpAtomicIAdd
            || op == kOpAtomicSMin || op == kOpAtomicUMin || op == kOpAtomicSMax || op == kOpAtomicUMax
            || op == kOpAtomicAnd || op == kOpAtomicOr || op == kOpAtomicXor || isSpvPureCseOp(op);
    }

    static bool spvOperandIsId(uint16_t op, uint32_t opIdx)
    {
        switch (op) {
        case kOpLabel:
        case kOpKill:
        case kOpReturn:
        case kOpUnreachable:
            return false;
        case kOpBranch:
        case kOpReturnValue:
            return opIdx == 0U;
        case kOpBranchConditional:
        case kOpControlBarrier:
        case kOpImageWrite:
            return opIdx <= 2U;
        case kOpSwitch:
            return opIdx == 0U || opIdx == 1U || ((opIdx >= 3U) && ((opIdx & 1U) == 1U));
        case kOpSelectionMerge:
            return opIdx == 0U;
        case kOpLoopMerge:
        case kOpMemoryBarrier:
            return opIdx <= 1U;
        case kOpStore:
            return opIdx <= 1U;
        case kOpAtomicStore:
            return opIdx <= 3U;
        case kOpLoad:
        case kOpCopyObject:
        case kOpImage:
        case kOpImageQuerySize:
        case kOpImageQueryLevels:
            return opIdx == 2U;
        case kOpCompositeExtract:
        case kOpArrayLength:
            return opIdx == 2U;
        case kOpVectorShuffle:
        case kOpSampledImage:
        case kOpImageQuerySizeLod:
        case kOpImageRead:
            return opIdx == 2U || opIdx == 3U;
        case kOpImageSampleImplicitLod:
        case kOpImageSampleExplicitLod:
        case kOpImageFetch:
            return opIdx == 2U || opIdx == 3U || opIdx >= 5U;
        case kOpImageSampleDrefImplicitLod:
        case kOpImageSampleDrefExplicitLod:
        case kOpImageGather:
        case kOpImageDrefGather:
            return opIdx == 2U || opIdx == 3U || opIdx == 4U || opIdx >= 6U;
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
        std::vector<uint8_t> hasNonUniform(idBound, 0U);
        {
            size_t pos = 0U;
            while (pos < m_secAnnot.size()) {
                const uint32_t hdr = m_secAnnot[pos];
                const uint32_t wc = hdr >> 16U;
                const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
                if (wc == 0U || pos + wc > m_secAnnot.size()) {
                    break;
                }
                if (op == kOpDecorate && wc >= 3U) {
                    const uint32_t tid = m_secAnnot[pos + 1U];
                    const uint32_t dec = m_secAnnot[pos + 2U];
                    if (tid < idBound && dec == kDecNoContraction) {
                        hasNoContraction[tid] = 1U;
                    } else if (tid < idBound && dec == kDecNonUniform) {
                        hasNonUniform[tid] = 1U;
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
            if (ra < idBound && rb < idBound
                && (hasNoContraction[ra] != hasNoContraction[rb] || hasNonUniform[ra] != hasNonUniform[rb])) {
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

    uint32_t getMatrixType(uint32_t dim)
    {
        uint32_t& slot = (dim == 2U) ? m_mat2Ty : ((dim == 3U) ? m_mat3Ty : m_mat4Ty);
        if (slot == 0U) {
            const uint32_t colTy = getVecType(kF32Type, dim);
            slot = nextId();
            emitInst(m_secTypes, kOpTypeMatrix, {slot, colTy, dim});
        }
        return slot;
    }

    uint32_t matrixMemberStride(TypeId ty, bool isStd140) const
    {
        while (true) {
            const TypeKind k = m_sema.types.kindOf(ty);
            if (k == TypeKind::Distinct) {
                ty = m_sema.types.distinctInfo(ty).underlying;
                continue;
            }
            if (k == TypeKind::Array) {
                ty = m_sema.types.arrayInfo(ty).elem;
                continue;
            }
            break;
        }
        const TypeKind k = m_sema.types.kindOf(ty);
        if (k == TypeKind::Mat2) {
            return isStd140 ? 16U : 8U;
        }
        if (k == TypeKind::Mat3 || k == TypeKind::Mat4) {
            return 16U;
        }
        return 0U;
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

    uint32_t getSpecConst(uint32_t cid)
    {
        if (const auto it = m_specConstCache.find(cid); it != m_specConstCache.end()) {
            return it->second;
        }
        if (cid >= m_sema.consts.size() || !m_sema.consts[cid].isSpecConst) {
            fail("missing specialization constant metadata");
            return 0U;
        }
        const auto& ci = m_sema.consts[cid];
        const ConstValue* cv = &ci.foldedValue;
        while (cv->kind == ConstValue::Kind::Distinct && !cv->elements.empty()) {
            cv = &cv->elements[0];
        }
        TypeId ty = ci.type;
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        uint32_t id = 0U;
        if (ty == kBoolType) {
            const uint32_t boolTy = getBoolType();
            id = nextId();
            emitInst(m_secTypes, cv->boolVal ? kOpSpecConstantTrue : kOpSpecConstantFalse, {boolTy, id});
        } else if (ty == kI32Type) {
            const uint32_t i32Ty = getI32Type();
            id = nextId();
            const int32_t v = (cv->kind == ConstValue::Kind::Signed) ? static_cast<int32_t>(cv->signedVal)
                                                                     : static_cast<int32_t>(cv->unsignedVal);
            emitInst(m_secTypes, kOpSpecConstant, {i32Ty, id, static_cast<uint32_t>(v)});
        } else if (ty == kU32Type) {
            const uint32_t u32Ty = getU32Type();
            id = nextId();
            const uint32_t v = (cv->kind == ConstValue::Kind::Unsigned) ? static_cast<uint32_t>(cv->unsignedVal)
                                                                        : static_cast<uint32_t>(cv->signedVal);
            emitInst(m_secTypes, kOpSpecConstant, {u32Ty, id, v});
        } else if (ty == kF32Type) {
            const uint32_t f32Ty = getF32Type();
            id = nextId();
            const float fv = static_cast<float>(cv->floatVal);
            emitInst(m_secTypes, kOpSpecConstant, {f32Ty, id, std::bit_cast<uint32_t>(fv)});
        } else {
            fail("unsupported '@spec_const' type in shader SPIR-V emission");
            return 0U;
        }
        emitInst(m_secAnnot, kOpDecorate, {id, kDecSpecId, ci.specConstId});
        m_specConstCache[cid] = id;
        return id;
    }

    bool isTagOnlyEnum(TypeId ty) const
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        if (m_sema.types.kindOf(ty) != TypeKind::Enum) {
            return false;
        }
        const auto& ei = m_sema.types.enumInfo(ty);
        if (ei.isLinear || ei.isOpenExternC || ei.variants.empty()) {
            return false;
        }
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                return false;
            }
        }
        return true;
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
        if (m_sema.types.isInt(argTy) || isTagOnlyEnum(argTy)) {
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpINotEqual : kOpIEqual, {boolTy, id, a, b});
            return id;
        }
        if (k == TypeKind::SimdVec) {
            const auto& sv = m_sema.types.simdVecInfo(argTy);
            const uint32_t vecBoolTy = getVecType(kBoolType, sv.lanes);
            const uint16_t cmpOp = (sv.elem == kBoolType)
                ? (isNe ? kOpLogicalNotEqual : kOpLogicalEqual)
                : (m_sema.types.isFloat(sv.elem) ? (isNe ? kOpFUnordNotEqual : kOpFOrdEqual)
                                                 : (isNe ? kOpINotEqual : kOpIEqual));
            const uint32_t vecCmp = nextId();
            emitInst(m_fnBody, cmpOp, {vecBoolTy, vecCmp, a, b});
            const uint32_t id = nextId();
            emitInst(m_fnBody, isNe ? kOpAny : kOpAll, {boolTy, id, vecCmp});
            return id;
        }
        if (m_sema.types.isMatrix(argTy)) {
            const uint32_t dim = m_sema.types.matrixDim(argTy);
            const uint32_t colSpvTy = getVecType(kF32Type, dim);
            const uint32_t vecBoolTy = getVecType(kBoolType, dim);
            const uint16_t cmpOp = isNe ? kOpFUnordNotEqual : kOpFOrdEqual;
            uint32_t acc = 0U;
            for (uint32_t c = 0U; c < dim; ++c) {
                const uint32_t ca = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {colSpvTy, ca, a, c});
                const uint32_t cb = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {colSpvTy, cb, b, c});
                const uint32_t vecCmp = nextId();
                emitInst(m_fnBody, cmpOp, {vecBoolTy, vecCmp, ca, cb});
                const uint32_t colEq = nextId();
                emitInst(m_fnBody, isNe ? kOpAny : kOpAll, {boolTy, colEq, vecCmp});
                if (acc == 0U) {
                    acc = colEq;
                } else {
                    const uint32_t nextAcc = nextId();
                    emitInst(m_fnBody, isNe ? kOpLogicalOr : kOpLogicalAnd, {boolTy, nextAcc, acc, colEq});
                    acc = nextAcc;
                }
            }
            return acc;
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
        fail("unsupported equality operand type in shader SPIR-V emission");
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
        case TypeKind::Mat2:
            return getMatrixType(2U);
        case TypeKind::Mat3:
            return getMatrixType(3U);
        case TypeKind::Mat4:
            return getMatrixType(4U);
        case TypeKind::Array: {
            const auto& ai = m_sema.types.arrayInfo(ty);
            const uint32_t elemSpv = getValueType(ai.elem);
            if (!m_error.empty()) {
                return 0;
            }
            return getFixedArrayType(elemSpv, ai.length);
        }
        case TypeKind::Struct: {
            if (const auto it = m_structTypeCache.find(ty); it != m_structTypeCache.end()) {
                return it->second;
            }
            const auto& si = m_sema.types.structInfo(ty);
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
            m_structTypeCache[ty] = id;
            return id;
        }
        case TypeKind::Uniform:
            return getValueType(m_sema.types.uniformInfo(ty).inner);
        case TypeKind::Enum:
            if (isTagOnlyEnum(ty)) {
                return getU32Type();
            }
            fail("unsupported SPIR-V type '" + m_sema.types.format(ty, m_strings) + "'");
            return 0;
        default:
            fail("unsupported SPIR-V type '" + m_sema.types.format(ty, m_strings) + "'");
            return 0;
        }
    }

    uint32_t getFixedArrayType(uint32_t elemSpv, uint64_t length)
    {
        const uint64_t key = (static_cast<uint64_t>(elemSpv) << 32U) ^ (length * 1099511628211ULL);
        if (const auto it = m_arrTypeCache.find(key); it != m_arrTypeCache.end()) {
            return it->second;
        }
        const uint32_t lenId = getConstU32(static_cast<uint32_t>(length));
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpTypeArray, {id, elemSpv, lenId});
        m_arrTypeCache[key] = id;
        return id;
    }

    uint32_t emitPushBlockStructType(TypeId pushTy)
    {
        return emitExplicitBlockStructType(pushTy, /*isStd140=*/false);
    }

    uint32_t emitLoadPushStruct(TypeId pushTy)
    {
        return emitLoadBlockValue(m_pushVarId, kStoragePushConstant, pushTy, /*isStd140=*/false);
    }

    static uint32_t spvBuiltInCode(ShaderBuiltIn bi)
    {
        switch (bi) {
        case ShaderBuiltIn::Position:
            return kBuiltInPosition;
        case ShaderBuiltIn::FragCoord:
            return kBuiltInFragCoord;
        case ShaderBuiltIn::VertexIndex:
            return kBuiltInVertexIndex;
        case ShaderBuiltIn::InstanceIndex:
            return kBuiltInInstanceIndex;
        case ShaderBuiltIn::FrontFacing:
            return kBuiltInFrontFacing;
        case ShaderBuiltIn::FragDepth:
            return kBuiltInFragDepth;
        case ShaderBuiltIn::GlobalInvocationId:
            return kBuiltInGlobalInvocationId;
        case ShaderBuiltIn::LocalInvocationId:
            return kBuiltInLocalInvocationId;
        case ShaderBuiltIn::WorkgroupId:
            return kBuiltInWorkgroupId;
        case ShaderBuiltIn::NumWorkgroups:
            return kBuiltInNumWorkgroups;
        case ShaderBuiltIn::LocalInvocationIndex:
            return kBuiltInLocalInvocationIndex;
        case ShaderBuiltIn::BaseVertex:
            return kBuiltInBaseVertex;
        case ShaderBuiltIn::BaseInstance:
            return kBuiltInBaseInstance;
        case ShaderBuiltIn::DrawIndex:
            return kBuiltInDrawIndex;
        case ShaderBuiltIn::PointSize:
            return kBuiltInPointSize;
        case ShaderBuiltIn::Layer:
            return kBuiltInLayer;
        case ShaderBuiltIn::ViewportIndex:
            return kBuiltInViewportIndex;
        case ShaderBuiltIn::PointCoord:
            return kBuiltInPointCoord;
        case ShaderBuiltIn::SampleId:
            return kBuiltInSampleId;
        case ShaderBuiltIn::SamplePosition:
            return kBuiltInSamplePosition;
        case ShaderBuiltIn::SampleMask:
            return kBuiltInSampleMask;
        case ShaderBuiltIn::HelperInvocation:
            return kBuiltInHelperInvocation;
        case ShaderBuiltIn::None:
            return 0U;
        }
        return 0U;
    }

    static bool builtInNeedsFragFlat(ShaderBuiltIn bi)
    {
        return bi == ShaderBuiltIn::Layer || bi == ShaderBuiltIn::ViewportIndex || bi == ShaderBuiltIn::SampleId
            || bi == ShaderBuiltIn::SampleMask;
    }

    void ensureImageQueryCap()
    {
        if (!m_hasCapImageQuery) {
            m_hasCapImageQuery = true;
            emitInst(m_secCaps, kOpCapability, {kCapImageQuery});
        }
    }

    void ensureSampleRateShadingCap()
    {
        if (!m_hasCapSampleRateShading) {
            m_hasCapSampleRateShading = true;
            emitInst(m_secCaps, kOpCapability, {kCapSampleRateShading});
        }
    }

    void ensureDrawParametersCap()
    {
        if (!m_hasCapDrawParameters) {
            m_hasCapDrawParameters = true;
            emitInst(m_secCaps, kOpCapability, {kCapDrawParameters});
        }
    }

    void ensureShaderLayerCap()
    {
        if (!m_hasCapShaderLayer) {
            m_hasCapShaderLayer = true;
            emitInst(m_secCaps, kOpCapability, {kCapShaderLayer});
        }
    }

    void ensureShaderViewportIndexCap()
    {
        if (!m_hasCapShaderViewportIndex) {
            m_hasCapShaderViewportIndex = true;
            emitInst(m_secCaps, kOpCapability, {kCapShaderViewportIndex});
        }
    }

    void ensureStorageImageExtFmtsCap()
    {
        if (!m_hasCapStorageImageExtFmts) {
            m_hasCapStorageImageExtFmts = true;
            emitInst(m_secCaps, kOpCapability, {kCapStorageImageExtendedFormats});
        }
    }

    void ensureRuntimeDescriptorArrayCap()
    {
        if (!m_hasCapRuntimeDescArray) {
            m_hasCapRuntimeDescArray = true;
            emitInst(m_secCaps, kOpCapability, {kCapRuntimeDescriptorArray});
        }
    }

    void ensureShaderNonUniformCap()
    {
        if (!m_hasCapShaderNonUniform) {
            m_hasCapShaderNonUniform = true;
            emitInst(m_secCaps, kOpCapability, {kCapShaderNonUniform});
        }
    }

    void ensureSampledImageArrayNonUniformCap()
    {
        if (!m_hasCapSampledImgNonUniform) {
            m_hasCapSampledImgNonUniform = true;
            emitInst(m_secCaps, kOpCapability, {kCapSampledImageArrayNonUniformIndexing});
        }
    }

    void ensureStorageImageArrayNonUniformCap()
    {
        if (!m_hasCapStorageImgNonUniform) {
            m_hasCapStorageImgNonUniform = true;
            emitInst(m_secCaps, kOpCapability, {kCapStorageImageArrayNonUniformIndexing});
        }
    }

    void ensureBuiltInCap(ShaderBuiltIn bi)
    {
        if (bi == ShaderBuiltIn::BaseVertex || bi == ShaderBuiltIn::BaseInstance || bi == ShaderBuiltIn::DrawIndex) {
            ensureDrawParametersCap();
        } else if (bi == ShaderBuiltIn::Layer) {
            ensureShaderLayerCap();
        } else if (bi == ShaderBuiltIn::ViewportIndex) {
            ensureShaderViewportIndexCap();
        } else if (bi == ShaderBuiltIn::SampleId || bi == ShaderBuiltIn::SamplePosition) {
            ensureSampleRateShadingCap();
        }
    }

    void emitInterpDecorations(uint32_t varId, uint8_t interpFlags)
    {
        if ((interpFlags & kShaderInterpFlat) != 0U) {
            emitInst(m_secAnnot, kOpDecorate, {varId, kDecFlat});
        }
        if ((interpFlags & kShaderInterpNoPerspective) != 0U) {
            emitInst(m_secAnnot, kOpDecorate, {varId, kDecNoPerspective});
        }
        if ((interpFlags & kShaderInterpCentroid) != 0U) {
            emitInst(m_secAnnot, kOpDecorate, {varId, kDecCentroid});
        }
        if ((interpFlags & kShaderInterpSample) != 0U) {
            ensureSampleRateShadingCap();
            emitInst(m_secAnnot, kOpDecorate, {varId, kDecSample});
        }
    }

    uint32_t getFunctionType(uint32_t retSpvTy, const std::vector<uint32_t>& paramSpvTys)
    {
        if (retSpvTy == m_voidTy && paramSpvTys.empty()) {
            return m_fnVoidTy;
        }
        std::vector<uint32_t> sig;
        sig.reserve(1U + paramSpvTys.size());
        sig.push_back(retSpvTy);
        sig.insert(sig.end(), paramSpvTys.begin(), paramSpvTys.end());
        for (const auto& entry : m_fnTypeCache) {
            if (entry.first == sig) {
                return entry.second;
            }
        }
        const uint32_t id = nextId();
        std::vector<uint32_t> ops;
        ops.reserve(1U + sig.size());
        ops.push_back(id);
        ops.insert(ops.end(), sig.begin(), sig.end());
        emitInst(m_secTypes, kOpTypeFunction, ops);
        m_fnTypeCache.emplace_back(std::move(sig), id);
        return id;
    }

    uint32_t findHelperRvsdgIdx(uint32_t calleeFnIdx) const
    {
        for (uint32_t i = 0; i < m_mod.functions.size(); ++i) {
            if (m_mod.functions[i].fnIdx == calleeFnIdx) {
                return i;
            }
        }
        return std::numeric_limits<uint32_t>::max();
    }

    bool resolveDescriptorParamType(TypeId ty, StorageImageFormat fmt, DescriptorBinding& outDesc, uint32_t& outPtrTy)
    {
        uint8_t arrKind = kDescArrayNone;
        uint64_t arrLen = 0;
        TypeId handleTy = ty;
        if (m_sema.types.kindOf(ty) == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(ty);
            arrKind = kDescArrayFixed;
            arrLen = ai.length;
            handleTy = ai.elem;
        }
        KernelParamBinding::Kind bkind = KernelParamBinding::Kind::Sampler2D;
        uint32_t imgTy = 0U;
        uint32_t elemSpvTy = 0U;
        switch (m_sema.types.kindOf(handleTy)) {
        case TypeKind::Sampler2D:
            bkind = KernelParamBinding::Kind::Sampler2D;
            imgTy = getImage2DType(false);
            elemSpvTy = getSampledImageType(false);
            break;
        case TypeKind::Sampler2DArray:
            bkind = KernelParamBinding::Kind::Sampler2DArray;
            imgTy = getImage2DType(true);
            elemSpvTy = getSampledImageType(true);
            break;
        case TypeKind::Texture2D:
            bkind = KernelParamBinding::Kind::Texture2D;
            imgTy = getImage2DType(false);
            elemSpvTy = imgTy;
            break;
        case TypeKind::Sampler:
            bkind = KernelParamBinding::Kind::Sampler;
            elemSpvTy = getSamplerType();
            break;
        case TypeKind::Sampler3D:
            bkind = KernelParamBinding::Kind::Sampler3D;
            imgTy = getImage3DType();
            elemSpvTy = getSampledImage3DType();
            break;
        case TypeKind::SamplerCube:
            bkind = KernelParamBinding::Kind::SamplerCube;
            imgTy = getImageCubeType();
            elemSpvTy = getSampledImageCubeType();
            break;
        case TypeKind::Sampler2DShadow:
            bkind = KernelParamBinding::Kind::Sampler2DShadow;
            imgTy = getImage2DShadowType();
            elemSpvTy = getSampledImage2DShadowType();
            break;
        case TypeKind::StorageImage2D:
            bkind = KernelParamBinding::Kind::StorageImage2D;
            imgTy = getStorageImage2DType(fmt);
            elemSpvTy = imgTy;
            break;
        default:
            return false;
        }
        uint32_t varSpvTy = elemSpvTy;
        if (arrKind == kDescArrayFixed) {
            varSpvTy = getFixedArrayType(elemSpvTy, arrLen);
        }
        outPtrTy = getPointerType(kStorageUniformConstant, varSpvTy);
        outDesc = DescriptorBinding{0U, imgTy, elemSpvTy, bkind, arrKind, fmt};
        return true;
    }

    uint32_t getHelperParamSpvType(const FnParamInfo& p, uint8_t imgFmtCode, bool& outIsDesc,
                                   DescriptorBinding& outDesc)
    {
        outIsDesc = false;
        if (p.mode == ParamMode::Inout) {
            return getPointerType(kStorageFunction, getValueType(p.type));
        }
        uint32_t ptrTy = 0U;
        if (resolveDescriptorParamType(p.type, static_cast<StorageImageFormat>(imgFmtCode), outDesc, ptrTy)) {
            outIsDesc = true;
            return ptrTy;
        }
        return getValueType(p.type);
    }

    uint32_t getOrDeclareHelper(const HelperSpec& spec)
    {
        for (const auto& entry : m_helperSpecs) {
            if (entry.first == spec) {
                return entry.second;
            }
        }
        if (spec.calleeFnIdx >= m_sema.fns.size()
            || findHelperRvsdgIdx(spec.calleeFnIdx) == std::numeric_limits<uint32_t>::max()) {
            fail("missing RVSDG body for shader helper function");
            return 0U;
        }
        const auto& fnInfo = m_sema.fns[spec.calleeFnIdx];
        const uint32_t retSpvTy = getValueType(fnInfo.returnType);
        std::vector<uint32_t> paramSpvTys;
        paramSpvTys.reserve(fnInfo.params.size());
        for (size_t pi = 0; pi < fnInfo.params.size(); ++pi) {
            const uint8_t fmtCode = (pi < spec.imgFormats.size()) ? spec.imgFormats[pi] : 0U;
            bool isDesc = false;
            DescriptorBinding tmpDesc;
            paramSpvTys.push_back(getHelperParamSpvType(fnInfo.params[pi], fmtCode, isDesc, tmpDesc));
        }
        if (!m_error.empty()) {
            return 0U;
        }
        (void)getFunctionType(retSpvTy, paramSpvTys);
        const uint32_t fnSpvId = nextId();
        m_helperSpecs.emplace_back(spec, fnSpvId);
        m_pendingHelpers.push_back(spec);
        return fnSpvId;
    }

    void emitHelperFunction(const HelperSpec& spec)
    {
        const uint32_t calleeFnIdx = spec.calleeFnIdx;
        const uint32_t rvsdgIdx = findHelperRvsdgIdx(calleeFnIdx);
        if (rvsdgIdx == std::numeric_limits<uint32_t>::max()) {
            fail("missing RVSDG body for shader helper function");
            return;
        }
        uint32_t helperSpvId = 0U;
        for (const auto& entry : m_helperSpecs) {
            if (entry.first == spec) {
                helperSpvId = entry.second;
                break;
            }
        }
        const auto& helperRf = m_mod.functions[rvsdgIdx];
        const auto& fnInfo = m_sema.fns[calleeFnIdx];
        const uint32_t retSpvTy = getValueType(fnInfo.returnType);
        std::vector<uint32_t> paramSpvTys;
        std::vector<bool> paramIsDesc;
        std::vector<DescriptorBinding> paramDescs;
        paramSpvTys.reserve(fnInfo.params.size());
        paramIsDesc.reserve(fnInfo.params.size());
        paramDescs.reserve(fnInfo.params.size());
        for (size_t pi = 0; pi < fnInfo.params.size(); ++pi) {
            const uint8_t fmtCode = (pi < spec.imgFormats.size()) ? spec.imgFormats[pi] : 0U;
            bool isDesc = false;
            DescriptorBinding tmpDesc;
            paramSpvTys.push_back(getHelperParamSpvType(fnInfo.params[pi], fmtCode, isDesc, tmpDesc));
            paramIsDesc.push_back(isDesc);
            paramDescs.push_back(tmpDesc);
        }
        if (!m_error.empty()) {
            return;
        }
        const uint32_t fnTyId = getFunctionType(retSpvTy, paramSpvTys);

        m_fnVars.clear();
        m_fnEntryHoisted.clear();
        m_fnBody.clear();
        m_arrayLengthCache.clear();
        m_loopStack.clear();
        m_localVarSpvId.clear();
        m_localVarType.clear();
        m_inoutParamLocals.clear();
        m_nonUniformLocals.clear();
        m_descByNode.clear();
        m_loadedDescByNode.clear();
        m_ssboByNode.clear();
        m_inHelper = true;
        m_curHelperRetTy = fnInfo.returnType;

        std::vector<uint32_t> paramSpvIds;
        paramSpvIds.reserve(paramSpvTys.size());
        for (size_t pi = 0; pi < paramSpvTys.size(); ++pi) {
            paramSpvIds.push_back(nextId());
        }

        const uint32_t entryLbl = nextId();
        m_curLabel = entryLbl;
        m_blockTerminated = false;

        const RvsdgRegionId root = helperRf.rootRegion;
        const uint32_t as = m_graph.regionArgStart[root];
        const uint32_t ac = m_graph.regionArgCount[root];
        for (uint32_t i = 0; i < ac; ++i) {
            const RvsdgNodeId argNode = m_graph.portPool[as + i];
            if (m_graph.nodeOps[argNode] != RvsdgOp::RegionArg) {
                continue;
            }
            const uint32_t paramIdx = static_cast<uint32_t>(m_graph.nodeImmU64[argNode]);
            if (paramIdx >= paramSpvIds.size()) {
                continue;
            }
            const auto& p = fnInfo.params[paramIdx];
            if (p.mode == ParamMode::Inout) {
                m_localVarSpvId[p.localId] = paramSpvIds[paramIdx];
                m_localVarType[p.localId] = p.type;
                m_inoutParamLocals.insert(p.localId);
                m_nodeSpvId[argNode] = paramSpvIds[paramIdx];
            } else if (paramIsDesc[paramIdx]) {
                DescriptorBinding db = paramDescs[paramIdx];
                db.varId = paramSpvIds[paramIdx];
                const bool paramNu = (paramIdx < spec.nonUniformParams.size() && spec.nonUniformParams[paramIdx] != 0U);
                db.isNonUniform = paramNu;
                if (paramNu) {
                    ensureShaderNonUniformCap();
                    emitInst(m_secAnnot, kOpDecorate, {paramSpvIds[paramIdx], kDecNonUniform});
                }
                m_descByNode[argNode] = db;
            } else {
                m_nodeSpvId[argNode] = paramSpvIds[paramIdx];
            }
        }

        emitRegion(root);
        if (!m_error.empty()) {
            return;
        }
        if (!m_blockTerminated) {
            if (fnInfo.returnType != kUnitType && fnInfo.returnType != kNeverType
                && m_graph.regionResultCount[root] >= 2U) {
                const RvsdgNodeId tailNode = m_graph.portPool[m_graph.regionResultStart[root] + 1U];
                emitInst(m_fnBody, kOpReturnValue, {getNodeVal(tailNode)});
            } else {
                emitInst(m_fnBody, kOpReturn, {});
            }
        }
        if (!m_error.empty()) {
            return;
        }

        optimizeFunctionBody();

        emitInst(m_emittedFuncs, kOpFunction, {retSpvTy, helperSpvId, 0U, fnTyId});
        for (size_t pi = 0; pi < paramSpvIds.size(); ++pi) {
            emitInst(m_emittedFuncs, kOpFunctionParameter, {paramSpvTys[pi], paramSpvIds[pi]});
        }
        emitInst(m_emittedFuncs, kOpLabel, {entryLbl});
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnVars.begin(), m_fnVars.end());
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnEntryHoisted.begin(), m_fnEntryHoisted.end());
        m_emittedFuncs.insert(m_emittedFuncs.end(), m_fnBody.begin(), m_fnBody.end());
        emitInst(m_emittedFuncs, kOpFunctionEnd, {});
    }

    uint32_t getImage2DType(bool isArray)
    {
        uint32_t& slot = isArray ? m_img2DArrayTy : m_img2DTy;
        if (slot == 0U) {
            const uint32_t f32Ty = getF32Type();
            slot = nextId();
            emitInst(m_secTypes, kOpTypeImage, {slot, f32Ty, kDim2D, 0U, isArray ? 1U : 0U, 0U, 1U, 0U});
        }
        return slot;
    }

    uint32_t getSampledImageType(bool isArray)
    {
        uint32_t& slot = isArray ? m_sampledImg2DArrayTy : m_sampledImg2DTy;
        if (slot == 0U) {
            const uint32_t imgTy = getImage2DType(isArray);
            slot = nextId();
            emitInst(m_secTypes, kOpTypeSampledImage, {slot, imgTy});
        }
        return slot;
    }

    uint32_t getSamplerType()
    {
        if (m_samplerTy == 0U) {
            m_samplerTy = nextId();
            emitInst(m_secTypes, kOpTypeSampler, {m_samplerTy});
        }
        return m_samplerTy;
    }

    uint32_t getImage3DType()
    {
        if (m_img3DTy == 0U) {
            const uint32_t f32Ty = getF32Type();
            m_img3DTy = nextId();
            emitInst(m_secTypes, kOpTypeImage, {m_img3DTy, f32Ty, kDim3D, 0U, 0U, 0U, 1U, 0U});
        }
        return m_img3DTy;
    }

    uint32_t getSampledImage3DType()
    {
        if (m_sampledImg3DTy == 0U) {
            const uint32_t imgTy = getImage3DType();
            m_sampledImg3DTy = nextId();
            emitInst(m_secTypes, kOpTypeSampledImage, {m_sampledImg3DTy, imgTy});
        }
        return m_sampledImg3DTy;
    }

    uint32_t getImageCubeType()
    {
        if (m_imgCubeTy == 0U) {
            const uint32_t f32Ty = getF32Type();
            m_imgCubeTy = nextId();
            emitInst(m_secTypes, kOpTypeImage, {m_imgCubeTy, f32Ty, kDimCube, 0U, 0U, 0U, 1U, 0U});
        }
        return m_imgCubeTy;
    }

    uint32_t getSampledImageCubeType()
    {
        if (m_sampledImgCubeTy == 0U) {
            const uint32_t imgTy = getImageCubeType();
            m_sampledImgCubeTy = nextId();
            emitInst(m_secTypes, kOpTypeSampledImage, {m_sampledImgCubeTy, imgTy});
        }
        return m_sampledImgCubeTy;
    }

    uint32_t getImage2DShadowType()
    {
        if (m_img2DShadowTy == 0U) {
            const uint32_t f32Ty = getF32Type();
            m_img2DShadowTy = nextId();
            emitInst(m_secTypes, kOpTypeImage, {m_img2DShadowTy, f32Ty, kDim2D, 1U, 0U, 0U, 1U, 0U});
        }
        return m_img2DShadowTy;
    }

    uint32_t getSampledImage2DShadowType()
    {
        if (m_sampledImg2DShadowTy == 0U) {
            const uint32_t imgTy = getImage2DShadowType();
            m_sampledImg2DShadowTy = nextId();
            emitInst(m_secTypes, kOpTypeSampledImage, {m_sampledImg2DShadowTy, imgTy});
        }
        return m_sampledImg2DShadowTy;
    }

    uint32_t getRuntimeArrayType(uint32_t elemSpvTy)
    {
        if (const auto it = m_runtimeArrTypeCache.find(elemSpvTy); it != m_runtimeArrTypeCache.end()) {
            return it->second;
        }
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpTypeRuntimeArray, {id, elemSpvTy});
        m_runtimeArrTypeCache[elemSpvTy] = id;
        return id;
    }

    static uint32_t spvStorageImageFormatCode(StorageImageFormat fmt)
    {
        switch (fmt) {
        case StorageImageFormat::Rgba8:
            return kImgFmtRgba8;
        case StorageImageFormat::Rgba8Snorm:
            return kImgFmtRgba8Snorm;
        case StorageImageFormat::Rgba16f:
            return kImgFmtRgba16f;
        case StorageImageFormat::Rgba32f:
            return kImgFmtRgba32f;
        case StorageImageFormat::R32f:
            return kImgFmtR32f;
        case StorageImageFormat::Rg32f:
            return kImgFmtRg32f;
        case StorageImageFormat::R32u:
            return kImgFmtR32ui;
        case StorageImageFormat::Rgba8u:
            return kImgFmtRgba8ui;
        case StorageImageFormat::Rgba16u:
            return kImgFmtRgba16ui;
        case StorageImageFormat::Rgba32u:
            return kImgFmtRgba32ui;
        case StorageImageFormat::R32i:
            return kImgFmtR32i;
        case StorageImageFormat::Rgba8i:
            return kImgFmtRgba8i;
        case StorageImageFormat::Rgba16i:
            return kImgFmtRgba16i;
        case StorageImageFormat::Rgba32i:
            return kImgFmtRgba32i;
        }
        return kImgFmtRgba8;
    }

    uint32_t getStorageImage2DType(StorageImageFormat fmt)
    {
        const uint64_t key = static_cast<uint64_t>(fmt);
        if (const auto it = m_storageImg2DCache.find(key); it != m_storageImg2DCache.end()) {
            return it->second;
        }
        if (fmt == StorageImageFormat::Rg32f) {
            ensureStorageImageExtFmtsCap();
        }
        uint32_t sampledTy = 0U;
        switch (fmt) {
        case StorageImageFormat::R32u:
        case StorageImageFormat::Rgba8u:
        case StorageImageFormat::Rgba16u:
        case StorageImageFormat::Rgba32u:
            sampledTy = getU32Type();
            break;
        case StorageImageFormat::R32i:
        case StorageImageFormat::Rgba8i:
        case StorageImageFormat::Rgba16i:
        case StorageImageFormat::Rgba32i:
            sampledTy = getI32Type();
            break;
        default:
            sampledTy = getF32Type();
            break;
        }
        const uint32_t id = nextId();
        emitInst(m_secTypes, kOpTypeImage, {id, sampledTy, kDim2D, 0U, 0U, 0U, 2U, spvStorageImageFormatCode(fmt)});
        m_storageImg2DCache[key] = id;
        return id;
    }

    uint32_t gpuElemStride(TypeId elemTy, bool isStd140) const
    {
        while (m_sema.types.kindOf(elemTy) == TypeKind::Distinct) {
            elemTy = m_sema.types.distinctInfo(elemTy).underlying;
        }
        const TypeKind ek = m_sema.types.kindOf(elemTy);
        if (ek == TypeKind::Mat2) {
            return isStd140 ? 32U : 16U;
        }
        if (ek == TypeKind::Mat3) {
            return 48U;
        }
        if (ek == TypeKind::Mat4) {
            return 64U;
        }
        if (ek == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(elemTy);
            return gpuElemStride(ai.elem, isStd140) * static_cast<uint32_t>(ai.length);
        }
        const TypeLayout el = m_sema.types.layoutOf(elemTy);
        uint64_t size = el.valid ? el.size : 4ULL;
        uint64_t align = el.valid ? el.align : 4ULL;
        if (m_sema.types.kindOf(elemTy) == TypeKind::SimdVec) {
            const auto& sv = m_sema.types.simdVecInfo(elemTy);
            if (sv.lanes == 3U) {
                const TypeLayout compL = m_sema.types.layoutOf(sv.elem);
                const uint64_t compSize = compL.valid ? compL.size : 4ULL;
                const uint64_t vec3Align = 4ULL * compSize;
                if (align < vec3Align) {
                    align = vec3Align;
                }
            }
        }
        if (isStd140 && align < 16ULL) {
            align = 16ULL;
        }
        if (align == 0ULL) {
            align = 4ULL;
        }
        const uint64_t rem = size % align;
        const uint64_t stride = (rem == 0ULL) ? size : (size + (align - rem));
        return static_cast<uint32_t>(stride);
    }

    uint32_t getBlockType(TypeId ty, bool isStd140)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        const TypeKind k = m_sema.types.kindOf(ty);
        if (k == TypeKind::Struct) {
            auto& cache = isStd140 ? m_std140StructCache : m_std430StructCache;
            if (const auto it = cache.find(ty); it != cache.end()) {
                return it->second;
            }
            const auto& si = m_sema.types.structInfo(ty);
            const StructLayout sl = m_sema.types.structLayoutOf(ty);
            const uint32_t id = nextId();
            std::vector<uint32_t> ops = {id};
            ops.reserve(si.fields.size() + 1U);
            for (const auto& f : si.fields) {
                const uint32_t spvFt = getBlockType(f.type, isStd140);
                if (!m_error.empty()) {
                    return 0;
                }
                ops.push_back(spvFt);
            }
            emitInst(m_secTypes, kOpTypeStruct, ops);
            if (sl.valid && sl.fields.size() == si.fields.size()) {
                for (uint32_t i = 0; i < si.fields.size(); ++i) {
                    emitInst(m_secAnnot, kOpMemberDecorate,
                             {id, i, kDecOffset, static_cast<uint32_t>(sl.fields[i].byteOffset)});
                    if (const uint32_t ms = matrixMemberStride(si.fields[i].type, isStd140); ms != 0U) {
                        emitInst(m_secAnnot, kOpMemberDecorate, {id, i, kDecColMajor});
                        emitInst(m_secAnnot, kOpMemberDecorate, {id, i, kDecMatrixStride, ms});
                    }
                }
            }
            cache[ty] = id;
            return id;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(ty);
            const uint32_t elemSpv = getBlockType(ai.elem, isStd140);
            if (!m_error.empty()) {
                return 0;
            }
            const uint32_t stride = gpuElemStride(ai.elem, isStd140);
            const uint64_t key = (static_cast<uint64_t>(elemSpv) << 32U) ^ (ai.length * 1099511628211ULL)
                ^ (static_cast<uint64_t>(stride) * 2654435761ULL);
            if (const auto it = m_stridedArrTypeCache.find(key); it != m_stridedArrTypeCache.end()) {
                return it->second;
            }
            const uint32_t lenId = getConstU32(static_cast<uint32_t>(ai.length));
            const uint32_t id = nextId();
            emitInst(m_secTypes, kOpTypeArray, {id, elemSpv, lenId});
            emitInst(m_secAnnot, kOpDecorate, {id, kDecArrayStride, stride});
            m_stridedArrTypeCache[key] = id;
            return id;
        }
        return getValueType(ty);
    }

    uint32_t emitExplicitBlockStructType(TypeId blkStructTy, bool isStd140)
    {
        while (m_sema.types.kindOf(blkStructTy) == TypeKind::Distinct) {
            blkStructTy = m_sema.types.distinctInfo(blkStructTy).underlying;
        }
        const auto& si = m_sema.types.structInfo(blkStructTy);
        const StructLayout sl = m_sema.types.structLayoutOf(blkStructTy);
        const uint32_t blkId = nextId();
        std::vector<uint32_t> ops = {blkId};
        ops.reserve(si.fields.size() + 1U);
        for (const auto& f : si.fields) {
            const uint32_t spvFt = getBlockType(f.type, isStd140);
            if (!m_error.empty()) {
                return 0;
            }
            ops.push_back(spvFt);
        }
        emitInst(m_secTypes, kOpTypeStruct, ops);
        emitInst(m_secAnnot, kOpDecorate, {blkId, kDecBlock});
        if (sl.valid && sl.fields.size() == si.fields.size()) {
            for (uint32_t i = 0; i < si.fields.size(); ++i) {
                emitInst(m_secAnnot, kOpMemberDecorate,
                         {blkId, i, kDecOffset, static_cast<uint32_t>(sl.fields[i].byteOffset)});
                if (const uint32_t ms = matrixMemberStride(si.fields[i].type, isStd140); ms != 0U) {
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkId, i, kDecColMajor});
                    emitInst(m_secAnnot, kOpMemberDecorate, {blkId, i, kDecMatrixStride, ms});
                }
            }
        }
        return blkId;
    }

    uint32_t emitUniformBlockStructType(TypeId uboTy)
    {
        return emitExplicitBlockStructType(uboTy, /*isStd140=*/true);
    }

    uint32_t emitLoadBlockValue(uint32_t ptrId, uint32_t storageClass, TypeId ty, bool isStd140)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        const TypeKind k = m_sema.types.kindOf(ty);
        if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(ty);
            const uint32_t structSpvTy = getValueType(ty);
            std::vector<uint32_t> ops = {structSpvTy, 0U};
            const uint32_t outId = nextId();
            ops[1] = outId;
            ops.reserve(si.fields.size() + 2U);
            for (uint32_t i = 0; i < si.fields.size(); ++i) {
                const uint32_t fieldBlkTy = getBlockType(si.fields[i].type, isStd140);
                const uint32_t fieldPtrTy = getPointerType(storageClass, fieldBlkTy);
                const uint32_t fieldPtr = nextId();
                emitInst(m_fnBody, kOpAccessChain, {fieldPtrTy, fieldPtr, ptrId, getConstU32(i)});
                ops.push_back(emitLoadBlockValue(fieldPtr, storageClass, si.fields[i].type, isStd140));
            }
            emitInst(m_fnBody, kOpCompositeConstruct, ops);
            return outId;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(ty);
            const uint32_t arrSpvTy = getValueType(ty);
            const uint32_t elemBlkTy = getBlockType(ai.elem, isStd140);
            const uint32_t elemPtrTy = getPointerType(storageClass, elemBlkTy);
            std::vector<uint32_t> ops = {arrSpvTy, 0U};
            const uint32_t arrId = nextId();
            ops[1] = arrId;
            ops.reserve(static_cast<size_t>(ai.length) + 2U);
            for (uint64_t j = 0; j < ai.length; ++j) {
                const uint32_t elemPtr = nextId();
                emitInst(m_fnBody, kOpAccessChain, {elemPtrTy, elemPtr, ptrId, getConstU32(static_cast<uint32_t>(j))});
                ops.push_back(emitLoadBlockValue(elemPtr, storageClass, ai.elem, isStd140));
            }
            emitInst(m_fnBody, kOpCompositeConstruct, ops);
            return arrId;
        }
        const uint32_t valSpvTy = getValueType(ty);
        const uint32_t valId = nextId();
        emitInst(m_fnBody, kOpLoad, {valSpvTy, valId, ptrId});
        return valId;
    }

    void emitStoreBlockValue(uint32_t ptrId, uint32_t storageClass, TypeId ty, uint32_t valId, bool isStd140)
    {
        while (m_sema.types.kindOf(ty) == TypeKind::Distinct) {
            ty = m_sema.types.distinctInfo(ty).underlying;
        }
        const TypeKind k = m_sema.types.kindOf(ty);
        if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(ty);
            for (uint32_t i = 0; i < si.fields.size(); ++i) {
                const uint32_t fValTy = getValueType(si.fields[i].type);
                const uint32_t fv = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {fValTy, fv, valId, i});
                const uint32_t fBlkTy = getBlockType(si.fields[i].type, isStd140);
                const uint32_t fPtrTy = getPointerType(storageClass, fBlkTy);
                const uint32_t fPtr = nextId();
                emitInst(m_fnBody, kOpAccessChain, {fPtrTy, fPtr, ptrId, getConstU32(i)});
                emitStoreBlockValue(fPtr, storageClass, si.fields[i].type, fv, isStd140);
            }
            return;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(ty);
            const uint32_t eValTy = getValueType(ai.elem);
            const uint32_t eBlkTy = getBlockType(ai.elem, isStd140);
            const uint32_t ePtrTy = getPointerType(storageClass, eBlkTy);
            for (uint64_t j = 0; j < ai.length; ++j) {
                const uint32_t ev = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {eValTy, ev, valId, static_cast<uint32_t>(j)});
                const uint32_t ePtr = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ePtrTy, ePtr, ptrId, getConstU32(static_cast<uint32_t>(j))});
                emitStoreBlockValue(ePtr, storageClass, ai.elem, ev, isStd140);
            }
            return;
        }
        emitInst(m_fnBody, kOpStore, {ptrId, valId});
    }

    uint32_t emitLoadUniformStruct(uint32_t uboVarId, TypeId uboTy)
    {
        return emitLoadBlockValue(uboVarId, kStorageUniform, uboTy, /*isStd140=*/true);
    }

    void emitStageOutputs(uint32_t retValId)
    {
        if (m_outputVars.empty() || retValId == 0U) {
            return;
        }
        if (!m_ki.returnIsStruct) {
            emitInst(m_fnBody, kOpStore, {m_outputVars[0].varId, retValId});
            return;
        }
        for (size_t i = 0; i < m_ki.outputs.size() && i < m_outputVars.size(); ++i) {
            const uint32_t fval = nextId();
            emitInst(m_fnBody, kOpCompositeExtract, {m_outputVars[i].spvTy, fval, retValId, m_ki.outputs[i].fieldIdx});
            if (m_outputVars[i].isSampleMask) {
                const uint32_t arrVal = nextId();
                emitInst(m_fnBody, kOpCompositeConstruct, {m_outputVars[i].varSpvTy, arrVal, fval});
                emitInst(m_fnBody, kOpStore, {m_outputVars[i].varId, arrVal});
            } else {
                emitInst(m_fnBody, kOpStore, {m_outputVars[i].varId, fval});
            }
        }
    }

    uint32_t splatIfScalarToVec(TypeId targetTy, TypeId argTy, uint32_t argId)
    {
        while (m_sema.types.kindOf(targetTy) == TypeKind::Distinct) {
            targetTy = m_sema.types.distinctInfo(targetTy).underlying;
        }
        while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
            argTy = m_sema.types.distinctInfo(argTy).underlying;
        }
        if (!m_sema.types.isSimdVec(targetTy) || m_sema.types.isSimdVec(argTy)) {
            return argId;
        }
        const uint32_t lanes = m_sema.types.simdVecInfo(targetTy).lanes;
        const uint32_t vecSpvTy = getValueType(targetTy);
        const uint32_t id = nextId();
        std::vector<uint32_t> ops = {vecSpvTy, id};
        for (uint32_t i = 0; i < lanes; ++i) {
            ops.push_back(argId);
        }
        emitInst(m_fnBody, kOpCompositeConstruct, ops);
        return id;
    }

    bool findDescriptor(RvsdgNodeId node, DescriptorBinding& out) const
    {
        if (const auto it = m_descByNode.find(node); it != m_descByNode.end()) {
            out = it->second;
            return true;
        }
        return false;
    }

    bool loadDescriptor(RvsdgNodeId node, LoadedDescriptor& out)
    {
        if (const auto it = m_loadedDescByNode.find(node); it != m_loadedDescByNode.end()) {
            out = it->second;
            return true;
        }
        if (const auto it = m_descByNode.find(node); it != m_descByNode.end()) {
            const DescriptorBinding& db = it->second;
            if (db.arrayKind != kDescArrayNone) {
                return false;
            }
            const uint32_t loadedId = nextId();
            emitInst(m_fnBody, kOpLoad, {db.elemSpvTy, loadedId, db.varId});
            if (db.isNonUniform) {
                ensureShaderNonUniformCap();
                emitInst(m_secAnnot, kOpDecorate, {loadedId, kDecNonUniform});
                m_nonUniformSpvIds.insert(loadedId);
            }
            out = LoadedDescriptor{loadedId, db.imgTy, db.elemSpvTy, db.kind, db.isNonUniform, db.varId, db.format};
            return true;
        }
        return false;
    }

    bool loadSampledImageHandle(uint32_t descKind, uint32_t is, uint32_t& outSiId, uint32_t& outCoordArgOffset)
    {
        if (descKind == kDescKindTexture2D) {
            LoadedDescriptor tex;
            LoadedDescriptor samp;
            if (!loadDescriptor(m_graph.inputPool[is], tex) || !loadDescriptor(m_graph.inputPool[is + 1U], samp)) {
                return false;
            }
            const uint32_t siTy = getSampledImageType(false);
            const uint32_t combId = nextId();
            emitInst(m_fnBody, kOpSampledImage, {siTy, combId, tex.loadedId, samp.loadedId});
            if (tex.isNonUniform || samp.isNonUniform) {
                emitInst(m_secAnnot, kOpDecorate, {combId, kDecNonUniform});
            }
            outSiId = combId;
            outCoordArgOffset = 2U;
            return true;
        }
        LoadedDescriptor sd;
        if (!loadDescriptor(m_graph.inputPool[is], sd)) {
            return false;
        }
        outSiId = sd.loadedId;
        outCoordArgOffset = 1U;
        return true;
    }

    bool loadRawImageHandle(RvsdgNodeId node, uint32_t& outImgId)
    {
        LoadedDescriptor d;
        if (!loadDescriptor(node, d)) {
            return false;
        }
        if (d.kind == KernelParamBinding::Kind::Texture2D || d.kind == KernelParamBinding::Kind::StorageImage2D) {
            outImgId = d.loadedId;
            return true;
        }
        const uint32_t rawImg = nextId();
        emitInst(m_fnBody, kOpImage, {d.imgTy, rawImg, d.loadedId});
        if (d.isNonUniform) {
            emitInst(m_secAnnot, kOpDecorate, {rawImg, kDecNonUniform});
        }
        outImgId = rawImg;
        return true;
    }

    void maybeDecorateNoContraction(uint32_t id, uint8_t flags)
    {
        if ((flags & kRvsdgFlagNoContraction) != 0 || (m_inHelper && m_exactFp)) {
            emitInst(m_secAnnot, kOpDecorate, {id, kDecNoContraction});
        }
    }

    uint32_t localStorageClass(uint32_t localId) const
    {
        if (localId < m_sema.locals.size() && m_sema.locals[localId].isWorkgroup) {
            return kStorageWorkgroup;
        }
        return kStorageFunction;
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
        case RvsdgOp::WorkgroupRef:
        case RvsdgOp::LocalRef:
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
            if (m_nonUniformLocals.contains(lid)) {
                emitInst(m_secAnnot, kOpDecorate, {id, kDecNonUniform});
                m_nonUniformSpvIds.insert(id);
            }
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::LocalStore: {
            const uint32_t lid = m_graph.nodeAux[n];
            const uint32_t fpCount = m_graph.nodeAux2[n];
            const uint32_t fpStart = static_cast<uint32_t>(m_graph.nodeImmU64[n]);
            const RvsdgNodeId rhsNode = m_graph.inputPool[is + 1U];
            if (m_inoutParamLocals.contains(lid) && fpCount == 0U && m_graph.nodeOps[rhsNode] == RvsdgOp::RegionArg
                && m_graph.nodeAux[rhsNode] == lid) {
                return;
            }
            const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
            const uint32_t varId = ensureLocalVar(lid, varTy);
            const uint32_t rhsId = getNodeVal(rhsNode);
            if (fpCount == 0U) {
                emitInst(m_fnBody, kOpStore, {varId, rhsId});
                if (m_nonUniformSpvIds.contains(rhsId)) {
                    m_nonUniformLocals.insert(lid);
                }
            } else {
                const uint32_t fieldSpvTy = getValueType(ty);
                const uint32_t ptrTy = getPointerType(localStorageClass(lid), fieldSpvTy);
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
        case RvsdgOp::SpecConst:
            m_nodeSpvId[n] = getSpecConst(m_graph.nodeAux[n]);
            return;
        case RvsdgOp::SliceLen: {
            SsboBinding sb;
            if (!findSsbo(m_graph.inputPool[is], sb)) {
                fail("Slice.len inside shader requires a storage buffer slice");
                return;
            }
            m_nodeSpvId[n] = getHoistedArrayLength(sb);
            return;
        }
        case RvsdgOp::IndexLoad: {
            const RvsdgNodeId baseNode = m_graph.inputPool[is + 1U];
            const RvsdgNodeId idxNode = m_graph.inputPool[is + 2U];
            DescriptorBinding db;
            if (findDescriptor(baseNode, db) && db.arrayKind != kDescArrayNone) {
                const uint32_t idxId = getNodeVal(idxNode);
                const bool isNu = m_nonUniformSpvIds.contains(idxId);
                if (isNu) {
                    ensureShaderNonUniformCap();
                    if (db.kind == KernelParamBinding::Kind::StorageImage2D) {
                        ensureStorageImageArrayNonUniformCap();
                    } else {
                        ensureSampledImageArrayNonUniformCap();
                    }
                }
                const uint32_t ptrElemTy = getPointerType(kStorageUniformConstant, db.elemSpvTy);
                const uint32_t ptrId = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ptrElemTy, ptrId, db.varId, idxId});
                if (isNu) {
                    emitInst(m_secAnnot, kOpDecorate, {ptrId, kDecNonUniform});
                }
                const uint32_t loadedId = nextId();
                emitInst(m_fnBody, kOpLoad, {db.elemSpvTy, loadedId, ptrId});
                if (isNu) {
                    emitInst(m_secAnnot, kOpDecorate, {loadedId, kDecNonUniform});
                    m_nonUniformSpvIds.insert(loadedId);
                }
                m_loadedDescByNode[n] =
                    LoadedDescriptor{loadedId, db.imgTy, db.elemSpvTy, db.kind, isNu, ptrId, db.format};
                return;
            }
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
                const uint32_t ptrElem = getPointerType(kStorageBuffer, sb.elemBlockSpvTy);
                const uint32_t ptrId = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ptrElem, ptrId, sb.varId, getConstU32(0U), idxId});
                const uint32_t loadedId = emitLoadBlockValue(ptrId, kStorageBuffer, sb.elemType, /*isStd140=*/false);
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
            if (m_graph.nodeOps[baseNode] == RvsdgOp::WorkgroupRef
                && (m_sema.types.kindOf(baseTy) == TypeKind::Array || m_sema.types.isMatrix(baseTy))) {
                const uint32_t boundLen = m_sema.types.isMatrix(baseTy)
                    ? m_sema.types.matrixDim(baseTy)
                    : static_cast<uint32_t>(m_sema.types.arrayInfo(baseTy).length);
                const uint32_t lid = m_graph.nodeAux[baseNode];
                const uint32_t outerStart = static_cast<uint32_t>(m_graph.nodeImmU64[baseNode]);
                const uint32_t outerCount = m_graph.nodeAux2[baseNode];
                const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
                const uint32_t varId = ensureLocalVar(lid, varTy);
                const uint32_t elemSpvTy = m_sema.types.isMatrix(baseTy)
                    ? getVecType(kF32Type, boundLen)
                    : getValueType(m_sema.types.arrayInfo(baseTy).elem);

                const uint32_t boolTy = getBoolType();
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, getConstU32(boundLen)});

                const uint32_t thenLbl = nextId();
                const uint32_t elseLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, elseLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t ptrElem = getPointerType(kStorageWorkgroup, elemSpvTy);
                const uint32_t ptrId = nextId();
                std::vector<uint32_t> chainOps = {ptrElem, ptrId, varId};
                for (uint32_t fi = 0; fi < outerCount; ++fi) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[outerStart + fi]));
                }
                chainOps.push_back(idxId);
                emitInst(m_fnBody, kOpAccessChain, chainOps);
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
            if (m_sema.types.isMatrix(baseTy)) {
                const uint32_t dim = m_sema.types.matrixDim(baseTy);
                const uint32_t matSpvTy = getValueType(baseTy);
                const uint32_t colSpvTy = getVecType(kF32Type, dim);
                const uint32_t baseValId = getNodeVal(baseNode);
                if (m_graph.nodeOps[idxNode] == RvsdgOp::ConstInt) {
                    const uint64_t ci = m_graph.nodeImmU64[idxNode];
                    if (ci < dim) {
                        const uint32_t id = nextId();
                        emitInst(m_fnBody, kOpCompositeExtract, {colSpvTy, id, baseValId, static_cast<uint32_t>(ci)});
                        m_nodeSpvId[n] = id;
                        return;
                    }
                    m_nodeSpvId[n] = getConstNull(colSpvTy);
                    return;
                }
                const uint32_t ptrMat = getPointerType(kStorageFunction, matSpvTy);
                const uint32_t tmpVar = nextId();
                emitInst(m_fnVars, kOpVariable, {ptrMat, tmpVar, kStorageFunction});
                emitInst(m_fnBody, kOpStore, {tmpVar, baseValId});

                const uint32_t boolTy = getBoolType();
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, getConstU32(dim)});

                const uint32_t thenLbl = nextId();
                const uint32_t elseLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, elseLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t ptrCol = getPointerType(kStorageFunction, colSpvTy);
                const uint32_t ptrId = nextId();
                emitInst(m_fnBody, kOpAccessChain, {ptrCol, ptrId, tmpVar, idxId});
                const uint32_t loadedId = nextId();
                emitInst(m_fnBody, kOpLoad, {colSpvTy, loadedId, ptrId});
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {elseLbl});
                const uint32_t nullId = getConstNull(colSpvTy);
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                const uint32_t phiId = nextId();
                emitInst(m_fnBody, kOpPhi, {colSpvTy, phiId, loadedId, thenLbl, nullId, elseLbl});
                m_curLabel = mergeLbl;
                m_nodeSpvId[n] = phiId;
                return;
            }
            if (m_sema.types.isSimdVec(baseTy)) {
                const auto& sv = m_sema.types.simdVecInfo(baseTy);
                const uint32_t elemSpvTy = getValueType(sv.elem);
                const uint32_t baseValId = getNodeVal(baseNode);
                const uint32_t id = nextId();
                if (m_graph.nodeOps[idxNode] == RvsdgOp::ConstInt && m_graph.nodeImmU64[idxNode] < sv.lanes) {
                    emitInst(m_fnBody, kOpCompositeExtract,
                             {elemSpvTy, id, baseValId, static_cast<uint32_t>(m_graph.nodeImmU64[idxNode])});
                } else {
                    emitInst(m_fnBody, kOpVectorExtractDynamic, {elemSpvTy, id, baseValId, idxId});
                }
                m_nodeSpvId[n] = id;
                return;
            }
            fail("unsupported index base inside shader SPIR-V emitter");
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
                const TypeId storeTy = (fpCount == 0U) ? sb.elemType : ty;
                const uint32_t storeSpvTy = (fpCount == 0U) ? sb.elemBlockSpvTy : getBlockType(ty, /*isStd140=*/false);
                const uint32_t ptrTy = getPointerType(kStorageBuffer, storeSpvTy);
                const uint32_t ptrId = nextId();
                std::vector<uint32_t> chainOps = {ptrTy, ptrId, sb.varId, getConstU32(0U), idxId};
                for (uint32_t i = 0; i < fpCount; ++i) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + i]));
                }
                emitInst(m_fnBody, kOpAccessChain, chainOps);
                emitStoreBlockValue(ptrId, kStorageBuffer, storeTy, valId, /*isStd140=*/false);
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                m_curLabel = mergeLbl;
                return;
            }
            TypeId baseTy = m_graph.nodeTypes[baseNode];
            while (m_sema.types.kindOf(baseTy) == TypeKind::Distinct) {
                baseTy = m_sema.types.distinctInfo(baseTy).underlying;
            }
            if (m_graph.nodeOps[baseNode] == RvsdgOp::WorkgroupRef
                && (m_sema.types.kindOf(baseTy) == TypeKind::Array || m_sema.types.isMatrix(baseTy))) {
                const uint32_t boundLen = m_sema.types.isMatrix(baseTy)
                    ? m_sema.types.matrixDim(baseTy)
                    : static_cast<uint32_t>(m_sema.types.arrayInfo(baseTy).length);
                const uint32_t lid = m_graph.nodeAux[baseNode];
                const uint32_t outerStart = static_cast<uint32_t>(m_graph.nodeImmU64[baseNode]);
                const uint32_t outerCount = m_graph.nodeAux2[baseNode];
                const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
                const uint32_t varId = ensureLocalVar(lid, varTy);

                const uint32_t boolTy = getBoolType();
                const uint32_t inbId = nextId();
                emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, getConstU32(boundLen)});

                const uint32_t thenLbl = nextId();
                const uint32_t mergeLbl = nextId();
                emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                emitInst(m_fnBody, kOpLabel, {thenLbl});
                const uint32_t storeSpvTy = getValueType(ty);
                const uint32_t ptrTy = getPointerType(kStorageWorkgroup, storeSpvTy);
                const uint32_t ptrId = nextId();
                std::vector<uint32_t> chainOps = {ptrTy, ptrId, varId};
                for (uint32_t fi = 0; fi < outerCount; ++fi) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[outerStart + fi]));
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
            if (m_sema.types.kindOf(baseTy) == TypeKind::Array || m_sema.types.isMatrix(baseTy)) {
                const uint32_t boundLen = m_sema.types.isMatrix(baseTy)
                    ? m_sema.types.matrixDim(baseTy)
                    : static_cast<uint32_t>(m_sema.types.arrayInfo(baseTy).length);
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
                    emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, getConstU32(boundLen)});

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
                        emitInst(m_fnBody, kOpULessThan, {boolTy, inbInner, idxId, getConstU32(boundLen)});
                        const uint32_t inbId = nextId();
                        emitInst(m_fnBody, kOpLogicalAnd, {boolTy, inbId, inbOuter, inbInner});

                        const uint32_t thenLbl = nextId();
                        const uint32_t mergeLbl = nextId();
                        emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                        emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                        emitInst(m_fnBody, kOpLabel, {thenLbl});
                        const uint32_t storeSpvTy = getBlockType(ty, /*isStd140=*/false);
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
                        emitStoreBlockValue(ptrId, kStorageBuffer, ty, valId, /*isStd140=*/false);
                        emitInst(m_fnBody, kOpBranch, {mergeLbl});

                        emitInst(m_fnBody, kOpLabel, {mergeLbl});
                        m_curLabel = mergeLbl;
                        return;
                    }
                    if (outerBase != kInvalidRvsdgNode && m_graph.nodeOps[outerBase] == RvsdgOp::WorkgroupRef) {
                        TypeId outerArrTy = m_graph.nodeTypes[outerBase];
                        while (m_sema.types.kindOf(outerArrTy) == TypeKind::Distinct) {
                            outerArrTy = m_sema.types.distinctInfo(outerArrTy).underlying;
                        }
                        if (m_sema.types.kindOf(outerArrTy) == TypeKind::Array) {
                            const auto& outerAi = m_sema.types.arrayInfo(outerArrTy);
                            const uint32_t outerLid = m_graph.nodeAux[outerBase];
                            const uint32_t outerWgStart = static_cast<uint32_t>(m_graph.nodeImmU64[outerBase]);
                            const uint32_t outerWgCount = m_graph.nodeAux2[outerBase];
                            const TypeId outerVarTy = m_localVarType.contains(outerLid) ? m_localVarType[outerLid]
                                                                                        : m_sema.locals[outerLid].type;
                            const uint32_t varId = ensureLocalVar(outerLid, outerVarTy);

                            const uint32_t outerIdxId = ensureU32Index(outerIdxNode);
                            const uint32_t boolTy = getBoolType();
                            const uint32_t outerLenC = getConstU32(static_cast<uint32_t>(outerAi.length));
                            const uint32_t inbOuter = nextId();
                            emitInst(m_fnBody, kOpULessThan, {boolTy, inbOuter, outerIdxId, outerLenC});
                            const uint32_t innerLenC = getConstU32(boundLen);
                            const uint32_t inbInner = nextId();
                            emitInst(m_fnBody, kOpULessThan, {boolTy, inbInner, idxId, innerLenC});
                            const uint32_t inbId = nextId();
                            emitInst(m_fnBody, kOpLogicalAnd, {boolTy, inbId, inbOuter, inbInner});

                            const uint32_t thenLbl = nextId();
                            const uint32_t mergeLbl = nextId();
                            emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
                            emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, mergeLbl});

                            emitInst(m_fnBody, kOpLabel, {thenLbl});
                            const uint32_t storeSpvTy = getValueType(ty);
                            const uint32_t ptrTy = getPointerType(kStorageWorkgroup, storeSpvTy);
                            const uint32_t ptrId = nextId();
                            std::vector<uint32_t> chainOps = {ptrTy, ptrId, varId};
                            for (uint32_t fi = 0; fi < outerWgCount; ++fi) {
                                chainOps.push_back(getConstU32(m_graph.fieldPathPool[outerWgStart + fi]));
                            }
                            chainOps.push_back(outerIdxId);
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
            }
            fail("unsupported index store target inside shader SPIR-V emitter");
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
        case RvsdgOp::SimdConstruct:
        case RvsdgOp::MatConstruct: {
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
        case RvsdgOp::MatDiag: {
            const uint32_t dim = m_sema.types.matrixDim(ty);
            const uint32_t resTy = getValueType(ty);
            const uint32_t colTy = getVecType(kF32Type, dim);
            const uint32_t scalarId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t zeroId = getConstF32(0.0F);
            std::vector<uint32_t> matOps = {resTy, 0U};
            matOps.reserve(dim + 2U);
            for (uint32_t c = 0U; c < dim; ++c) {
                const uint32_t colId = nextId();
                std::vector<uint32_t> colOps = {colTy, colId};
                colOps.reserve(dim + 2U);
                for (uint32_t r = 0U; r < dim; ++r) {
                    colOps.push_back((r == c) ? scalarId : zeroId);
                }
                emitInst(m_fnBody, kOpCompositeConstruct, colOps);
                matOps.push_back(colId);
            }
            const uint32_t id = nextId();
            matOps[1] = id;
            emitInst(m_fnBody, kOpCompositeConstruct, matOps);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::MatMul:
        case RvsdgOp::MatVecMul:
        case RvsdgOp::VecMatMul:
        case RvsdgOp::MatScale: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            const uint16_t spvOp = (op == RvsdgOp::MatMul) ? kOpMatrixTimesMatrix
                : (op == RvsdgOp::MatVecMul)               ? kOpMatrixTimesVector
                : (op == RvsdgOp::VecMatMul)               ? kOpVectorTimesMatrix
                                                           : kOpMatrixTimesScalar;
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            maybeDecorateNoContraction(id, flags);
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
            if (m_sema.types.isMatrix(ty)) {
                const uint32_t dim = m_sema.types.matrixDim(ty);
                const uint32_t colTy = getVecType(kF32Type, dim);
                std::vector<uint32_t> ops = {resTy, 0U};
                ops.reserve(dim + 2U);
                for (uint32_t c = 0U; c < dim; ++c) {
                    const uint32_t ac = nextId();
                    emitInst(m_fnBody, kOpCompositeExtract, {colTy, ac, a, c});
                    const uint32_t nc = nextId();
                    emitInst(m_fnBody, kOpFNegate, {colTy, nc, ac});
                    maybeDecorateNoContraction(nc, flags);
                    ops.push_back(nc);
                }
                const uint32_t id = nextId();
                ops[1] = id;
                emitInst(m_fnBody, kOpCompositeConstruct, ops);
                m_nodeSpvId[n] = id;
                return;
            }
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
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpLogicalNot, {resTy, id, a});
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
            TypeId srcTy = m_graph.nodeTypes[srcNode];
            while (m_sema.types.kindOf(srcTy) == TypeKind::Distinct) {
                srcTy = m_sema.types.distinctInfo(srcTy).underlying;
            }
            TypeId dstTy = ty;
            while (m_sema.types.kindOf(dstTy) == TypeKind::Distinct) {
                dstTy = m_sema.types.distinctInfo(dstTy).underlying;
            }
            const uint32_t srcId = getNodeVal(srcNode);
            const uint32_t srcSpvTy = getValueType(srcTy);
            const uint32_t dstSpvTy = getValueType(dstTy);
            if (srcSpvTy == dstSpvTy) {
                m_nodeSpvId[n] = srcId;
                return;
            }
            if (op == RvsdgOp::CastSat) {
                const uint32_t boolTy = getBoolType();
                if (m_sema.types.isFloat(srcTy) && m_sema.types.isSignedInt(dstTy)) {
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
                if (m_sema.types.isFloat(srcTy) && m_sema.types.isUnsignedInt(dstTy)) {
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
                if (m_sema.types.isSignedInt(srcTy) && m_sema.types.isUnsignedInt(dstTy)) {
                    const uint32_t isNeg = nextId();
                    emitInst(m_fnBody, kOpSLessThan, {boolTy, isNeg, srcId, getConstI32(0)});
                    const uint32_t casted = nextId();
                    emitInst(m_fnBody, kOpBitcast, {dstSpvTy, casted, srcId});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {dstSpvTy, res, isNeg, getConstU32(0U), casted});
                    m_nodeSpvId[n] = res;
                    return;
                }
                if (m_sema.types.isUnsignedInt(srcTy) && m_sema.types.isSignedInt(dstTy)) {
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
            } else if (m_sema.types.isFloat(dstTy) && m_sema.types.isUnsignedInt(srcTy)) {
                emitInst(m_fnBody, kOpConvertUToF, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(dstTy) && m_sema.types.isSignedInt(srcTy)) {
                emitInst(m_fnBody, kOpConvertSToF, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(srcTy) && m_sema.types.isSignedInt(dstTy)) {
                emitInst(m_fnBody, kOpConvertFToS, {dstSpvTy, id, srcId});
            } else if (m_sema.types.isFloat(srcTy) && m_sema.types.isUnsignedInt(dstTy)) {
                emitInst(m_fnBody, kOpConvertFToU, {dstSpvTy, id, srcId});
            } else if (srcTy == kBoolType && m_sema.types.isInt(dstTy)) {
                const uint32_t one = m_sema.types.isSignedInt(dstTy) ? getConstI32(1) : getConstU32(1U);
                const uint32_t zero = m_sema.types.isSignedInt(dstTy) ? getConstI32(0) : getConstU32(0U);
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
            if (m_sema.types.isMatrix(ty) && (op == RvsdgOp::Add || op == RvsdgOp::Sub)) {
                const uint32_t dim = m_sema.types.matrixDim(ty);
                const uint32_t resTy = getValueType(ty);
                const uint32_t colTy = getVecType(kF32Type, dim);
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint16_t spvOp = (op == RvsdgOp::Add) ? kOpFAdd : kOpFSub;
                std::vector<uint32_t> ops = {resTy, 0U};
                ops.reserve(dim + 2U);
                for (uint32_t c = 0U; c < dim; ++c) {
                    const uint32_t ac = nextId();
                    emitInst(m_fnBody, kOpCompositeExtract, {colTy, ac, a, c});
                    const uint32_t bc = nextId();
                    emitInst(m_fnBody, kOpCompositeExtract, {colTy, bc, b, c});
                    const uint32_t rc = nextId();
                    emitInst(m_fnBody, spvOp, {colTy, rc, ac, bc});
                    maybeDecorateNoContraction(rc, flags);
                    ops.push_back(rc);
                }
                const uint32_t id = nextId();
                ops[1] = id;
                emitInst(m_fnBody, kOpCompositeConstruct, ops);
                m_nodeSpvId[n] = id;
                return;
            }
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            const bool isFlt = m_sema.types.isFloat(elemTy);
            if (!isFlt && (op == RvsdgOp::Div || !m_sema.types.isInt(elemTy))) {
                fail("checked integer division is forbidden in shader SPIR-V emission");
                return;
            }
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            const uint16_t spvOp = isFlt
                ? ((op == RvsdgOp::Add)       ? kOpFAdd
                       : (op == RvsdgOp::Sub) ? kOpFSub
                       : (op == RvsdgOp::Mul) ? kOpFMul
                                              : kOpFDiv)
                : ((op == RvsdgOp::Add) ? kOpIAdd : ((op == RvsdgOp::Sub) ? kOpISub : kOpIMul));
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            if (isFlt) {
                maybeDecorateNoContraction(id, flags);
            }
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
            TypeId argTy = m_graph.nodeTypes[ln];
            while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
                argTy = m_sema.types.distinctInfo(argTy).underlying;
            }
            const uint32_t a = getNodeVal(ln);
            const uint32_t b = getNodeVal(rn);
            if (m_sema.types.isBoolVec(ty)) {
                const bool isNe = (op == RvsdgOp::Ne);
                const TypeId elemTy = m_sema.types.isSimdVec(argTy) ? m_sema.types.simdVecInfo(argTy).elem : argTy;
                const uint16_t cmpOp = (elemTy == kBoolType)
                    ? (isNe ? kOpLogicalNotEqual : kOpLogicalEqual)
                    : (m_sema.types.isFloat(elemTy) ? (isNe ? kOpFUnordNotEqual : kOpFOrdEqual)
                                                    : (isNe ? kOpINotEqual : kOpIEqual));
                const uint32_t resTy = getValueType(ty);
                const uint32_t id = nextId();
                emitInst(m_fnBody, cmpOp, {resTy, id, a, b});
                m_nodeSpvId[n] = id;
                return;
            }
            m_nodeSpvId[n] = emitEquality(argTy, a, b, op == RvsdgOp::Ne);
            return;
        }
        case RvsdgOp::Lt:
        case RvsdgOp::Le:
        case RvsdgOp::Gt:
        case RvsdgOp::Ge: {
            const RvsdgNodeId ln = m_graph.inputPool[is];
            const RvsdgNodeId rn = m_graph.inputPool[is + 1U];
            TypeId argTy = m_graph.nodeTypes[ln];
            while (m_sema.types.kindOf(argTy) == TypeKind::Distinct) {
                argTy = m_sema.types.distinctInfo(argTy).underlying;
            }
            const TypeId elemTy = m_sema.types.isSimdVec(argTy) ? m_sema.types.simdVecInfo(argTy).elem : argTy;
            const uint32_t a = getNodeVal(ln);
            const uint32_t b = getNodeVal(rn);
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            uint16_t spvOp = kOpULessThan;
            if (m_sema.types.isFloat(elemTy)) {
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
            } else if (m_sema.types.isSignedInt(elemTy)) {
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
            emitInst(m_fnBody, spvOp, {resTy, id, a, b});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::LogAnd:
        case RvsdgOp::LogOr: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, (op == RvsdgOp::LogAnd) ? kOpLogicalAnd : kOpLogicalOr, {resTy, id, a, b});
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
        case RvsdgOp::SimdSwizzle: {
            const uint32_t baseId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t mask = m_graph.nodeAux[n];
            const uint32_t count = mask >> 16U;
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            std::vector<uint32_t> ops = {resTy, id, baseId, baseId};
            for (uint32_t i = 0; i < count; ++i) {
                ops.push_back((mask >> (i * 2U)) & 3U);
            }
            emitInst(m_fnBody, kOpVectorShuffle, ops);
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdExtract: {
            const uint32_t vecId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t laneId = ensureU32Index(m_graph.inputPool[is + 1U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpVectorExtractDynamic, {resTy, id, vecId, laneId});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdInsert: {
            const uint32_t vecId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t laneId = ensureU32Index(m_graph.inputPool[is + 1U]);
            const uint32_t valId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpVectorInsertDynamic, {resTy, id, vecId, valId, laneId});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::SimdFloor:
        case RvsdgOp::SimdCeil: {
            const uint32_t resTy = getValueType(ty);
            const uint32_t a = getNodeVal(m_graph.inputPool[is]);
            const uint32_t id = nextId();
            emitInst(m_fnBody, kOpExtInst,
                     {resTy, id, m_glslExtId, (op == RvsdgOp::SimdFloor) ? kGlslFloor : kGlslCeil, a});
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::GpuMath: {
            const auto mop = static_cast<GpuMathOp>(m_graph.nodeAux[n]);
            const uint32_t resTy = getValueType(ty);
            const TypeId elemTy = m_sema.types.isSimdVec(ty) ? m_sema.types.simdVecInfo(ty).elem : ty;
            if (mop == GpuMathOp::Abs && m_sema.types.isSignedInt(elemTy)) {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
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
                return;
            }
            if (mop == GpuMathOp::Clz || mop == GpuMathOp::Ctz) {
                const RvsdgNodeId n0 = m_graph.inputPool[is];
                uint32_t x = getNodeVal(n0);
                const uint32_t argSpvTy = getValueType(m_graph.nodeTypes[n0]);
                if (argSpvTy != resTy) {
                    const uint32_t bc = nextId();
                    emitInst(m_fnBody, kOpBitcast, {resTy, bc, x});
                    x = bc;
                }
                const bool isSigned = m_sema.types.isSignedInt(elemTy);
                const uint32_t condTy = getBoolOrVecBoolType(ty);
                const uint32_t zeroC = getSplatConst(ty, isSigned ? getConstI32(0) : getConstU32(0U));
                const uint32_t c32 = getSplatConst(ty, isSigned ? getConstI32(32) : getConstU32(32U));
                const uint32_t isZero = nextId();
                emitInst(m_fnBody, kOpIEqual, {condTy, isZero, x, zeroC});
                if (mop == GpuMathOp::Clz) {
                    const uint32_t msb = nextId();
                    emitInst(m_fnBody, kOpExtInst, {resTy, msb, m_glslExtId, kGlslFindUMsb, x});
                    const uint32_t c31 = getSplatConst(ty, isSigned ? getConstI32(31) : getConstU32(31U));
                    const uint32_t sub = nextId();
                    emitInst(m_fnBody, kOpISub, {resTy, sub, c31, msb});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {resTy, res, isZero, c32, sub});
                    m_nodeSpvId[n] = res;
                } else {
                    const uint32_t lsb = nextId();
                    emitInst(m_fnBody, kOpExtInst, {resTy, lsb, m_glslExtId, kGlslFindILsb, x});
                    const uint32_t res = nextId();
                    emitInst(m_fnBody, kOpSelect, {resTy, res, isZero, c32, lsb});
                    m_nodeSpvId[n] = res;
                }
                return;
            }
            const uint32_t id = nextId();
            if (mop == GpuMathOp::Dot) {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                emitInst(m_fnBody, kOpDot, {resTy, id, a, b});
                maybeDecorateNoContraction(id, flags);
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::Transpose) {
                emitInst(m_fnBody, kOpTranspose, {resTy, id, getNodeVal(m_graph.inputPool[is])});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::Popcnt) {
                emitInst(m_fnBody, kOpBitCount, {resTy, id, getNodeVal(m_graph.inputPool[is])});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::ReverseBits) {
                emitInst(m_fnBody, kOpBitReverse, {resTy, id, getNodeVal(m_graph.inputPool[is])});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::BitfieldExtract) {
                const uint32_t val = getNodeVal(m_graph.inputPool[is]);
                const uint32_t off = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t cnt = getNodeVal(m_graph.inputPool[is + 2U]);
                const uint16_t spvOp = m_sema.types.isSignedInt(elemTy) ? kOpBitFieldSExtract : kOpBitFieldUExtract;
                emitInst(m_fnBody, spvOp, {resTy, id, val, off, cnt});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::BitfieldInsert) {
                const uint32_t base = getNodeVal(m_graph.inputPool[is]);
                const uint32_t ins = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t off = getNodeVal(m_graph.inputPool[is + 2U]);
                const uint32_t cnt = getNodeVal(m_graph.inputPool[is + 3U]);
                emitInst(m_fnBody, kOpBitFieldInsert, {resTy, id, base, ins, off, cnt});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::Select) {
                const uint32_t cond = getNodeVal(m_graph.inputPool[is]);
                const uint32_t a = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 2U]);
                emitInst(m_fnBody, kOpSelect, {resTy, id, cond, a, b});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::Any || mop == GpuMathOp::All) {
                emitInst(m_fnBody, (mop == GpuMathOp::Any) ? kOpAny : kOpAll,
                         {resTy, id, getNodeVal(m_graph.inputPool[is])});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::IsNan || mop == GpuMathOp::IsInf) {
                emitInst(m_fnBody, (mop == GpuMathOp::IsNan) ? kOpIsNan : kOpIsInf,
                         {resTy, id, getNodeVal(m_graph.inputPool[is])});
                m_nodeSpvId[n] = id;
                return;
            }
            if (mop == GpuMathOp::Dpdx || mop == GpuMathOp::Dpdy || mop == GpuMathOp::Fwidth) {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint16_t derivOp = (mop == GpuMathOp::Dpdx) ? kOpDPdx
                    : (mop == GpuMathOp::Dpdy)                    ? kOpDPdy
                                                                  : kOpFwidth;
                emitInst(m_fnBody, derivOp, {resTy, id, a});
                m_nodeSpvId[n] = id;
                return;
            }
            auto emitUnaryGlsl = [&](uint32_t glslOp) {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, glslOp, a});
            };
            auto emitBinaryGlsl = [&](uint32_t glslOp) {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, glslOp, a, b});
            };
            switch (mop) {
            case GpuMathOp::Abs:
                emitUnaryGlsl(kGlslFAbs);
                break;
            case GpuMathOp::Floor:
                emitUnaryGlsl(kGlslFloor);
                break;
            case GpuMathOp::Ceil:
                emitUnaryGlsl(kGlslCeil);
                break;
            case GpuMathOp::Fract:
                emitUnaryGlsl(kGlslFract);
                break;
            case GpuMathOp::Sin:
                emitUnaryGlsl(kGlslSin);
                break;
            case GpuMathOp::Cos:
                emitUnaryGlsl(kGlslCos);
                break;
            case GpuMathOp::Exp:
                emitUnaryGlsl(kGlslExp);
                break;
            case GpuMathOp::Sqrt:
                emitUnaryGlsl(kGlslSqrt);
                break;
            case GpuMathOp::Length:
                emitUnaryGlsl(kGlslLength);
                break;
            case GpuMathOp::Normalize:
                emitUnaryGlsl(kGlslNormalize);
                break;
            case GpuMathOp::Sign:
                emitUnaryGlsl(m_sema.types.isSignedInt(elemTy) ? kGlslSSign : kGlslFSign);
                break;
            case GpuMathOp::Round:
                emitUnaryGlsl(kGlslRound);
                break;
            case GpuMathOp::Trunc:
                emitUnaryGlsl(kGlslTrunc);
                break;
            case GpuMathOp::Tan:
                emitUnaryGlsl(kGlslTan);
                break;
            case GpuMathOp::Asin:
                emitUnaryGlsl(kGlslAsin);
                break;
            case GpuMathOp::Acos:
                emitUnaryGlsl(kGlslAcos);
                break;
            case GpuMathOp::Atan:
                emitUnaryGlsl(kGlslAtan);
                break;
            case GpuMathOp::Exp2:
                emitUnaryGlsl(kGlslExp2);
                break;
            case GpuMathOp::Log:
                emitUnaryGlsl(kGlslLog);
                break;
            case GpuMathOp::Log2:
                emitUnaryGlsl(kGlslLog2);
                break;
            case GpuMathOp::InverseSqrt:
                emitUnaryGlsl(kGlslInverseSqrt);
                break;
            case GpuMathOp::Radians:
                emitUnaryGlsl(kGlslRadians);
                break;
            case GpuMathOp::Degrees:
                emitUnaryGlsl(kGlslDegrees);
                break;
            case GpuMathOp::Atan2:
                emitBinaryGlsl(kGlslAtan2);
                break;
            case GpuMathOp::Pow:
                emitBinaryGlsl(kGlslPow);
                break;
            case GpuMathOp::Min:
                emitBinaryGlsl(m_sema.types.isFloat(elemTy)
                                   ? kGlslNMin
                                   : (m_sema.types.isSignedInt(elemTy) ? kGlslSMin : kGlslUMin));
                break;
            case GpuMathOp::Max:
                emitBinaryGlsl(m_sema.types.isFloat(elemTy)
                                   ? kGlslNMax
                                   : (m_sema.types.isSignedInt(elemTy) ? kGlslSMax : kGlslUMax));
                break;
            case GpuMathOp::Reflect:
                emitBinaryGlsl(kGlslReflect);
                break;
            case GpuMathOp::Cross:
                emitBinaryGlsl(kGlslCross);
                break;
            case GpuMathOp::Distance:
                emitBinaryGlsl(kGlslDistance);
                break;
            case GpuMathOp::Step: {
                const RvsdgNodeId n0 = m_graph.inputPool[is];
                const RvsdgNodeId n1 = m_graph.inputPool[is + 1U];
                const uint32_t a = splatIfScalarToVec(ty, m_graph.nodeTypes[n0], getNodeVal(n0));
                const uint32_t b = getNodeVal(n1);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslStep, a, b});
                break;
            }
            case GpuMathOp::Clamp: {
                const RvsdgNodeId n0 = m_graph.inputPool[is];
                const RvsdgNodeId n1 = m_graph.inputPool[is + 1U];
                const RvsdgNodeId n2 = m_graph.inputPool[is + 2U];
                const uint32_t a = getNodeVal(n0);
                const uint32_t b = splatIfScalarToVec(ty, m_graph.nodeTypes[n1], getNodeVal(n1));
                const uint32_t c = splatIfScalarToVec(ty, m_graph.nodeTypes[n2], getNodeVal(n2));
                const uint32_t clampOp = m_sema.types.isFloat(elemTy)
                    ? kGlslFClamp
                    : (m_sema.types.isSignedInt(elemTy) ? kGlslSClamp : kGlslUClamp);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, clampOp, a, b, c});
                break;
            }
            case GpuMathOp::Mix: {
                const RvsdgNodeId n0 = m_graph.inputPool[is];
                const RvsdgNodeId n1 = m_graph.inputPool[is + 1U];
                const RvsdgNodeId n2 = m_graph.inputPool[is + 2U];
                const uint32_t a = getNodeVal(n0);
                const uint32_t b = getNodeVal(n1);
                const uint32_t c = splatIfScalarToVec(ty, m_graph.nodeTypes[n2], getNodeVal(n2));
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslFMix, a, b, c});
                break;
            }
            case GpuMathOp::SmoothStep: {
                const RvsdgNodeId n0 = m_graph.inputPool[is];
                const RvsdgNodeId n1 = m_graph.inputPool[is + 1U];
                const RvsdgNodeId n2 = m_graph.inputPool[is + 2U];
                const uint32_t a = splatIfScalarToVec(ty, m_graph.nodeTypes[n0], getNodeVal(n0));
                const uint32_t b = splatIfScalarToVec(ty, m_graph.nodeTypes[n1], getNodeVal(n1));
                const uint32_t c = getNodeVal(n2);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslSmoothStep, a, b, c});
                break;
            }
            case GpuMathOp::Fma: {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t c = getNodeVal(m_graph.inputPool[is + 2U]);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslFma, a, b, c});
                maybeDecorateNoContraction(id, flags);
                break;
            }
            case GpuMathOp::Refract: {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t c = getNodeVal(m_graph.inputPool[is + 2U]);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslRefract, a, b, c});
                break;
            }
            case GpuMathOp::FaceForward: {
                const uint32_t a = getNodeVal(m_graph.inputPool[is]);
                const uint32_t b = getNodeVal(m_graph.inputPool[is + 1U]);
                const uint32_t c = getNodeVal(m_graph.inputPool[is + 2U]);
                emitInst(m_fnBody, kOpExtInst, {resTy, id, m_glslExtId, kGlslFaceForward, a, b, c});
                break;
            }
            case GpuMathOp::Determinant:
                emitUnaryGlsl(kGlslDeterminant);
                break;
            case GpuMathOp::Inverse:
                emitUnaryGlsl(kGlslMatrixInverse);
                break;
            case GpuMathOp::PackUnorm4x8:
                emitUnaryGlsl(kGlslPackUnorm4x8);
                break;
            case GpuMathOp::UnpackUnorm4x8:
                emitUnaryGlsl(kGlslUnpackUnorm4x8);
                break;
            case GpuMathOp::PackSnorm4x8:
                emitUnaryGlsl(kGlslPackSnorm4x8);
                break;
            case GpuMathOp::UnpackSnorm4x8:
                emitUnaryGlsl(kGlslUnpackSnorm4x8);
                break;
            case GpuMathOp::PackUnorm2x16:
                emitUnaryGlsl(kGlslPackUnorm2x16);
                break;
            case GpuMathOp::UnpackUnorm2x16:
                emitUnaryGlsl(kGlslUnpackUnorm2x16);
                break;
            case GpuMathOp::PackSnorm2x16:
                emitUnaryGlsl(kGlslPackSnorm2x16);
                break;
            case GpuMathOp::UnpackSnorm2x16:
                emitUnaryGlsl(kGlslUnpackSnorm2x16);
                break;
            case GpuMathOp::PackHalf2x16:
                emitUnaryGlsl(kGlslPackHalf2x16);
                break;
            case GpuMathOp::UnpackHalf2x16:
                emitUnaryGlsl(kGlslUnpackHalf2x16);
                break;
            case GpuMathOp::Dot:
            case GpuMathOp::Dpdx:
            case GpuMathOp::Dpdy:
            case GpuMathOp::Fwidth:
            case GpuMathOp::Transpose:
            case GpuMathOp::Clz:
            case GpuMathOp::Ctz:
            case GpuMathOp::Popcnt:
            case GpuMathOp::ReverseBits:
            case GpuMathOp::BitfieldExtract:
            case GpuMathOp::BitfieldInsert:
            case GpuMathOp::Select:
            case GpuMathOp::Any:
            case GpuMathOp::All:
            case GpuMathOp::IsNan:
            case GpuMathOp::IsInf:
                break;
            }
            m_nodeSpvId[n] = id;
            return;
        }
        case RvsdgOp::GpuDiscard:
            emitInst(m_fnBody, kOpKill, {});
            m_blockTerminated = true;
            return;
        case RvsdgOp::GpuBarrier: {
            const uint32_t wgScope = getConstU32(kScopeWorkgroup);
            const uint32_t sem = getConstU32(kMemSemAcquireRelease | kMemSemWorkgroupMemory);
            emitInst(m_fnBody, kOpControlBarrier, {wgScope, wgScope, sem});
            return;
        }
        case RvsdgOp::GpuMemoryBarrier: {
            const uint32_t devScope = getConstU32(kScopeDevice);
            const uint32_t semMask = (m_ki.stage == ShaderStage::Compute)
                ? (kMemSemAcquireRelease | kMemSemUniformMemory | kMemSemWorkgroupMemory | kMemSemImageMemory)
                : (kMemSemAcquireRelease | kMemSemUniformMemory | kMemSemImageMemory);
            const uint32_t sem = getConstU32(semMask);
            emitInst(m_fnBody, kOpMemoryBarrier, {devScope, sem});
            return;
        }
        case RvsdgOp::GpuAtomic: {
            const auto aop = static_cast<GpuAtomicOp>(m_graph.nodeImmU64[n] & 0xFFULL);
            const bool isIndexed = ((m_graph.nodeImmU64[n] >> 8U) & 1ULL) != 0ULL;
            const uint32_t fpStart = m_graph.nodeAux[n];
            const uint32_t fpCount = m_graph.nodeAux2[n];
            const RvsdgNodeId baseNode = m_graph.inputPool[is + 1U];
            const uint32_t valStart = isIndexed ? 3U : 2U;

            SsboBinding sb;
            const bool isSsbo = findSsbo(baseNode, sb);
            const bool isWg = (!isSsbo && m_graph.nodeOps[baseNode] == RvsdgOp::WorkgroupRef);
            if (!isSsbo && !isWg) {
                fail("GPU atomic operation requires a storage buffer or '@workgroup' target");
                return;
            }
            const uint32_t storageClass = isSsbo ? kStorageBuffer : kStorageWorkgroup;
            const uint32_t scopeId = getConstU32(isSsbo ? kScopeDevice : kScopeWorkgroup);
            const uint32_t memBit = isSsbo ? kMemSemUniformMemory : kMemSemWorkgroupMemory;

            TypeId elemTy = (aop == GpuAtomicOp::Store) ? m_graph.nodeTypes[m_graph.inputPool[is + valStart]] : ty;
            while (m_sema.types.kindOf(elemTy) == TypeKind::Distinct) {
                elemTy = m_sema.types.distinctInfo(elemTy).underlying;
            }
            const uint32_t elemSpvTy = getValueType(elemTy);
            const bool isSigned = m_sema.types.isSignedInt(elemTy);
            const uint32_t ptrTy = getPointerType(storageClass, elemSpvTy);

            const uint32_t val0Id = (aop != GpuAtomicOp::Load) ? getNodeVal(m_graph.inputPool[is + valStart]) : 0U;
            const uint32_t val1Id =
                (aop == GpuAtomicOp::CompareExchange) ? getNodeVal(m_graph.inputPool[is + valStart + 1U]) : 0U;

            auto emitAtomicOnPtr = [&](uint32_t ptrId) -> uint32_t {
                if (aop == GpuAtomicOp::Store) {
                    const uint32_t semId = getConstU32(kMemSemRelease | memBit);
                    emitInst(m_fnBody, kOpAtomicStore, {ptrId, scopeId, semId, val0Id});
                    return 0U;
                }
                const uint32_t resId = nextId();
                if (aop == GpuAtomicOp::Load) {
                    const uint32_t semId = getConstU32(kMemSemAcquire | memBit);
                    emitInst(m_fnBody, kOpAtomicLoad, {elemSpvTy, resId, ptrId, scopeId, semId});
                    return resId;
                }
                if (aop == GpuAtomicOp::CompareExchange) {
                    const uint32_t eqSemId = getConstU32(kMemSemAcquireRelease | memBit);
                    const uint32_t neqSemId = getConstU32(kMemSemAcquire | memBit);
                    emitInst(m_fnBody, kOpAtomicCompareExchange,
                             {elemSpvTy, resId, ptrId, scopeId, eqSemId, neqSemId, val1Id, val0Id});
                    return resId;
                }
                const uint32_t semId = getConstU32(kMemSemAcquireRelease | memBit);
                uint16_t spvOp = kOpAtomicIAdd;
                switch (aop) {
                case GpuAtomicOp::Add:
                    spvOp = kOpAtomicIAdd;
                    break;
                case GpuAtomicOp::Min:
                    spvOp = isSigned ? kOpAtomicSMin : kOpAtomicUMin;
                    break;
                case GpuAtomicOp::Max:
                    spvOp = isSigned ? kOpAtomicSMax : kOpAtomicUMax;
                    break;
                case GpuAtomicOp::And:
                    spvOp = kOpAtomicAnd;
                    break;
                case GpuAtomicOp::Or:
                    spvOp = kOpAtomicOr;
                    break;
                case GpuAtomicOp::Xor:
                    spvOp = kOpAtomicXor;
                    break;
                case GpuAtomicOp::Exchange:
                    spvOp = kOpAtomicExchange;
                    break;
                default:
                    break;
                }
                emitInst(m_fnBody, spvOp, {elemSpvTy, resId, ptrId, scopeId, semId, val0Id});
                return resId;
            };

            if (!isIndexed) {
                const uint32_t lid = m_graph.nodeAux[baseNode];
                const uint32_t outerStart = static_cast<uint32_t>(m_graph.nodeImmU64[baseNode]);
                const uint32_t outerCount = m_graph.nodeAux2[baseNode];
                const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
                const uint32_t varId = ensureLocalVar(lid, varTy);
                uint32_t ptrId = varId;
                if (outerCount > 0U || fpCount > 0U) {
                    ptrId = nextId();
                    std::vector<uint32_t> chainOps = {ptrTy, ptrId, varId};
                    for (uint32_t fi = 0; fi < outerCount; ++fi) {
                        chainOps.push_back(getConstU32(m_graph.fieldPathPool[outerStart + fi]));
                    }
                    for (uint32_t fi = 0; fi < fpCount; ++fi) {
                        chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + fi]));
                    }
                    emitInst(m_fnBody, kOpAccessChain, chainOps);
                }
                const uint32_t resId = emitAtomicOnPtr(ptrId);
                if (aop != GpuAtomicOp::Store) {
                    m_nodeSpvId[n] = resId;
                }
                return;
            }

            const uint32_t idxId = ensureU32Index(m_graph.inputPool[is + 2U]);
            const uint32_t boolTy = getBoolType();
            uint32_t lenId = 0U;
            if (isSsbo) {
                lenId = getHoistedArrayLength(sb);
            } else {
                TypeId arrTy = m_graph.nodeTypes[baseNode];
                while (m_sema.types.kindOf(arrTy) == TypeKind::Distinct) {
                    arrTy = m_sema.types.distinctInfo(arrTy).underlying;
                }
                if (m_sema.types.kindOf(arrTy) != TypeKind::Array) {
                    fail("indexed GPU atomic requires a storage buffer or '@workgroup' array");
                    return;
                }
                lenId = getConstU32(static_cast<uint32_t>(m_sema.types.arrayInfo(arrTy).length));
            }
            const uint32_t inbId = nextId();
            emitInst(m_fnBody, kOpULessThan, {boolTy, inbId, idxId, lenId});

            const uint32_t thenLbl = nextId();
            const uint32_t mergeLbl = nextId();
            const uint32_t elseLbl = (aop == GpuAtomicOp::Store) ? mergeLbl : nextId();
            emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
            emitInst(m_fnBody, kOpBranchConditional, {inbId, thenLbl, elseLbl});

            emitInst(m_fnBody, kOpLabel, {thenLbl});
            const uint32_t ptrId = nextId();
            std::vector<uint32_t> chainOps;
            if (isSsbo) {
                chainOps = {ptrTy, ptrId, sb.varId, getConstU32(0U), idxId};
            } else {
                const uint32_t lid = m_graph.nodeAux[baseNode];
                const uint32_t outerStart = static_cast<uint32_t>(m_graph.nodeImmU64[baseNode]);
                const uint32_t outerCount = m_graph.nodeAux2[baseNode];
                const TypeId varTy = m_localVarType.contains(lid) ? m_localVarType[lid] : m_sema.locals[lid].type;
                const uint32_t varId = ensureLocalVar(lid, varTy);
                chainOps = {ptrTy, ptrId, varId};
                for (uint32_t fi = 0; fi < outerCount; ++fi) {
                    chainOps.push_back(getConstU32(m_graph.fieldPathPool[outerStart + fi]));
                }
                chainOps.push_back(idxId);
            }
            for (uint32_t fi = 0; fi < fpCount; ++fi) {
                chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + fi]));
            }
            emitInst(m_fnBody, kOpAccessChain, chainOps);
            const uint32_t atomicRes = emitAtomicOnPtr(ptrId);
            emitInst(m_fnBody, kOpBranch, {mergeLbl});

            if (aop != GpuAtomicOp::Store) {
                emitInst(m_fnBody, kOpLabel, {elseLbl});
                const uint32_t nullId = getConstNull(elemSpvTy);
                emitInst(m_fnBody, kOpBranch, {mergeLbl});

                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                const uint32_t phiId = nextId();
                emitInst(m_fnBody, kOpPhi, {elemSpvTy, phiId, atomicRes, thenLbl, nullId, elseLbl});
                m_curLabel = mergeLbl;
                m_nodeSpvId[n] = phiId;
            } else {
                emitInst(m_fnBody, kOpLabel, {mergeLbl});
                m_curLabel = mergeLbl;
            }
            return;
        }
        case RvsdgOp::GpuNonUniform: {
            ensureShaderNonUniformCap();
            const uint32_t srcId = getNodeVal(m_graph.inputPool[is]);
            const uint32_t spvTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpCopyObject, {spvTy, resId, srcId});
            emitInst(m_secAnnot, kOpDecorate, {resId, kDecNonUniform});
            m_nonUniformSpvIds.insert(resId);
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSample:
        case RvsdgOp::SamplerSampleLod: {
            const uint32_t descKind = m_graph.nodeAux[n];
            uint32_t loadedSi = 0U;
            uint32_t coordOff = 1U;
            if (!loadSampledImageHandle(descKind, is, loadedSi, coordOff)) {
                fail("sampler operation requires a valid texture or sampler descriptor");
                return;
            }
            const bool isArr2D = (descKind == kDescKindSampler2DArray);
            uint32_t coordId = getNodeVal(m_graph.inputPool[is + coordOff]);
            if (isArr2D) {
                const uint32_t f32Ty = getF32Type();
                const uint32_t uId = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {f32Ty, uId, coordId, 0U});
                const uint32_t vId = nextId();
                emitInst(m_fnBody, kOpCompositeExtract, {f32Ty, vId, coordId, 1U});
                const uint32_t layerId = getNodeVal(m_graph.inputPool[is + coordOff + 1U]);
                const uint32_t v3fTy = getVecType(kF32Type, 3U);
                const uint32_t c3 = nextId();
                emitInst(m_fnBody, kOpCompositeConstruct, {v3fTy, c3, uId, vId, layerId});
                coordId = c3;
            }
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            if (op == RvsdgOp::SamplerSample) {
                emitInst(m_fnBody, kOpImageSampleImplicitLod, {resTy, resId, loadedSi, coordId});
            } else {
                const uint32_t lodIdx = isArr2D ? (coordOff + 2U) : (coordOff + 1U);
                const uint32_t lodId = getNodeVal(m_graph.inputPool[is + lodIdx]);
                emitInst(m_fnBody, kOpImageSampleExplicitLod,
                         {resTy, resId, loadedSi, coordId, kImageOperandsLod, lodId});
            }
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSampleGrad: {
            const uint32_t descKind = m_graph.nodeAux[n];
            uint32_t loadedSi = 0U;
            uint32_t coordOff = 1U;
            if (!loadSampledImageHandle(descKind, is, loadedSi, coordOff)) {
                fail("sample_grad requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + coordOff]);
            const uint32_t ddxId = getNodeVal(m_graph.inputPool[is + coordOff + 1U]);
            const uint32_t ddyId = getNodeVal(m_graph.inputPool[is + coordOff + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageSampleExplicitLod,
                     {resTy, resId, loadedSi, coordId, kImageOperandsGrad, ddxId, ddyId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSampleBias: {
            const uint32_t descKind = m_graph.nodeAux[n];
            uint32_t loadedSi = 0U;
            uint32_t coordOff = 1U;
            if (!loadSampledImageHandle(descKind, is, loadedSi, coordOff)) {
                fail("sample_bias requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + coordOff]);
            const uint32_t biasId = getNodeVal(m_graph.inputPool[is + coordOff + 1U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageSampleImplicitLod,
                     {resTy, resId, loadedSi, coordId, kImageOperandsBias, biasId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerGather: {
            const uint32_t descKind = m_graph.nodeAux[n];
            const int32_t compVal = static_cast<int32_t>(m_graph.nodeAux2[n]);
            uint32_t loadedSi = 0U;
            uint32_t coordOff = 1U;
            if (!loadSampledImageHandle(descKind, is, loadedSi, coordOff)) {
                fail("gather requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + coordOff]);
            const uint32_t compId = getConstI32(compVal);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageGather, {resTy, resId, loadedSi, coordId, compId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSize: {
            ensureImageQueryCap();
            uint32_t rawImg = 0U;
            if (!loadRawImageHandle(m_graph.inputPool[is], rawImg)) {
                fail("sampler size requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t lodId = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageQuerySizeLod, {resTy, resId, rawImg, lodId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerTexelFetch: {
            uint32_t rawImg = 0U;
            if (!loadRawImageHandle(m_graph.inputPool[is], rawImg)) {
                fail("texel_fetch requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t lodId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageFetch, {resTy, resId, rawImg, coordId, kImageOperandsLod, lodId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerQueryLevels: {
            ensureImageQueryCap();
            uint32_t rawImg = 0U;
            if (!loadRawImageHandle(m_graph.inputPool[is], rawImg)) {
                fail("query_levels requires a valid texture or sampler descriptor");
                return;
            }
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageQueryLevels, {resTy, resId, rawImg});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSampleCompare: {
            LoadedDescriptor sd;
            if (!loadDescriptor(m_graph.inputPool[is], sd)) {
                fail("sample_compare requires a Sampler2DShadow descriptor");
                return;
            }
            const uint32_t uvId = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t drefId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageSampleDrefImplicitLod, {resTy, resId, sd.loadedId, uvId, drefId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerSampleCompareLod: {
            LoadedDescriptor sd;
            if (!loadDescriptor(m_graph.inputPool[is], sd)) {
                fail("sample_compare_lod requires a Sampler2DShadow descriptor");
                return;
            }
            const uint32_t uvId = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t drefId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t lodId = getNodeVal(m_graph.inputPool[is + 3U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageSampleDrefExplicitLod,
                     {resTy, resId, sd.loadedId, uvId, drefId, kImageOperandsLod, lodId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::SamplerGatherCompare: {
            LoadedDescriptor sd;
            if (!loadDescriptor(m_graph.inputPool[is], sd)) {
                fail("gather_compare requires a Sampler2DShadow descriptor");
                return;
            }
            const uint32_t uvId = getNodeVal(m_graph.inputPool[is + 1U]);
            const uint32_t drefId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageDrefGather, {resTy, resId, sd.loadedId, uvId, drefId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::StorageImageLoad: {
            LoadedDescriptor ib;
            if (!loadDescriptor(m_graph.inputPool[is + 1U], ib)
                || ib.kind != KernelParamBinding::Kind::StorageImage2D) {
                fail("image_load requires a StorageImage2D descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageRead, {resTy, resId, ib.loadedId, coordId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::StorageImageStore: {
            LoadedDescriptor ib;
            if (!loadDescriptor(m_graph.inputPool[is + 1U], ib)
                || ib.kind != KernelParamBinding::Kind::StorageImage2D) {
                fail("image_store requires a StorageImage2D descriptor");
                return;
            }
            const uint32_t coordId = getNodeVal(m_graph.inputPool[is + 2U]);
            const uint32_t valId = getNodeVal(m_graph.inputPool[is + 3U]);
            emitInst(m_fnBody, kOpImageWrite, {ib.loadedId, coordId, valId});
            return;
        }
        case RvsdgOp::StorageImageSize: {
            ensureImageQueryCap();
            LoadedDescriptor ib;
            if (!loadDescriptor(m_graph.inputPool[is], ib) || ib.kind != KernelParamBinding::Kind::StorageImage2D) {
                fail("image_size requires a StorageImage2D descriptor");
                return;
            }
            const uint32_t resTy = getValueType(ty);
            const uint32_t resId = nextId();
            emitInst(m_fnBody, kOpImageQuerySize, {resTy, resId, ib.loadedId});
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::Call: {
            const uint32_t calleeFnIdx = m_graph.nodeAux[n];
            if (calleeFnIdx >= m_sema.fns.size()) {
                fail("missing shader helper function");
                return;
            }
            const auto& calleeInfo = m_sema.fns[calleeFnIdx];
            HelperSpec spec;
            spec.calleeFnIdx = calleeFnIdx;
            spec.imgFormats.reserve(calleeInfo.params.size());
            spec.nonUniformParams.reserve(calleeInfo.params.size());
            struct InoutFieldWriteback
            {
                uint32_t tmpVarId = 0U;
                uint32_t fieldPtrId = 0U;
                uint32_t fieldSpvTy = 0U;
            };
            std::vector<InoutFieldWriteback> inoutWritebacks;
            std::vector<uint32_t> argSpvIds;
            argSpvIds.reserve(ic > 0U ? (ic - 1U) : 0U);
            for (uint32_t i = 1U; i < ic; ++i) {
                const uint32_t pi = i - 1U;
                const RvsdgNodeId argNode = m_graph.inputPool[is + i];
                if (pi < calleeInfo.params.size() && calleeInfo.params[pi].mode == ParamMode::Inout) {
                    if (m_graph.nodeOps[argNode] != RvsdgOp::LocalRef) {
                        fail("inout helper argument requires a function-storage local variable");
                        return;
                    }
                    const uint32_t lid = m_graph.nodeAux[argNode];
                    const uint32_t fpCount = m_graph.nodeAux2[argNode];
                    if (fpCount == 0U) {
                        const TypeId varTy =
                            m_localVarType.contains(lid) ? m_localVarType[lid] : m_graph.nodeTypes[argNode];
                        argSpvIds.push_back(ensureLocalVar(lid, varTy));
                    } else {
                        const TypeId varTy = m_localVarType.contains(lid)
                            ? m_localVarType[lid]
                            : (lid < m_sema.locals.size() ? m_sema.locals[lid].type : m_graph.nodeTypes[argNode]);
                        const uint32_t varId = ensureLocalVar(lid, varTy);
                        if (!m_error.empty()) {
                            return;
                        }
                        const uint32_t fieldSpvTy = getValueType(m_graph.nodeTypes[argNode]);
                        if (!m_error.empty()) {
                            return;
                        }
                        const uint32_t fieldPtrTy = getPointerType(localStorageClass(lid), fieldSpvTy);
                        const uint32_t fieldPtrId = nextId();
                        const uint32_t fpStart = static_cast<uint32_t>(m_graph.nodeImmU64[argNode]);
                        std::vector<uint32_t> chainOps;
                        chainOps.reserve(3U + fpCount);
                        chainOps.push_back(fieldPtrTy);
                        chainOps.push_back(fieldPtrId);
                        chainOps.push_back(varId);
                        for (uint32_t fi = 0U; fi < fpCount; ++fi) {
                            chainOps.push_back(getConstU32(m_graph.fieldPathPool[fpStart + fi]));
                        }
                        emitInst(m_fnBody, kOpAccessChain, chainOps);
                        // SPIR-V Logical Addressing requires a memory object declaration for OpFunctionCall.
                        const uint32_t tmpPtrTy = getPointerType(kStorageFunction, fieldSpvTy);
                        const uint32_t tmpVarId = nextId();
                        emitInst(m_fnVars, kOpVariable, {tmpPtrTy, tmpVarId, kStorageFunction});
                        const uint32_t inValId = nextId();
                        emitInst(m_fnBody, kOpLoad, {fieldSpvTy, inValId, fieldPtrId});
                        emitInst(m_fnBody, kOpStore, {tmpVarId, inValId});
                        argSpvIds.push_back(tmpVarId);
                        inoutWritebacks.push_back({tmpVarId, fieldPtrId, fieldSpvTy});
                    }
                    spec.imgFormats.push_back(0U);
                    spec.nonUniformParams.push_back(0U);
                } else if (const auto dit = m_descByNode.find(argNode); dit != m_descByNode.end()) {
                    argSpvIds.push_back(dit->second.varId);
                    spec.imgFormats.push_back(static_cast<uint8_t>(dit->second.format));
                    spec.nonUniformParams.push_back(dit->second.isNonUniform ? 1U : 0U);
                } else if (const auto ldit = m_loadedDescByNode.find(argNode);
                           ldit != m_loadedDescByNode.end() && ldit->second.ptrId != 0U) {
                    argSpvIds.push_back(ldit->second.ptrId);
                    spec.imgFormats.push_back(static_cast<uint8_t>(ldit->second.format));
                    spec.nonUniformParams.push_back(ldit->second.isNonUniform ? 1U : 0U);
                } else {
                    argSpvIds.push_back(getNodeVal(argNode));
                    spec.imgFormats.push_back(0U);
                    spec.nonUniformParams.push_back(0U);
                }
            }
            const uint32_t calleeSpvId = getOrDeclareHelper(spec);
            if (!m_error.empty()) {
                return;
            }
            const uint32_t resTy = getValueType(ty);
            if (!m_error.empty()) {
                return;
            }
            const uint32_t resId = nextId();
            std::vector<uint32_t> ops;
            ops.reserve(3U + argSpvIds.size());
            ops.push_back(resTy);
            ops.push_back(resId);
            ops.push_back(calleeSpvId);
            ops.insert(ops.end(), argSpvIds.begin(), argSpvIds.end());
            emitInst(m_fnBody, kOpFunctionCall, ops);
            for (const auto& wb : inoutWritebacks) {
                const uint32_t outValId = nextId();
                emitInst(m_fnBody, kOpLoad, {wb.fieldSpvTy, outValId, wb.tmpVarId});
                emitInst(m_fnBody, kOpStore, {wb.fieldPtrId, outValId});
            }
            m_nodeSpvId[n] = resId;
            return;
        }
        case RvsdgOp::Switch: {
            const RvsdgRegionId switchReg = m_graph.nodeAux[n];
            const uint32_t selId = getNodeVal(m_graph.regionPredNode[switchReg]);
            const uint32_t ss = m_graph.regionSubStart[switchReg];
            const uint32_t sc = m_graph.regionSubCount[switchReg];
            const uint32_t caseStart = static_cast<uint32_t>(m_graph.nodeImmU64[n]);
            const uint32_t caseCount = m_graph.nodeAux2[n];
            if (sc < 2U) {
                fail("invalid Switch region in shader SPIR-V emission");
                return;
            }
            const bool hasVal = (ty != kUnitType && ty != kNeverType);
            const uint32_t mergeLbl = nextId();
            std::vector<uint32_t> subLbls(sc, 0U);
            for (uint32_t si = 0U; si < sc; ++si) {
                subLbls[si] = nextId();
            }
            const uint32_t defLbl = subLbls[sc - 1U];

            emitInst(m_fnBody, kOpSelectionMerge, {mergeLbl, 0U});
            std::vector<uint32_t> swOps;
            swOps.reserve(2U + static_cast<size_t>(caseCount) * 2U);
            swOps.push_back(selId);
            swOps.push_back(defLbl);
            for (uint32_t ci = 0U; ci < caseCount; ++ci) {
                swOps.push_back(m_graph.switchCaseValPool[caseStart + ci]);
                swOps.push_back(subLbls[m_graph.switchCaseArmPool[caseStart + ci]]);
            }
            emitInst(m_fnBody, kOpSwitch, swOps);

            std::vector<std::pair<uint32_t, uint32_t>> liveArms;
            liveArms.reserve(sc);
            for (uint32_t si = 0U; si < sc; ++si) {
                const RvsdgRegionId subReg = m_graph.subregionPool[ss + si];
                emitInst(m_fnBody, kOpLabel, {subLbls[si]});
                m_curLabel = subLbls[si];
                m_blockTerminated = false;
                emitRegion(subReg);
                if (!m_blockTerminated) {
                    uint32_t armValId = 0U;
                    if (hasVal && m_graph.regionResultCount[subReg] >= 2U) {
                        armValId = getNodeVal(m_graph.portPool[m_graph.regionResultStart[subReg] + 1U]);
                    }
                    liveArms.emplace_back(armValId, m_curLabel);
                    emitInst(m_fnBody, kOpBranch, {mergeLbl});
                }
            }

            emitInst(m_fnBody, kOpLabel, {mergeLbl});
            m_curLabel = mergeLbl;
            if (liveArms.empty()) {
                emitInst(m_fnBody, kOpUnreachable, {});
                m_blockTerminated = true;
                return;
            }
            m_blockTerminated = false;
            if (hasVal) {
                const uint32_t resTy = getValueType(ty);
                if (liveArms.size() == 1U) {
                    if (liveArms[0].first == 0U) {
                        fail("missing Switch arm result value");
                        return;
                    }
                    m_nodeSpvId[n] = liveArms[0].first;
                } else {
                    const uint32_t phiId = nextId();
                    std::vector<uint32_t> phiOps;
                    phiOps.reserve(2U + liveArms.size() * 2U);
                    phiOps.push_back(resTy);
                    phiOps.push_back(phiId);
                    bool anyNu = false;
                    for (const auto& [valId, endLbl] : liveArms) {
                        if (valId == 0U) {
                            fail("missing Switch arm result value");
                            return;
                        }
                        if (m_nonUniformSpvIds.contains(valId)) {
                            anyNu = true;
                        }
                        phiOps.push_back(valId);
                        phiOps.push_back(endLbl);
                    }
                    emitInst(m_fnBody, kOpPhi, phiOps);
                    if (anyNu) {
                        emitInst(m_secAnnot, kOpDecorate, {phiId, kDecNonUniform});
                        m_nonUniformSpvIds.insert(phiId);
                    }
                    m_nodeSpvId[n] = phiId;
                }
            }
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
                    if (m_nonUniformSpvIds.contains(thenValId) || m_nonUniformSpvIds.contains(elseValId)) {
                        emitInst(m_secAnnot, kOpDecorate, {phiId, kDecNonUniform});
                        m_nonUniformSpvIds.insert(phiId);
                    }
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
                const uint32_t boolTy = getBoolType();
                const uint32_t condId = nextId();
                const uint16_t cmpOp = isSigned ? (inclusive ? kOpSLessThanEqual : kOpSLessThan)
                                                : (inclusive ? kOpULessThanEqual : kOpULessThan);
                emitInst(m_fnBody, cmpOp, {boolTy, condId, curIdx, endId});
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
                fail("unsupported non-range 'for' loop in shader SPIR-V emission");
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
            if (m_inHelper) {
                if (m_curHelperRetTy != kUnitType && m_curHelperRetTy != kNeverType && ic >= 2U) {
                    emitInst(m_fnBody, kOpReturnValue, {getNodeVal(m_graph.inputPool[is + 1U])});
                } else {
                    emitInst(m_fnBody, kOpReturn, {});
                }
                m_blockTerminated = true;
                return;
            }
            if (m_ki.stage != ShaderStage::Compute && !m_ki.outputs.empty() && ic >= 2U) {
                emitStageOutputs(getNodeVal(m_graph.inputPool[is + 1U]));
            }
            emitInst(m_fnBody, kOpReturn, {});
            m_blockTerminated = true;
            return;
        case RvsdgOp::Break:
            if (m_loopStack.empty()) {
                fail("'break' outside loop in shader");
                return;
            }
            emitInst(m_fnBody, kOpBranch, {m_loopStack.back().mergeLbl});
            m_blockTerminated = true;
            return;
        case RvsdgOp::Continue:
            if (m_loopStack.empty()) {
                fail("'continue' outside loop in shader");
                return;
            }
            emitInst(m_fnBody, kOpBranch, {m_loopStack.back().contLbl});
            m_blockTerminated = true;
            return;
        default:
            fail(std::string("unsupported RVSDG operation '") + rvsdgOpName(op) + "' in shader SPIR-V emission");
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
        return SpirvEmitResult{false, {}, "SPIR-V emission requires a shader function"};
    }
    SpirvEmitter emitter(mod, rvsdgFnIdx, sema, strings);
    return emitter.run();
}

} // namespace Stria
