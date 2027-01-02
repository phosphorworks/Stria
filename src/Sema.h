// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "ModuleGraph.h"
#include "Types.h"

#include <cstdint>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace Stria {

enum class TargetKind : uint16_t {
    None = 0,
    Local,
    Const,
    Fn,
    TypeName,
    EnumVariant,
    OptionSome,
    OptionNone,
    BuiltinPrintln,
    BuiltinPrint,
    BuiltinEprintln,
    BuiltinEprint,
    BuiltinAssert,
    BuiltinCastFrom,
    BuiltinCastTrunc,
    BuiltinCastSat,
    TableNew,
    TablePush,
    TableLen,
    TableColAccess,
    TableColField,
    ModuleAlias,
    DistinctNew,
    DistinctRaw,
    EndianFrom,
    EndianToNative,
    BuiltinBitcast,
    BuiltinSizeOf,
    BuiltinAlignOf,
    ConstParam,
    ErrorUnionVariant,
    CapCall,
    CapHandlerLit,
    BuiltinErrorTraceLen,
    BuiltinErrorTracePrint,
    LinearUnpack,
    Lambda,
    ClosureCall,
    FnValue,
    SliceLen,
    SliceAsView,
    SliceAsMut,
    SliceSub,
    SliceCopy,
    SliceCopyAt,
    SliceFill,
    BuiltinOffsetOf,
    BuiltinAbiHash,
    BuiltinStaticAssert,
    BuiltinReflectSlice,
    BuiltinHasAttr,
    SimdNew,
    SimdSplat,
    SimdLoad,
    SimdStore,
    SimdLane,
    SimdMin,
    SimdMax,
    SimdAbs,
    SimdDot,
    SimdFma,
    SimdSum,
    SimdBitmask,
    SimdSelect,
    AtomicNew,
    AtomicLoad,
    AtomicStore,
    AtomicSwap,
    AtomicFetchAdd,
    AtomicFetchSub,
    AtomicFetchAnd,
    AtomicFetchOr,
    AtomicFetchXor,
    AtomicFetchMin,
    AtomicFetchMax,
    AtomicCompareExchange,
    AtomicCompareExchangeWeak,
    AtomicFence,
    AtomicCompilerFence,
    AtomicSpinLoopHint,
    WeakLockNew,
    ScopeSpawn,
    ScopeCancel,
    ScopeCancelled,
    TaskJoin,
    ThreadSpawn,
    JoinHandleJoin,
    JoinHandleIsFinished,
    ArcBoxNew,
    ArcBoxClone,
    ArcBoxDowngrade,
    ArcBoxStrongCount,
    ArcBoxWeakCount,
    ArcBoxPtrEq,
    ArcBoxTryUnwrap,
    ArcBoxWithRef,
    ArcBoxWithMut,
    WeakBoxNew,
    WeakBoxClone,
    WeakBoxUpgrade,
    WeakBoxStrongCount,
    WeakBoxWeakCount,
    WeakBoxPtrEq,
    TableEach,
    TableParEach,
    TableInsert,
    TableRemove,
    TableGet,
    TableIsAlive,
    CPtrNull,
    CPtrIsNull,
    CPtrFromAddr,
    CPtrToAddr,
    CPtrAsCStr,
    IdNull,
    VecNew,
    VecWithCapacity,
    VecPush,
    VecPop,
    VecLen,
    VecCapacity,
    VecIsEmpty,
    VecClear,
    VecReserve,
    VecResize,
    VecExtendFromSlice,
    VecAsSlice,
    VecAsMutSlice,
    StringNew,
    StringWithCapacity,
    StringFromStr,
    StringPushStr,
    StringAsStr,
    StringAsBytes,
    StringLen,
    StringIsEmpty,
    StringClear,
    BumpArenaNew,
    BumpArenaReset,
    TempVecNew,
    TempVecWithCapacity,
    TempVecPush,
    TempVecLen,
    TempVecAsSlice,
    TempVecAsMutSlice,
    TempStrNew,
    TempStrFromStr,
    TempStrPushStr,
    TempStrAsStr,
    TempStrLen,
    FmtString,
    FmtTempStr,
    FmtTo,
    BuiltinDivOr,
    BuiltinRemOr,
    FloatFma,
    FloatMin,
    FloatMax,
    FloatSqrt,
    KernelDispatchCpu,
    KernelSpirv,
    SysSyscall,
    SysSlicePtr,
    SysMutSlicePtr,
    SysCStrPtr,
    SysAtomicLoadU32Acq,
    SysAtomicStoreU32Rel,
    SysAtomicU32Addr,
    SysAtomicFetchAddU32SeqCst,
    SysRawCopyFrom,
    SysRawCopyTo,
    SysSignalFlagInstall,
    SysSignalFlagCheck,
    SysSignalFlagTake,
    SysSignalFlagRestore,
    SysOsEntropy,
    SysCaptureBacktrace,
    WithAllocBind,
    NumericConst,
    BuiltinCastTryFrom,
    IntBitOp,
    IntCheckedOp,
    IntDivOp,
    IntMulWide,
    FloatBitsOp,
    FloatClassifyOp,
    FloatRoundOp,
    SliceIsEmpty,
    SliceFirst,
    SliceLast,
    SliceGet,
    SliceSplitAt,
    SliceSplitAtMut,
    SliceCopyWithin,
    VecFirst,
    VecLast,
    VecGet,
    VecInsert,
    VecRemove,
    VecSwapRemove,
    VecTruncate,
    VecRetain,
    VecShrinkToFit,
    VecTryPush,
    StringPushChar,
    StringFromUtf8,
    StringIntoBytes,
    StringCapacity,
    StringReserve,
    StringShrinkToFit,
    StringTruncate,
    StringPop,
    TempStrIsEmpty,
    TempStrAsBytes,
    TempStrCapacity,
    TempStrClear,
    TempStrPushChar,
    TempStrTruncate,
    TempStrPop,
    OptionTake,
    OptionReplace,
    MemSwap,
    MemReplace,
    RngRangeU64,
    RngUniformU64,
    RngUniformI64,
    RngNextF64,
    RngNextBool,
    RngFillBytes,
    TempVecIsEmpty,
    TempVecCapacity,
    TempVecPop,
    TempVecClear,
    TempVecReserve,
    TempVecResize,
    TempVecExtendFromSlice,
    TempVecFirst,
    TempVecLast,
    TempVecGet,
    TempVecInsert,
    TempVecRemove,
    TempVecSwapRemove,
    TempVecTruncate,
    TempVecRetain,
    BumpArenaUsedBytes,
    BumpArenaCapacity,
    BumpArenaRemaining,
    TableReserve,
    TableCapacity,
    TableIsEmpty,
    TableClear,
    CPtrOffset,
    CPtrAdd,
    CPtrSub,
    CPtrCast,
    CPtrRead,
    CPtrWrite,
    CStrLen,
    CStrAsBytes,
    CStrAsBytesWithNul,
    CStrToStr,
    SimdExtract,
    SimdInsert,
    SimdReduceMin,
    SimdReduceMax,
    SimdAny,
    SimdAll,
    SimdSqrt,
    SimdFloor,
    SimdCeil,
    SimdRound,
    SimdTrunc,
    SimdShl,
    SimdShr,
    SimdRotl,
    SimdRotr,
    SimdShuffle,
    EmbedAsset,
    GpuMath,
    GpuDiscard,
    GpuBarrier,
    GpuMemoryBarrier,
    GpuAtomic,
    GpuNonUniform,
    SamplerSample,
    SamplerSampleLod,
    SamplerSampleGrad,
    SamplerSampleBias,
    SamplerGather,
    SamplerSize,
    SamplerTexelFetch,
    SamplerQueryLevels,
    SamplerSampleCompare,
    SamplerSampleCompareLod,
    SamplerGatherCompare,
    StorageImageLoad,
    StorageImageStore,
    StorageImageSize,
    UniformGet,
    SimdSwizzle,
    CFnNull,
    CFnIsNull,
    CFnAddr,
    CFnToPtr,
    CFnFromPtr,
    CFnFromAddr,
    CFnFromFn,
    CFnCall,
    MatrixNew,
    MatrixDiag,
    MatchBorrow,
};

enum class GpuMathOp : uint8_t {
    Abs = 0,
    Floor,
    Ceil,
    Fract,
    Sin,
    Cos,
    Atan2,
    Pow,
    Exp,
    Sqrt,
    Min,
    Max,
    Clamp,
    Mix,
    SmoothStep,
    Fma,
    Length,
    Normalize,
    Dot,
    Reflect,
    Refract,
    Cross,
    Distance,
    Step,
    Sign,
    Round,
    Trunc,
    Tan,
    Asin,
    Acos,
    Atan,
    Exp2,
    Log,
    Log2,
    InverseSqrt,
    Radians,
    Degrees,
    FaceForward,
    Dpdx,
    Dpdy,
    Fwidth,
    Transpose,
    Determinant,
    Inverse,
    Clz,
    Ctz,
    Popcnt,
    ReverseBits,
    BitfieldExtract,
    BitfieldInsert,
    PackUnorm4x8,
    UnpackUnorm4x8,
    PackSnorm4x8,
    UnpackSnorm4x8,
    PackUnorm2x16,
    UnpackUnorm2x16,
    PackSnorm2x16,
    UnpackSnorm2x16,
    PackHalf2x16,
    UnpackHalf2x16,
    Select,
    Any,
    All,
    IsNan,
    IsInf,
};

enum class GpuAtomicOp : uint8_t {
    Add = 0,
    Min,
    Max,
    And,
    Or,
    Xor,
    Exchange,
    CompareExchange,
    Load,
    Store,
};

using CapId = uint32_t;
using TraitId = uint32_t;
inline constexpr TraitId kInvalidTrait = std::numeric_limits<TraitId>::max();
inline constexpr CapId kCapAlloc = 0;
inline constexpr CapId kCapScratch = 1;
inline constexpr CapId kCapTasks = 2;
inline constexpr CapId kCapThreads = 3;
inline constexpr CapId kCapBlocking = 4;
inline constexpr CapId kCapClock = 5;
inline constexpr CapId kCapRng = 6;
inline constexpr CapId kCapFfi = 7;
inline constexpr CapId kFirstUserCap = 8;

enum class StorageImageFormat : uint8_t {
    Rgba8 = 0,
    Rgba8Snorm,
    Rgba16f,
    Rgba32f,
    R32f,
    Rg32f,
    R32u,
    Rgba8u,
    Rgba16u,
    Rgba32u,
    R32i,
    Rgba8i,
    Rgba16i,
    Rgba32i,
};

inline constexpr uint8_t kStorageImageReadOnly = 1U << 0U;
inline constexpr uint8_t kStorageImageWriteOnly = 1U << 1U;

struct FnParamInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    ParamMode mode = ParamMode::In;
    uint32_t localId = 0;
    StorageImageFormat imageFormat = StorageImageFormat::Rgba8;
    uint8_t imageAccessFlags = 0;
    bool hasImageFormat = false;
    bool readsStorageImage = false;
    bool writesStorageImage = false;
};

// Returns true when a parameter passes by pointer in C11 and keeps ownership in the caller.
inline bool isParamPassedByPtr(const TypePool& types, TypeId ty, ParamMode mode)
{
    if (mode == ParamMode::Inout) {
        return true;
    }
    if (ty == kErrorType || ty == kNeverType) {
        return false;
    }
    if (mode == ParamMode::In) {
        return types.isInteriorMut(ty);
    }
    if (mode == ParamMode::InBorrow) {
        return types.isInteriorMut(ty) || (types.needsDrop(ty) && !types.isLinear(ty));
    }
    return false;
}

struct CapMethodInfo
{
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    bool isMut = false;
};

struct CapInfo
{
    CapId id = 0;
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    bool isPar = false;
    bool isBuiltin = false;
    bool hasMutMethod = false;
    TypeId handlerType = kErrorType;
    std::vector<CapMethodInfo> methods;
};

struct CapsetDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    std::vector<CapId> caps;
};

struct CapHandlerDeclInfo
{
    uint32_t id = 0;
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    CapId capId = std::numeric_limits<CapId>::max();
    std::vector<FnParamInfo> params;
    std::vector<NodeId> paramTypeNodes;
    std::vector<CapId> needsCaps;
    std::vector<uint32_t> methodFnIds;
    std::vector<NodeId> methodDeclNodes;
};

struct TraitMethodParamSig
{
    SymId name = kInvalidSym;
    ParamMode mode = ParamMode::In;
    NodeId typeNode = kInvalidNode;
};

struct TraitMethodInfo
{
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    std::vector<TraitMethodParamSig> params;
    NodeId retTypeNode = kInvalidNode;
    std::vector<CapId> needsCaps;
    std::vector<NodeId> failTypeNodes;
};

struct TraitInfo
{
    TraitId id = 0;
    SymId name = kInvalidSym;
    std::string nameStr;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    std::vector<TraitMethodInfo> methods;
};

struct TypeAliasInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isPub = false;
    TypeId target = kErrorType;
};

struct CapCallInfo
{
    CapId capId = 0;
    uint32_t methodIdx = 0;
};

struct CatchInfo
{
    uint32_t errLocalId = 0;
    uint32_t traceLocalId = 0;
    TypeId errType = kErrorType;
    TypeId okType = kUnitType;
};

enum class CaptureMode : uint8_t {
    In = 0,
    Inout,
    Move,
};

struct LambdaCapture
{
    uint32_t localId = 0;
    CaptureMode mode = CaptureMode::In;
};

struct LambdaInfo
{
    uint32_t id = 0;
    NodeId exprNode = kInvalidNode;
    TypeId fnType = kErrorType;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<CapId> needsCaps;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    std::vector<LambdaCapture> captures;
    std::vector<CapId> capturedCaps;
    bool inTest = false;
};

struct TestDeclInfo
{
    std::string name;
    std::string modulePath;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    bool isStd = false;
};

enum class KernelFpMode : uint8_t {
    Exact = 0,
    FastGpu,
};

enum class ShaderStage : uint8_t {
    Compute = 0,
    Vertex,
    Fragment,
};

enum class ShaderBuiltIn : uint8_t {
    None = 0,
    Position,
    FragCoord,
    VertexIndex,
    InstanceIndex,
    FrontFacing,
    FragDepth,
    GlobalInvocationId,
    LocalInvocationId,
    WorkgroupId,
    NumWorkgroups,
    LocalInvocationIndex,
    BaseVertex,
    BaseInstance,
    DrawIndex,
    PointSize,
    Layer,
    ViewportIndex,
    PointCoord,
    SampleId,
    SamplePosition,
    SampleMask,
    HelperInvocation,
};

enum class FragmentDepthMode : uint8_t {
    None = 0,
    Greater,
    Less,
    Unchanged,
};

inline constexpr uint8_t kDescArrayNone = 0U;
inline constexpr uint8_t kDescArrayFixed = 1U;
inline constexpr uint8_t kDescArrayRuntime = 2U;

inline constexpr uint32_t kDescKindSampler2D = 0U;
inline constexpr uint32_t kDescKindSampler2DArray = 1U;
inline constexpr uint32_t kDescKindTexture2D = 2U;
inline constexpr uint32_t kDescKindSampler3D = 3U;
inline constexpr uint32_t kDescKindSamplerCube = 4U;
inline constexpr uint32_t kDescKindSampler2DShadow = 5U;

inline constexpr uint8_t kShaderInterpFlat = 1U << 0U;
inline constexpr uint8_t kShaderInterpNoPerspective = 1U << 1U;
inline constexpr uint8_t kShaderInterpCentroid = 1U << 2U;
inline constexpr uint8_t kShaderInterpSample = 1U << 3U;

struct ShaderOutputField
{
    uint32_t fieldIdx = 0;
    TypeId type = kErrorType;
    bool isBuiltIn = false;
    ShaderBuiltIn builtIn = ShaderBuiltIn::None;
    uint32_t location = 0;
    uint8_t interpFlags = 0;
    bool hasIndex = false;
    uint32_t blendIndex = 0;
};

struct KernelParamBinding
{
    enum class Kind : uint8_t {
        GlobalIdVec3 = 0,
        GlobalIdU32,
        PushConstant,
        StorageRead,
        StorageReadWrite,
        StageInput,
        BuiltInInput,
        UniformBuffer,
        Sampler2D,
        Sampler2DArray,
        StorageImage2D,
        Texture2D,
        Sampler,
        Sampler3D,
        SamplerCube,
        Sampler2DShadow,
    };
    Kind kind = Kind::StorageRead;
    uint32_t paramIdx = 0;
    uint32_t bindingIdx = 0;
    TypeId elemType = kErrorType;
    uint32_t setIdx = 0;
    uint32_t location = 0;
    ShaderBuiltIn builtIn = ShaderBuiltIn::None;
    uint8_t interpFlags = 0;
    StorageImageFormat imageFormat = StorageImageFormat::Rgba8;
    uint8_t imageAccessFlags = 0;
    uint8_t descriptorArrayKind = kDescArrayNone;
    uint32_t descriptorArrayLen = 0;
};

struct ConstValue
{
    enum class Kind : uint8_t {
        Invalid = 0,
        Bool,
        Signed,
        Unsigned,
        Float,
        Str,
        Array,
        Tuple,
        Struct,
        Distinct,
        Option,
        Enum,
        IdNull,
        Zeroed,
        Embed,
        CapHandler,
        FnRef,
        LambdaRef,
    };
    Kind kind = Kind::Invalid;
    bool boolVal = false;
    int64_t signedVal = 0;
    uint64_t unsignedVal = 0;
    double floatVal = 0.0;
    std::string strVal;
    std::vector<ConstValue> elements;
};

struct ShaderSpecConstInfo
{
    SymId name = kInvalidSym;
    uint32_t constIdx = 0;
    uint32_t specId = 0;
    TypeId type = kErrorType;
    ConstValue defaultValue;
};

struct SpirvCapEntry
{
    std::string name;
    uint32_t capId = 0;
};

struct KernelInfo
{
    uint32_t fnIdx = 0;
    ShaderStage stage = ShaderStage::Compute;
    uint32_t wgX = 64;
    uint32_t wgY = 1;
    uint32_t wgZ = 1;
    uint32_t wgSpecConstX = std::numeric_limits<uint32_t>::max();
    uint32_t wgSpecConstY = std::numeric_limits<uint32_t>::max();
    uint32_t wgSpecConstZ = std::numeric_limits<uint32_t>::max();
    KernelFpMode fpMode = KernelFpMode::Exact;
    bool earlyFragmentTests = false;
    FragmentDepthMode depthMode = FragmentDepthMode::None;
    bool hasGlobalId = false;
    bool globalIdIsVec3 = false;
    uint32_t globalIdParamIdx = 0;
    bool hasPushConstant = false;
    uint32_t pushParamIdx = 0;
    TypeId pushType = kErrorType;
    uint64_t pushSizeBytes = 0;
    TypeId returnType = kUnitType;
    bool returnIsStruct = false;
    bool usesWorkgroupOrSync = false;
    std::vector<uint32_t> workgroupLocals;
    std::vector<KernelParamBinding> bindings;
    std::vector<ShaderOutputField> outputs;
    std::vector<ShaderSpecConstInfo> specConsts;
    std::vector<std::string> spirvExts;
    std::vector<SpirvCapEntry> spirvCaps;
};

struct FnDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    std::vector<FnParamInfo> params;
    TypeId returnType = kUnitType;
    std::vector<CapId> needsCaps;
    std::vector<TypeId> failTypes;
    TypeId errorType = kErrorType;
    bool isPub = false;
    bool hasBody = false;
    bool isGenericInst = false;
    bool isImplMethod = false;
    bool isSyntheticCapHandlerMethod = false;
    TypeId implOwnerType = kErrorType;
    bool isExternC = false;
    bool isFromHeader = false;
    bool isVariadic = false;
    bool isCppBridge = false;
    uint32_t cppBridgeIdx = 0;
    bool isOverlayWrapper = false;
    uint32_t overlayWrapperIdx = 0;
    bool isKernel = false;
    uint32_t kernelIdx = 0;
    bool isTailCall = false;
    bool hasShaderHandleParam = false;
    bool usesFragmentOnlyOps = false;
    std::vector<NodeId> requiresExprs;
    std::vector<NodeId> ensuresExprs;
    uint32_t ensuresResultLocalId = 0;
    std::string externSymbol;
    std::string externLinkLib;
    uint32_t externVariadicAfter = 0;
};

struct FmtSegment
{
    bool isArg = false;
    std::string literal;
    uint32_t argIdx = 0;
};

struct FmtCallInfo
{
    std::vector<FmtSegment> segments;
    std::vector<TypeId> argTypes;
    TypeId retType = kErrorType;
    TypeId dstType = kErrorType;
};

struct ConstDeclInfo
{
    SymId name = kInvalidSym;
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    TypeId type = kErrorType;
    bool isPub = false;
    ConstValue foldedValue;
    bool isSynthetic = false;
    std::string stringVal;
    bool isSpecConst = false;
    uint32_t specConstId = 0;
};

struct LocalInfo
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    Span span{};
    bool isMut = false;
    bool isInoutParam = false;
    bool isParam = false;
    bool isPassedByPtr = false;
    bool isInBorrow = false;
    bool isWorkgroup = false;
};

enum class AtomicOrder : uint8_t {
    Relaxed = 0,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
};

struct AtomicOpInfo
{
    TypeId atomicType = kErrorType;
    AtomicOrder order = AtomicOrder::SeqCst;
    AtomicOrder failOrder = AtomicOrder::Relaxed;
};

struct ScopeStmtInfo
{
    uint32_t handleLocalId = 0;
};

struct ScopeSpawnInfo
{
    uint32_t scopeHandleLocalId = 0;
    TypeId taskType = kErrorType;
    TypeId fnType = kErrorType;
    NodeId fnArgExpr = kInvalidNode;
    uint32_t directLambdaId = std::numeric_limits<uint32_t>::max();
};

struct ThreadSpawnInfo
{
    TypeId handleType = kErrorType;
    TypeId fnType = kErrorType;
    NodeId fnArgExpr = kInvalidNode;
    uint32_t directLambdaId = std::numeric_limits<uint32_t>::max();
    NodeId stackSizeExpr = kInvalidNode;
};

struct ArcBoxWithInfo
{
    TypeId arcBoxType = kErrorType;
    TypeId fnType = kErrorType;
    TypeId optionRetType = kErrorType;
    bool isMut = false;
};

struct RaceBranchInfo
{
    TypeId fnType = kErrorType;
    NodeId rawLambdaExpr = kInvalidNode;
    uint32_t directLambdaId = std::numeric_limits<uint32_t>::max();
    bool takesScopeHandle = false;
};

struct RaceExprInfo
{
    TypeId resultType = kUnitType;
    std::vector<RaceBranchInfo> branches;
};

struct WeakStmtInfo
{
    TypeId weakLockType = kErrorType;
    uint32_t dataLocalId = 0;
};

struct TableEachColInfo
{
    uint32_t colIndex = 0;
    bool isInout = false;
};

struct TableEachInfo
{
    TypeId tableType = kErrorType;
    TypeId fnType = kErrorType;
    NodeId tableExpr = kInvalidNode;
    NodeId lambdaExpr = kInvalidNode;
    std::vector<TableEachColInfo> cols;
    bool isPar = false;
    bool anyMutCol = false;
};

struct ResolvedCSource
{
    std::string filePath;
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
};

struct CppBridgeFnInfo
{
    uint32_t fnIdx = 0;
    std::string bridgeSymbol;
    std::string cppCallTarget;
    std::string cppOwnerType;
    bool isCtor = false;
    bool isMethod = false;
    bool isStaticMethod = false;
    TypeId selfType = kErrorType;
    std::vector<TypeId> paramTypes;
    std::vector<bool> paramIsStringView;
    std::vector<bool> paramIsSpan;
    std::vector<bool> paramIsSpanConst;
    std::vector<bool> paramIsRef;
    std::vector<bool> paramIsConstRef;
    std::vector<std::string> paramCppEnumTypes;
    TypeId returnType = kUnitType;
    std::string retCppEnumType;
    TypeId cppErrorType = kErrorType;
};

struct OverlayParamMap
{
    enum class Kind : uint8_t {
        PassVal = 0,
        PassAddrIn,
        PassAddrInout,
        PassOutAddr,
        PassSliceData,
        PassSliceLen,
        PassNullableAddr,
        PassOpaquePtr,
    };

    Kind kind = Kind::PassVal;
    uint32_t striaParamIdx = 0;
    uint32_t outIdx = 0;
    TypeId cParamType = kErrorType;
    std::string cParamTypeStr;
    bool isVariadicArg = false;
};

enum class OverlayErrorKind : uint8_t {
    None = 0,
    NonZero,
    Negative,
    Null,
    CppException,
};

struct OverlayWrapperInfo
{
    uint32_t fnIdx = 0;
    uint32_t targetFnIdx = 0;
    bool isCppBridge = false;
    bool wrapsOwnedReturn = false;
    TypeId ownedReturnType = kErrorType;
    bool wrapsNullableCStrReturn = false;
    bool wrapsCStrReturn = false;
    TypeId cstrReturnOptionType = kErrorType;
    OverlayErrorKind errorKind = OverlayErrorKind::None;
    TypeId errorType = kErrorType;
    std::vector<OverlayParamMap> cArgMaps;
    std::vector<TypeId> outTypes;
    bool includeCRetInResult = false;
};

struct WithAllocBindInfo
{
    TypeId allocatorType = kErrorType;
    TypeId blockType = kErrorType;
    TypeId errorType = kErrorType;
    uint32_t allocFnIdx = std::numeric_limits<uint32_t>::max();
    uint32_t reallocFnIdx = std::numeric_limits<uint32_t>::max();
    uint32_t freeFnIdx = std::numeric_limits<uint32_t>::max();
};

struct EmbeddedAsset
{
    std::string canonicalPath;
    std::vector<uint8_t> bytes;
    uint64_t contentHash = 0;
};

enum class CustomAttrTargetKind : uint8_t {
    Struct = 0,
    Enum,
    Table,
    StructField,
    TableCol,
    EnumVariant,
    Fn,
    Impl,
};

struct CustomAttrFieldVal
{
    SymId name = kInvalidSym;
    TypeId type = kErrorType;
    ConstValue value;
};

struct CustomAttrInstance
{
    CustomAttrTargetKind targetKind = CustomAttrTargetKind::Struct;
    uint32_t targetId = 0;
    uint32_t memberIndex = 0;
    uint32_t moduleId = 0;
    NodeId attrNode = kInvalidNode;
    TypeId attrType = kErrorType;
    std::vector<CustomAttrFieldVal> fields;
};

struct ImplDeclSummary
{
    NodeId declNode = kInvalidNode;
    uint32_t moduleId = 0;
    TypeId targetType = kErrorType;
    uint32_t traitId = std::numeric_limits<uint32_t>::max();
    bool isGeneric = false;
    std::vector<uint32_t> methodFnIndices;
};

struct StaticReflectSlice
{
    TypeId elemType = kErrorType;
    std::vector<ConstValue> elements;
};

struct SemaResult
{
    TypePool types;

    // Flat SoA annotations indexed by NodeId (size == ast.kinds.size()).
    std::vector<TypeId> nodeTypes;
    std::vector<TargetKind> nodeTargetKinds;
    std::vector<uint32_t> nodeTargets;

    std::vector<EmbeddedAsset> embeddedAssets;

    std::vector<FnDeclInfo> fns;
    std::vector<ConstDeclInfo> consts;
    std::vector<LocalInfo> locals; // 1-indexed (0 = sentinel)
    std::vector<uint64_t> constParamValues; // Indexed by nodeTargets when TargetKind::ConstParam.
    std::vector<uint64_t> constBuiltinValues; // Indexed by nodeTargets for offset_of / abi_hash.
    std::vector<CapInfo> caps; // Built-in caps 0..7 followed by user-defined caps.
    std::vector<CapsetDeclInfo> capsets;
    std::vector<CapHandlerDeclInfo> capHandlerDecls;
    std::vector<TraitInfo> traits;
    std::vector<TypeAliasInfo> typeAliases;
    std::vector<CapCallInfo> capCalls; // Indexed by nodeTargets when TargetKind::CapCall.
    std::vector<CatchInfo> catches; // Indexed by nodeTargets on CatchExpr nodes.
    std::vector<LambdaInfo> lambdas; // Indexed by nodeTargets when TargetKind::Lambda.
    std::vector<AtomicOpInfo> atomicOps; // Indexed by nodeTargets for Atomic* ops.
    std::vector<ScopeStmtInfo> scopeStmts; // Indexed by nodeTargets on ScopeStmt nodes.
    std::vector<ScopeSpawnInfo> scopeSpawns; // Indexed by nodeTargets when TargetKind::ScopeSpawn.
    std::vector<ThreadSpawnInfo> threadSpawns; // Indexed by nodeTargets when TargetKind::ThreadSpawn.
    std::vector<uint32_t> cfnCallbackFns; // Unique FnDeclInfo indices referenced by CFn.from_fn.
    std::vector<ArcBoxWithInfo> arcBoxWiths; // Indexed by nodeTargets for ArcBoxWithRef / ArcBoxWithMut.
    std::vector<RaceExprInfo> raceExprs; // Indexed by nodeTargets on RaceExpr nodes.
    std::vector<WeakStmtInfo> weakStmts; // Indexed by nodeTargets on WeakStmt nodes.
    std::vector<TableEachInfo> tableEaches; // Indexed by nodeTargets for TableEach / TableParEach.
    std::vector<FmtCallInfo> fmtCalls; // Indexed by nodeTargets for FmtString / FmtTempStr / FmtTo.
    std::vector<WithAllocBindInfo> withAllocBinds; // Indexed by nodeTargets when TargetKind::WithAllocBind.
    std::vector<KernelInfo> kernels; // Indexed by FnDeclInfo::kernelIdx and KernelDispatchCpu/KernelSpirv nodeTargets.
    std::vector<TestDeclInfo> tests;
    std::vector<ImplDeclSummary> implDecls;
    std::vector<CustomAttrInstance> customAttrs;
    std::vector<StaticReflectSlice> reflectSlices;
    std::vector<std::string> externLinkLibs;
    std::vector<std::string> cIncludeHeaders;
    std::vector<std::string> cIncludeDirs;
    std::vector<std::string> cDefines;
    std::vector<std::string> pkgConfigLibDirs;
    std::vector<std::string> extraCflags;
    std::vector<ResolvedCSource> cSources;
    std::vector<CppBridgeFnInfo> cppBridgeFns;
    std::vector<OverlayWrapperInfo> overlayWrappers;
    std::string cppBridgeSource;
    std::string cppStd = "c++23";
    std::vector<std::string> cppIncludeDirs;
    std::vector<std::string> cppDefines;
    std::vector<std::string> cppLinkLibs;
    std::vector<std::filesystem::path> cidxCachePaths;
    uint32_t cidxCacheHits = 0;
    TypeId cErrorType = kErrorType;
    TypeId cppErrorType = kErrorType;
    TypeId targetOsType = kErrorType;
    TypeId targetArchType = kErrorType;
    TypeId fieldInfoType = kErrorType;
    TypeId variantInfoType = kErrorType;
    std::vector<uint32_t> coercedFnValues; // Unique fnIdx values coerced to FnType.
    std::unordered_map<NodeId, TypeId> fallibleErrTypes; // Error type produced by a fallible CallExpr.
    std::unordered_set<NodeId> tailCallNodes; // Verified self-tail-call CallExpr nodes inside @tailcall functions.
    std::vector<uint32_t> captureBacktraceFns; // Functions directly calling Sys.capture_backtrace (must be NOINLINE).
    bool usesAtomics = false;
    bool usesConcurrency = false;
    bool usesTasksPool = false;
    bool testsUseTasksPool = false;
    bool usesSyscall = false;
    bool usesBacktrace = false;

    std::unordered_map<SymId, uint32_t> fnByName;
    std::unordered_map<SymId, TypeId> typeByName;
    std::unordered_map<SymId, uint32_t> constByName;

    // Ordered top-level declarations for deterministic code generation.
    std::vector<NodeId> topDecls;

    // Entry module id and index into `fns` of the entry module's `main` function (if present).
    uint32_t entryModuleId = 0;
    uint32_t entryMainFnIdx = std::numeric_limits<uint32_t>::max();
};

SemaResult checkModule(AstPool& ast, NodeId fileRoot, StringPool& strings, DiagSink& diags,
                       TargetInfo target = hostTargetInfo());
SemaResult checkProgram(AstPool& ast, const Program& program, StringPool& strings, DiagSink& diags);

} // namespace Stria
