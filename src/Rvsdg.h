// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Ast.h"
#include "Lexer.h"
#include "Sema.h"
#include "Source.h"
#include "Types.h"

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace Stria {

using RvsdgNodeId = uint32_t;
using RvsdgRegionId = uint32_t;

inline constexpr RvsdgNodeId kInvalidRvsdgNode = 0;
inline constexpr RvsdgRegionId kInvalidRvsdgRegion = 0;

enum class RvsdgRegionKind : uint8_t {
    Invalid = 0,
    Lambda,
    Gamma,
    Theta,
    Switch,
    Catch,
    Scope,
    Defer,
    ErrDefer,
    WithAlloc,
    WithScratch,
    ArcWith,
    WeakLock,
    WithCap,
    ParScope,
};

enum class RvsdgOp : uint16_t {
    Invalid = 0,

    // Structural and region ports.
    StateToken,
    RegionArg,
    Gamma,
    Theta,
    Switch,

    // Pure constants and aggregates.
    ConstInt,
    ConstFloat,
    ConstBool,
    ConstZero,
    SpecConst,
    StructConstruct,
    TupleConstruct,
    ArrayConstruct,
    SimdConstruct,
    SimdSplat,
    MatConstruct,
    MatDiag,
    MatMul,
    MatVecMul,
    VecMatMul,
    MatScale,
    FieldProj,
    TupleProj,
    SimdLane,
    SliceLen,

    // Pure scalar and vector operations.
    Neg,
    Not,
    BitNot,
    CastFrom,
    CastTrunc,
    CastSat,
    Bitcast,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    WrapAdd,
    WrapSub,
    WrapMul,
    SatAdd,
    SatSub,
    DivOr,
    RemOr,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LogAnd,
    LogOr,
    FloatFma,
    FloatMin,
    FloatMax,
    FloatSqrt,
    SimdAbs,
    SimdDot,
    SimdSum,
    SimdScale,
    SimdSwizzle,
    SimdExtract,
    SimdInsert,
    SimdFloor,
    SimdCeil,
    GpuMath,
    GpuDiscard,
    GpuBarrier,
    GpuMemoryBarrier,
    GpuAtomic,
    GpuNonUniform,
    WorkgroupRef,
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

    // Memory, locals, control flow and calls.
    LocalAlloc,
    LocalLoad,
    LocalStore,
    LocalRef,
    MoveLocal,
    DropValue,
    IndexLoad,
    IndexStore,
    ConstAddr,
    ConstStr,
    VecNew,
    VecWithCap,
    VecCap,
    VecReserve,
    VecClear,
    VecTruncate,
    VecPop,
    VecAsSlice,
    VecAsMutSlice,
    VecLen,
    VecPush,
    StringNew,
    StringWithCap,
    StringFromStr,
    StringPushStr,
    StringPushChar,
    StringClear,
    StringCap,
    StringReserve,
    StringLen,
    StringAsStr,
    SliceSub,
    EnumConstruct,
    EnumTag,
    EnumPayload,
    Call,
    Try,
    Fail,
    Catch,
    Scope,
    Defer,
    ErrDefer,
    WithAlloc,
    WithScratch,
    Assert,
    SliceFromArray,
    VecResize,
    VecExtendSlice,
    VecInsert,
    VecRemove,
    FmtCall,
    BumpArenaNew,
    BumpArenaReset,
    BumpArenaQuery,
    TableNew,
    TableQuery,
    TableClear,
    TableReserve,
    TableInsert,
    TableRemove,
    TableGet,
    TableCol,
    IndexRef,
    FieldRef,
    ConstEmbed,
    ReflectSlice,
    KernelSpirv,
    IntBitOp,
    IntCheckedOp,
    IntDivOp,
    IntMulWide,
    FloatClassify,
    FloatRound,
    CastTryFrom,
    EndianConv,
    IoPrint,
    SliceOp,
    ContExtOp,
    MemOp,
    SysSyscall,
    SysOp,
    SimdLoad,
    SimdStore,
    SimdSelect,
    SimdBitmask,
    SimdAnyAll,
    SimdReduceMinMax,
    SimdRound,
    AtomicOp,
    SysAtomicOp,
    ArcOp,
    ArcWith,
    WeakLock,
    Lambda,
    FnRef,
    ClosureCall,
    CapHandler,
    CapCall,
    RngOp,
    WithCap,
    CPtrOp,
    CFnOp,
    CStrOp,
    CAbiCall,
    ParScope,
    ConcOp,
    TableEach,
    KernelDispatchCpu,
    SimdShift,
    SimdShuffle,
    Return,
    Break,
    Continue,
    OpaqueExpr,
    OpaqueStmt,
};

inline constexpr uint8_t kRvsdgFlagPure = 1U << 0U;
inline constexpr uint8_t kRvsdgFlagProvenInBounds = 1U << 1U;
inline constexpr uint8_t kRvsdgFlagDead = 1U << 2U;
inline constexpr uint8_t kRvsdgFlagNoContraction = 1U << 3U;
inline constexpr uint8_t kRvsdgFlagSigned = 1U << 4U;
inline constexpr uint8_t kRvsdgFlagInit = 1U << 5U;
inline constexpr uint8_t kRvsdgFlagDestructure = 1U << 6U;

// Flat Structure-of-Arrays Regionalized Value State Dependence Graph.
struct RvsdgGraph
{
    // Node columns (index 0 = invalid sentinel).
    std::vector<RvsdgOp> nodeOps;
    std::vector<TypeId> nodeTypes;
    std::vector<Span> nodeSpans;
    std::vector<NodeId> nodeAstIds;
    std::vector<RvsdgRegionId> nodeRegions;
    std::vector<uint32_t> nodeInputStart;
    std::vector<uint32_t> nodeInputCount;
    std::vector<uint64_t> nodeImmU64;
    std::vector<uint32_t> nodeAux;
    std::vector<uint32_t> nodeAux2;
    std::vector<uint8_t> nodeFlags;
    std::vector<RvsdgNodeId> nodeNextInRegion;
    std::vector<RvsdgNodeId> nodePrevInRegion;

    // Region columns (index 0 = invalid sentinel).
    std::vector<RvsdgRegionKind> regionKinds;
    std::vector<RvsdgRegionId> regionParents;
    std::vector<RvsdgNodeId> regionOwnerNodes;
    std::vector<RvsdgNodeId> regionFirstNode;
    std::vector<RvsdgNodeId> regionLastNode;
    std::vector<uint32_t> regionArgStart;
    std::vector<uint32_t> regionArgCount;
    std::vector<uint32_t> regionResultStart;
    std::vector<uint32_t> regionResultCount;
    std::vector<uint32_t> regionSubStart;
    std::vector<uint32_t> regionSubCount;
    std::vector<RvsdgNodeId> regionPredNode;
    std::vector<RvsdgNodeId> regionLoopStart;
    std::vector<RvsdgNodeId> regionLoopEnd;
    std::vector<RvsdgNodeId> regionLoopVarNode;
    std::vector<uint32_t> regionLoopLocalId;
    std::vector<uint8_t> regionLoopInclusive;
    std::vector<uint8_t> regionLoopIsCounted;
    std::vector<uint8_t> regionTerminates;

    // Flat contiguous edge and port pools.
    std::vector<RvsdgNodeId> inputPool;
    std::vector<RvsdgNodeId> portPool;
    std::vector<RvsdgRegionId> subregionPool;
    std::vector<uint32_t> fieldPathPool;
    std::vector<uint32_t> switchCaseValPool;
    std::vector<uint32_t> switchCaseArmPool;

    RvsdgGraph();

    RvsdgRegionId addRegion(RvsdgRegionKind kind, RvsdgRegionId parent, RvsdgNodeId owner = kInvalidRvsdgNode);
    RvsdgNodeId addNode(RvsdgRegionId region, RvsdgOp op, TypeId type, Span span, NodeId astNode,
                        const std::vector<RvsdgNodeId>& inputs, uint64_t immU64 = 0, uint32_t aux = 0,
                        uint32_t aux2 = 0, uint8_t flags = 0);
    void setRegionArgs(RvsdgRegionId region, const std::vector<RvsdgNodeId>& args);
    void setRegionResults(RvsdgRegionId region, const std::vector<RvsdgNodeId>& results);
    void setRegionSubregions(RvsdgRegionId region, const std::vector<RvsdgRegionId>& subs);
    uint32_t addFieldPath(const std::vector<uint32_t>& fields);
    uint32_t addSwitchCases(const std::vector<uint32_t>& vals, const std::vector<uint32_t>& arms);
    void unlinkNode(RvsdgNodeId node);
};

struct RvsdgFunction
{
    uint32_t fnIdx = 0;
    SymId name = kInvalidSym;
    uint32_t moduleId = 0;
    RvsdgRegionId rootRegion = kInvalidRvsdgRegion;
    bool isKernel = false;
    uint32_t kernelIdx = 0;
    uint32_t cseEliminated = 0;
    uint32_t constFolded = 0;
    uint32_t bceEliminated = 0;
    uint32_t dceEliminated = 0;
    uint32_t liveNodeCount = 0;
    uint32_t regionCount = 0;
};

struct RvsdgModule
{
    RvsdgGraph graph;
    std::vector<RvsdgFunction> functions;
    std::unordered_set<NodeId> provenInBoundsAstNodes;
    uint32_t totalCseEliminated = 0;
    uint32_t totalConstFolded = 0;
    uint32_t totalBceEliminated = 0;
    uint32_t totalDceEliminated = 0;
};

const char* rvsdgOpName(RvsdgOp op);
const char* rvsdgRegionKindName(RvsdgRegionKind kind);

// Lower all body-bearing functions in `sema` to SoA RVSDG IR and run GVN/CSE, constant folding, BCE and DCE.
RvsdgModule buildAndOptimizeRvsdg(const AstPool& ast, const StringPool& strings, const SemaResult& sema);

} // namespace Stria
